using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;

public enum Backend
{
    /// <summary>benchmarks/noop-module/libnoop_pkcs11.so: every function returns CKR_OK at once.</summary>
    Noop,

    /// <summary>SoftHSMv2 against a throwaway token in SOFTHSM2_CONF.</summary>
    SoftHsm,
}

/// <summary>
/// Configuration comes from the environment so that BenchmarkDotNet's child processes inherit it:
/// PKCS11_BENCH_NOOP_MODULE, PKCS11_BENCH_SOFTHSM_MODULE, PKCS11_BENCH_TOKEN (default "bench"),
/// PKCS11_BENCH_PIN (the user PIN of the throwaway benchmark token, never a real one; the no-op module
/// accepts any), and SOFTHSM2_CONF for SoftHSMv2. Run benchmarks/run-benchmarks.sh, which sets them.
/// The no-op module's slow-module mode comes from PKCS11_BENCH_NOOP_LATENCY_US and
/// PKCS11_BENCH_NOOP_SERIALIZE (1 = one call at a time across threads).
/// </summary>
public static class BenchEnvironment
{
    public static string ModulePath(Backend backend) => backend switch
    {
        Backend.Noop => Environment.GetEnvironmentVariable("PKCS11_BENCH_NOOP_MODULE")
                        ?? throw new InvalidOperationException("PKCS11_BENCH_NOOP_MODULE is not set."),
        Backend.SoftHsm => Environment.GetEnvironmentVariable("PKCS11_BENCH_SOFTHSM_MODULE")
                           ?? throw new InvalidOperationException("PKCS11_BENCH_SOFTHSM_MODULE is not set (the path to libsofthsm2.so)."),
        _ => throw new ArgumentOutOfRangeException(nameof(backend)),
    };

    public static string TokenLabel => Environment.GetEnvironmentVariable("PKCS11_BENCH_TOKEN") ?? "bench";

    public static string Pin => Environment.GetEnvironmentVariable("PKCS11_BENCH_PIN")
                                ?? throw new InvalidOperationException("PKCS11_BENCH_PIN is not set (throwaway token PIN).");

    public static int? NoopKnob(string variable) => int.TryParse(Environment.GetEnvironmentVariable(variable), out int value) ? value : null;

    public static byte[] PinBytes => System.Text.Encoding.UTF8.GetBytes(Pin);
}

/// <summary>
/// One loaded module with one user login, a wrapper session made by it, and one raw session on the same
/// token. The raw session shares the login (PKCS#11 login state is per application) and sees the wrapper
/// session's session objects.
/// </summary>
/// <remarks>
/// The library runs under its default policy, <see cref="CryptoPolicy.Recommended"/>, which reads a key's
/// type and size before every keyed operation (+1 C_GetAttributeValue for an AES or HMAC key, +2 for an EC
/// or RSA key). With <c>inspectKeys: false</c> it runs under <see cref="WithoutKeyInspection"/> instead, to
/// isolate that read.
/// </remarks>
public sealed unsafe class BenchFixture : IDisposable
{
    private readonly SecurePin? _pin;

    public Backend Backend { get; }
    public Pkcs11Library Library { get; }
    public Pkcs11Slot TokenSlot { get; }
    public Pkcs11Login? Login { get; }
    public Pkcs11Session Session { get; }
    public RawCryptoki Raw { get; }
    public nuint Slot { get; }
    public nuint RawSession { get; }

    private BenchFixture(Backend backend, bool openSessions, bool inspectKeys, bool useOsLocking, ILoggerFactory? loggerFactory)
    {
        Backend = backend;
        string path = BenchEnvironment.ModulePath(backend);
        Library = Pkcs11Library.Load(path, new Pkcs11LibraryOptions
        {
            Policy = inspectKeys ? CryptoPolicy.Recommended : new WithoutKeyInspection(CryptoPolicy.Recommended),
            UseOsLocking = useOsLocking,
            LoggerFactory = loggerFactory,
        });
        Raw = new RawCryptoki(path);
        // Optional no-op knobs from the environment (the --calls fallback checks, the slow-module mode).
        if (backend == Backend.Noop)
        {
            if (BenchEnvironment.NoopKnob("PKCS11_BENCH_NOOP_LABEL_LEN") is int labelLen)
                SetNoopKnob("noop_set_label_len", labelLen);
            if (BenchEnvironment.NoopKnob("PKCS11_BENCH_NOOP_SLOTS") is int slots)
                SetNoopKnob("noop_set_slot_count", slots);
            if (BenchEnvironment.NoopKnob("PKCS11_BENCH_NOOP_LATENCY_US") is int latency)
                SetNoopKnob("noop_set_latency_us", latency);
            if (BenchEnvironment.NoopKnob("PKCS11_BENCH_NOOP_SERIALIZE") is int serialize)
                SetNoopKnob("noop_set_serialize", serialize);
        }
        Slot = Raw.FindSlotByTokenLabel(BenchEnvironment.TokenLabel);
        TokenSlot = Library.GetSlotByTokenLabel(BenchEnvironment.TokenLabel);
        if (!openSessions)
        {
            Session = null!;
            return;
        }

        // The PIN is kept for the fixture's life: the credential does not own it.
        _pin = new SecurePin(BenchEnvironment.Pin);
        Login = TokenSlot.Login(TokenUser.User, LoginCredential.FromPin(_pin));
        Session = Login.OpenSession(SessionAccess.ReadWrite);

        nuint s;
        RawCryptoki.Check(Raw.OpenSession(Slot, &s), "C_OpenSession");
        RawSession = s;
    }

    public static BenchFixture Open(Backend backend, bool openSessions = true, bool inspectKeys = true, bool useOsLocking = true,
        ILoggerFactory? loggerFactory = null)
        => new(backend, openSessions, inspectKeys, useOsLocking, loggerFactory);

    /// <summary>Another read-write session under the fixture's login, as a second thread would open one.</summary>
    public Pkcs11Session OpenWorkerSession()
        => (Login ?? throw new InvalidOperationException("The fixture was opened without sessions.")).OpenSession(SessionAccess.ReadWrite);

    /// <summary>The no-op module's knobs; no effect on SoftHSM.</summary>
    public void SetNoopFindCount(int n)
    {
        if (Backend != Backend.Noop) return;
        var set = (delegate* unmanaged[Cdecl]<nuint, void>)NativeLibrary.GetExport(Raw.Handle, "noop_set_find_count");
        set((nuint)n);
    }

    /// <summary>Sets a no-op knob exported as <c>void name(CK_ULONG)</c>; no effect on SoftHSM.</summary>
    public void SetNoopKnob(string name, int value)
    {
        if (Backend != Backend.Noop) return;
        var set = (delegate* unmanaged[Cdecl]<nuint, void>)NativeLibrary.GetExport(Raw.Handle, name);
        set((nuint)value);
    }

    public nuint RawFindOne(string label, nuint objectClass)
    {
        var found = Raw.FindByLabel(RawSession, label, objectClass);
        if (found.Count == 0)
            throw new InvalidOperationException($"No object '{label}' of class {objectClass}.");
        return found[0];
    }

    public void Dispose()
    {
        if (RawSession != 0)
            Raw.CloseSession(RawSession);
        Session?.Dispose();
        Login?.Dispose();
        _pin?.Dispose();
        Library.Dispose();
    }
}

/// <summary>
/// <see cref="CryptoPolicy.Recommended"/> without its per-use key read: <see cref="ICryptoPolicy.InspectsKeys"/> is
/// false, and a key-strength request, which a session then never sends, is allowed. For the benchmark rows that
/// isolate that read; never a production policy.
/// </summary>
public sealed class WithoutKeyInspection(ICryptoPolicy inner) : DelegatingCryptoPolicy(inner)
{
    public override string Name => $"{Inner.Name} (benchmark: no key inspection)";

    public override bool InspectsKeys => false;

    public override PolicyDecision Evaluate(PolicyRequest request)
        => request is KeyStrengthRequest ? PolicyDecision.Allow : Inner.Evaluate(request);
}

/// <summary>Pinned, never-moving buffers for the raw baseline.</summary>
public static unsafe class Pinned
{
    public static byte[] Bytes(int length, byte fill = 0)
    {
        byte[] b = GC.AllocateArray<byte>(length, pinned: true);
        b.AsSpan().Fill(fill);
        return b;
    }

    public static byte* Ptr(byte[] pinnedArray) => (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(pinnedArray));

    public static T* Alloc<T>(int count = 1) where T : unmanaged
        => (T*)NativeMemory.AllocZeroed((nuint)(sizeof(T) * count));
}
