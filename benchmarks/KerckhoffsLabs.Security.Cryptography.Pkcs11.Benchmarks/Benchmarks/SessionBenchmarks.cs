using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// Session open/close (+ login). The module is loaded and initialized once; no other session exists,
/// because PKCS#11 login state is per application and a lingering logged-in session would change what
/// C_Login / C_Logout return.
/// <list type="bullet">
/// <item>OpenLoginClose: raw C_OpenSession + C_Login + C_Logout + C_CloseSession vs.
/// <see cref="Pkcs11Library.GetSlotByTokenLabel"/> + <see cref="Pkcs11Slot.OpenLoggedInSession"/> + Dispose
/// (slot lookup by token label; the login's anchor session and the session it hands out; Dispose of the last
/// holder logs out, then closes both).</item>
/// <item>OpenClose: raw C_OpenSession + C_CloseSession vs. <see cref="Pkcs11Library.GetSlotByTokenLabel"/> +
/// <see cref="Pkcs11Slot.OpenSession"/> (read-write, as the raw one) + Dispose. No login is held, so Dispose
/// only closes.</item>
/// </list>
/// <see cref="Noop_SessionAmongLive"/> runs them with other sessions held open, which every open and close used to
/// sweep (CP-020).
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory)]
[CategoriesColumn]
public abstract unsafe class SessionBenchmarks
{
    protected abstract Backend Backend { get; }

    /// <summary>The library's logger factory; none by default, so the rows measure the library without logging.</summary>
    protected virtual ILoggerFactory? LoggerFactory => null;

    /// <summary>Sessions held open (not logged in) beside the measured ones; none by default.</summary>
    protected virtual int HeldSessions => 0;

    private readonly List<Pkcs11Session> _held = [];

    private BenchFixture _f = null!;
    private SecurePin _pin = null!;
    private byte[] _pinBytes = null!;
    private byte* _pPin;
    private string _label = null!;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend, openSessions: false, loggerFactory: LoggerFactory);
        _pin = new SecurePin(BenchEnvironment.Pin);
        byte[] pin = BenchEnvironment.PinBytes;
        _pinBytes = Pinned.Bytes(pin.Length);
        pin.CopyTo(_pinBytes, 0);
        _pPin = Pinned.Ptr(_pinBytes);
        _label = BenchEnvironment.TokenLabel;
        Pkcs11Slot slot = _f.Library.GetSlotByTokenLabel(_label);
        for (int i = 0; i < HeldSessions; i++)
            _held.Add(slot.OpenSession(SessionAccess.ReadOnly));
        if (Raw_OpenLoginClose() != Ck.CKR_OK) throw new InvalidOperationException("raw open/login failed");
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        foreach (Pkcs11Session session in _held)
            session.Dispose();
        _pin.Dispose();
        _f.Dispose();
    }

    [Benchmark(Baseline = true), BenchmarkCategory("OpenLoginClose")]
    public nuint Raw_OpenLoginClose()
    {
        nuint s;
        nuint rv = _f.Raw.OpenSession(_f.Slot, &s);
        if (rv != 0) return rv;
        rv = _f.Raw.Login(s, _pPin, (nuint)_pinBytes.Length);
        _f.Raw.Logout(s);
        _f.Raw.CloseSession(s);
        return rv;
    }

    [Benchmark, BenchmarkCategory("OpenLoginClose")]
    public void Wrapper_OpenLoggedInSession_Dispose()
    {
        using var session = _f.Library.GetSlotByTokenLabel(_label).OpenLoggedInSession(LoginCredential.FromPin(_pin));
    }

    [Benchmark(Baseline = true), BenchmarkCategory("OpenClose")]
    public nuint Raw_OpenClose()
    {
        nuint s;
        nuint rv = _f.Raw.OpenSession(_f.Slot, &s);
        if (rv != 0) return rv;
        return _f.Raw.CloseSession(s);
    }

    [Benchmark, BenchmarkCategory("OpenClose")]
    public void Wrapper_OpenSession_Dispose()
    {
        using var session = _f.Library.GetSlotByTokenLabel(_label).OpenSession(SessionAccess.ReadWrite);
    }
}

public class Noop_Session : SessionBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

/// <summary>
/// <see cref="Noop_Session"/> with <see cref="Held"/> other sessions open on the slot: what an open and close costs
/// as the number of live sessions grows.
/// </summary>
public class Noop_SessionAmongLive : SessionBenchmarks
{
    [Params(0, 100, 1000)]
    public int Held { get; set; }

    protected override Backend Backend => Backend.Noop;

    protected override int HeldSessions => Held;
}

/// <summary>
/// <see cref="Noop_Session"/> with a real <c>LoggerFactory</c> and no providers: what logging through a factory costs
/// an open, with nothing written. The library asks the factory once, when it is built, so an open should not ask again.
/// </summary>
public class Noop_SessionWithLoggerFactory : SessionBenchmarks
{
    private static readonly ILoggerFactory Factory = Microsoft.Extensions.Logging.LoggerFactory.Create(_ => { });

    protected override Backend Backend => Backend.Noop;

    protected override ILoggerFactory? LoggerFactory => Factory;
}

[MediumRunJob]
public class SoftHsm_Session : SessionBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
