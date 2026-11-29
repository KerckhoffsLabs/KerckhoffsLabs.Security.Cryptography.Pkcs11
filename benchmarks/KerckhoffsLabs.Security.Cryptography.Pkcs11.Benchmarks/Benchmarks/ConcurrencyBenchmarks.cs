using BenchmarkDotNet.Attributes;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

public enum ConcurrentOp
{
    /// <summary>ECDSA P-256 over a 32-byte prehash (unknown output length: C_SignInit + a length query + C_Sign).</summary>
    EcdsaSign,

    /// <summary>HMAC-SHA256 over 32 bytes (known output length: C_SignInit + one C_Sign).</summary>
    HmacSign,

    /// <summary><c>GenerateRandom(Span)</c> of 32 bytes (one native call, no mechanism).</summary>
    Random32,

    /// <summary>AES-GCM encrypt of 32 bytes with a per-thread reused Mechanism (3 tracked parameter blocks per call).</summary>
    GcmEncrypt32,
}

/// <summary>
/// Scaling of the wrapper with threads (CP-034). Each of N dedicated threads owns its session and its keys and
/// performs <see cref="OpsPerThread"/> operations per invocation; threads are released through a Barrier, whose
/// cost is amortized over 8192 operations. Mean = wall time per operation of ONE thread, so aggregate
/// throughput = Threads / Mean, and perfect scaling keeps Mean flat as Threads grows. Threads 16 is
/// oversubscribed on any machine with fewer hardware threads: label it so when reporting.
/// </summary>
/// <remarks>
/// <para>
/// The keyed rows (EcdsaSign, HmacSign, GcmEncrypt32) carry the default policy's key read before every use
/// (#388: +2 C_GetAttributeValue for the EC key, +1 for the secret keys) and its lease; Random32 does not.
/// Report Random32 separately from them.
/// </para>
/// <para>
/// <see cref="Noop_ConcurrencySerialized"/> loads the module with <c>UseOsLocking = false</c>, so the library
/// serializes every call on its own lock. The no-op module's slow-module mode models a device:
/// PKCS11_BENCH_NOOP_LATENCY_US=n makes every call wait n µs, and PKCS11_BENCH_NOOP_SERIALIZE=1 makes those waits
/// one at a time, as a module with one channel to its device. A small n (10–50) keeps a MediumRun reasonable.
/// </para>
/// </remarks>
[MemoryDiagnoser]
[ThreadingDiagnoser]
[ExceptionDiagnoser]
public abstract unsafe class ConcurrencyBenchmarks
{
    public const int OpsPerThread = 8192;

    protected abstract Backend Backend { get; }

    [Params(1, 2, 4, 16)]
    public int Threads { get; set; }

    [Params(ConcurrentOp.EcdsaSign, ConcurrentOp.HmacSign, ConcurrentOp.Random32, ConcurrentOp.GcmEncrypt32)]
    public ConcurrentOp Op { get; set; }

    /// <summary>Whether the module is loaded with OS locking (concurrent calls), or serialized by the library.</summary>
    protected virtual bool UseOsLocking => true;

    private BenchFixture _f = null!;
    private readonly List<Pkcs11Session> _sessions = [];
    private Worker[] _w = null!;
    private Thread[] _threads = null!;
    private Barrier _barrier = null!;
    private volatile bool _stop;
    private volatile bool _raw;

    private sealed class Worker
    {
        public Pkcs11Session Session = null!;
        public Pkcs11Key Ec = null!, Hmac = null!, Aes = null!;
        public Mechanism Ecdsa = null!, HmacMech = null!, Gcm = null!;
        public byte[] Data = null!, Random = null!;
        public nuint RawSession, RawEc, RawHmac, RawAes;
        public CK_MECHANISM_RAW* MEcdsa, MHmac, MGcm;
        public byte* PData, POut;
    }

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend, useOsLocking: UseOsLocking);
        _w = new Worker[Threads];
        for (int i = 0; i < Threads; i++)
        {
            var w = new Worker();
            w.Session = i == 0 ? _f.Session : _f.OpenWorkerSession();
            if (i > 0) _sessions.Add(w.Session);
            w.Ec = w.Session.GenerateEcSigningKeyPair(label: $"conc-ec-{i}");
            w.Ecdsa = new Mechanism(CKM.CKM_ECDSA);
            using (var t = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Sign().Verify()
                       .Sensitive().NonExtractable().Label($"conc-hmac-{i}").Build())
                w.Hmac = w.Session.GenerateKey(new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN), t);
            w.Aes = w.Session.GenerateAesKey(256, label: $"conc-aes-{i}");
            w.HmacMech = new Mechanism(CKM.CKM_SHA256_HMAC);
            byte[] iv = new byte[12], aad = new byte[16];
            w.Gcm = new Mechanism(CKM.CKM_AES_GCM, new CkmAesGcmParams(iv, aad, 128));
            w.Data = Pinned.Bytes(32, 0x5A);
            w.Random = Pinned.Bytes(32);
            w.PData = Pinned.Ptr(w.Data);
            w.POut = Pinned.Ptr(Pinned.Bytes(512));

            nuint rs;
            RawCryptoki.Check(_f.Raw.OpenSession(_f.Slot, &rs), "C_OpenSession");
            w.RawSession = rs;
            w.RawEc = _f.Raw.FindByLabel(rs, $"conc-ec-{i}", Ck.CKO_PRIVATE_KEY)[0];
            w.RawHmac = _f.Raw.FindByLabel(rs, $"conc-hmac-{i}", Ck.CKO_SECRET_KEY)[0];
            w.MEcdsa = Pinned.Alloc<CK_MECHANISM_RAW>();
            *w.MEcdsa = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_ECDSA };
            w.RawAes = _f.Raw.FindByLabel(rs, $"conc-aes-{i}", Ck.CKO_SECRET_KEY)[0];
            w.MHmac = Pinned.Alloc<CK_MECHANISM_RAW>();
            *w.MHmac = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_SHA256_HMAC };
            var gcm = Pinned.Alloc<CK_GCM_PARAMS_RAW>();
            *gcm = new CK_GCM_PARAMS_RAW
            {
                Iv = (nint)Pinned.Ptr(Pinned.Bytes(12)), IvLen = 12, IvBits = 96,
                Aad = (nint)Pinned.Ptr(Pinned.Bytes(16)), AadLen = 16, TagBits = 128,
            };
            w.MGcm = Pinned.Alloc<CK_MECHANISM_RAW>();
            *w.MGcm = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_AES_GCM, Parameter = (nint)gcm, ParameterLen = (nuint)sizeof(CK_GCM_PARAMS_RAW) };
            _w[i] = w;
        }

        _barrier = new Barrier(Threads + 1);
        _threads = new Thread[Threads];
        for (int i = 0; i < Threads; i++)
        {
            int index = i;
            _threads[i] = new Thread(() => Work(index)) { IsBackground = true, Name = $"bench-worker-{i}" };
            _threads[i].Start();
        }
    }

    private void Work(int index)
    {
        Worker w = _w[index];
        while (true)
        {
            _barrier.SignalAndWait(); // start
            if (_stop) return;
            if (_raw) RunRaw(w); else RunWrapper(w);
            _barrier.SignalAndWait(); // done
        }
    }

    private void RunWrapper(Worker w)
    {
        switch (Op)
        {
            case ConcurrentOp.EcdsaSign:
                for (int i = 0; i < OpsPerThread; i++) w.Ec.Sign(w.Ecdsa, w.Data);
                break;
            case ConcurrentOp.HmacSign:
                for (int i = 0; i < OpsPerThread; i++) w.Hmac.Sign(w.HmacMech, w.Data);
                break;
            case ConcurrentOp.Random32:
                for (int i = 0; i < OpsPerThread; i++) w.Session.GenerateRandom(w.Random.AsSpan());
                break;
            case ConcurrentOp.GcmEncrypt32:
                for (int i = 0; i < OpsPerThread; i++) w.Aes.Encrypt(w.Gcm, w.Data);
                break;
        }
    }

    private void RunRaw(Worker w)
    {
        nuint s = w.RawSession;
        switch (Op)
        {
            case ConcurrentOp.EcdsaSign:
                for (int i = 0; i < OpsPerThread; i++)
                {
                    _f.Raw.SignInit(s, w.MEcdsa, w.RawEc);
                    nuint len = 512;
                    _f.Raw.Sign(s, w.PData, 32, w.POut, &len);
                }
                break;
            case ConcurrentOp.HmacSign:
                for (int i = 0; i < OpsPerThread; i++)
                {
                    _f.Raw.SignInit(s, w.MHmac, w.RawHmac);
                    nuint len = 512;
                    _f.Raw.Sign(s, w.PData, 32, w.POut, &len);
                }
                break;
            case ConcurrentOp.Random32:
                for (int i = 0; i < OpsPerThread; i++) _f.Raw.GenerateRandom(s, w.POut, 32);
                break;
            case ConcurrentOp.GcmEncrypt32:
                for (int i = 0; i < OpsPerThread; i++)
                {
                    _f.Raw.EncryptInit(s, w.MGcm, w.RawAes);
                    nuint len = 512;
                    _f.Raw.Encrypt(s, w.PData, 32, w.POut, &len);
                }
                break;
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _stop = true;
        _barrier.SignalAndWait();
        foreach (var t in _threads) t.Join();
        foreach (var w in _w) _f.Raw.CloseSession(w.RawSession);
        foreach (var s in _sessions) s.Dispose();
        _f.Dispose();
    }

    [Benchmark(Baseline = true, OperationsPerInvoke = OpsPerThread)]
    public void Raw_Parallel()
    {
        _raw = true;
        _barrier.SignalAndWait();
        _barrier.SignalAndWait();
    }

    [Benchmark(OperationsPerInvoke = OpsPerThread)]
    public void Wrapper_Parallel()
    {
        _raw = false;
        _barrier.SignalAndWait();
        _barrier.SignalAndWait();
    }
}

[MediumRunJob]
public class Noop_Concurrency : ConcurrencyBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

/// <summary>The no-op module loaded with <c>UseOsLocking = false</c>: the library serializes every call.</summary>
[MediumRunJob]
public class Noop_ConcurrencySerialized : ConcurrencyBenchmarks
{
    protected override Backend Backend => Backend.Noop;

    protected override bool UseOsLocking => false;
}

[MediumRunJob]
public class SoftHsm_Concurrency : ConcurrencyBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
