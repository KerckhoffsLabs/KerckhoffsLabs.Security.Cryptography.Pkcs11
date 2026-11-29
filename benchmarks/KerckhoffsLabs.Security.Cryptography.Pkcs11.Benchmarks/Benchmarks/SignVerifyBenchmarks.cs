using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// One-shot Sign / Verify, wrapper (<see cref="Pkcs11Key.Sign"/>, <see cref="Pkcs11Key.Verify"/>) vs. the
/// raw C_*Init + C_* pair with pre-pinned buffers.
/// <list type="bullet">
/// <item>ECDSA (P-256, 32-byte prehash): the output length is not known to the wrapper
/// (<c>KnownOutputLength.Of(CKM_ECDSA)</c> is null), so it takes the two-call length probe.</item>
/// <item>HMAC-SHA256: known output length (32), so the wrapper sizes the buffer and calls C_Sign once.</item>
/// </list>
/// The raw baseline always calls C_Sign once with a large-enough buffer, as a C caller would.
/// Mechanism objects are created once (a caller can cache them; they carry no per-call state here).
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory)]
[CategoriesColumn]
public abstract unsafe class SignVerifyBenchmarks
{
    protected abstract Backend Backend { get; }

    /// <summary>Whether the default policy reads the key before every use (open decision 9: false isolates that read).</summary>
    protected virtual bool InspectKeys => true;

    private BenchFixture _f = null!;
    private Pkcs11Key _ec = null!;
    private Pkcs11Key _hmac = null!;
    private readonly Mechanism _ecdsa = new(CKM.CKM_ECDSA);
    private readonly Mechanism _hmacSha256 = new(CKM.CKM_SHA256_HMAC);
    private byte[] _hash = null!;
    private byte[] _ecSignature = null!;
    private byte[] _hmacTag = null!;

    // raw
    private nuint _rawPriv, _rawPub, _rawHmac;
    private CK_MECHANISM_RAW* _mEcdsa, _mHmac;
    private byte* _pHash, _pOut, _pEcSig, _pHmacTag;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend, inspectKeys: InspectKeys);
        _ec = _f.Session.GenerateEcSigningKeyPair(label: "bench-ec");
        using (var t = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET)
                   .ValueLen(32).Sign().Verify().Sensitive().NonExtractable().Label("bench-hmac").Build())
            _hmac = _f.Session.GenerateKey(new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN), t);

        _hash = Pinned.Bytes(32, 0x5A);
        _ecSignature = Pinned.Bytes(64);
        _ec.Sign(_ecdsa, _hash).CopyTo(_ecSignature, 0);
        _hmacTag = Pinned.Bytes(32);
        _hmac.Sign(_hmacSha256, _hash).CopyTo(_hmacTag, 0);

        _rawPriv = _f.RawFindOne("bench-ec", Ck.CKO_PRIVATE_KEY);
        _rawPub = _f.RawFindOne("bench-ec", Ck.CKO_PUBLIC_KEY);
        _rawHmac = _f.RawFindOne("bench-hmac", Ck.CKO_SECRET_KEY);
        _mEcdsa = Pinned.Alloc<CK_MECHANISM_RAW>();
        *_mEcdsa = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_ECDSA };
        _mHmac = Pinned.Alloc<CK_MECHANISM_RAW>();
        *_mHmac = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_SHA256_HMAC };
        _pHash = Pinned.Ptr(_hash);
        _pOut = Pinned.Ptr(Pinned.Bytes(512));
        _pEcSig = Pinned.Ptr(_ecSignature);
        _pHmacTag = Pinned.Ptr(_hmacTag);

        // Sanity: the raw path works and agrees with the wrapper's verdicts.
        if (Raw_Sign_ECDSA() != Ck.CKR_OK || Raw_Verify_ECDSA() != Ck.CKR_OK || !Wrapper_Verify_ECDSA())
            throw new InvalidOperationException("ECDSA sanity check failed.");
    }

    [GlobalCleanup]
    public void Cleanup() => _f.Dispose();

    [Benchmark(Baseline = true), BenchmarkCategory("Sign_ECDSA")]
    public nuint Raw_Sign_ECDSA()
    {
        nuint rv = _f.Raw.SignInit(_f.RawSession, _mEcdsa, _rawPriv);
        if (rv != 0) return rv;
        nuint len = 512;
        return _f.Raw.Sign(_f.RawSession, _pHash, 32, _pOut, &len);
    }

    [Benchmark, BenchmarkCategory("Sign_ECDSA")]
    public byte[] Wrapper_Sign_ECDSA() => _ec.Sign(_ecdsa, _hash);

    [Benchmark(Baseline = true), BenchmarkCategory("Verify_ECDSA")]
    public nuint Raw_Verify_ECDSA()
    {
        nuint rv = _f.Raw.VerifyInit(_f.RawSession, _mEcdsa, _rawPub);
        if (rv != 0) return rv;
        return _f.Raw.Verify(_f.RawSession, _pHash, 32, _pEcSig, 64);
    }

    [Benchmark, BenchmarkCategory("Verify_ECDSA")]
    public bool Wrapper_Verify_ECDSA() => _ec.Verify(_ecdsa, _hash, _ecSignature);

    [Benchmark(Baseline = true), BenchmarkCategory("Sign_HMAC")]
    public nuint Raw_Sign_HMAC()
    {
        nuint rv = _f.Raw.SignInit(_f.RawSession, _mHmac, _rawHmac);
        if (rv != 0) return rv;
        nuint len = 512;
        return _f.Raw.Sign(_f.RawSession, _pHash, 32, _pOut, &len);
    }

    [Benchmark, BenchmarkCategory("Sign_HMAC")]
    public byte[] Wrapper_Sign_HMAC() => _hmac.Sign(_hmacSha256, _hash);
}

public class Noop_SignVerify : SignVerifyBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_SignVerify : SignVerifyBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}

/// <summary><see cref="Noop_SignVerify"/> under a policy that does not read the key before each use.</summary>
public class Noop_SignVerifyNoKeyInspection : SignVerifyBenchmarks
{
    protected override Backend Backend => Backend.Noop;

    protected override bool InspectKeys => false;
}
