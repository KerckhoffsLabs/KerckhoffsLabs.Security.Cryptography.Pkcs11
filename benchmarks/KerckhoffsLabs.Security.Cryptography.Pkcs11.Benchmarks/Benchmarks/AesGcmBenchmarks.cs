using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// One-shot AES-256-GCM (12-byte IV, 16-byte AAD, 128-bit tag).
/// <list type="bullet">
/// <item>Wrapper_*: <see cref="Pkcs11Key.Encrypt"/>/<see cref="Pkcs11Key.Decrypt"/> with a new
/// <see cref="Mechanism"/> + <see cref="CkmAesGcmParams"/> per call — the realistic shape, since the IV
/// changes per message.</item>
/// <item>Wrapper_Encrypt_ReusedMechanism: the same Mechanism object every call (isolates the per-call
/// mechanism construction; IV reuse is acceptable only because this is a benchmark).</item>
/// <item>Algorithm_AesGcm_*: the BCL-shaped <see cref="AesGcmPkcs11"/> span API (C_Encrypt with CK_GCM_PARAMS
/// into the caller's spans, and the v3 message API only on a module that refuses that; CP-028).</item>
/// <item>Raw_*: C_EncryptInit/C_DecryptInit with a CK_GCM_PARAMS built once + one C_Encrypt/C_Decrypt into
/// pinned buffers.</item>
/// </list>
/// The SoftHSM decrypt input is a real ciphertext||tag produced in setup.
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory, BenchmarkLogicalGroupRule.ByParams)]
[CategoriesColumn]
public abstract unsafe class AesGcmBenchmarks
{
    protected abstract Backend Backend { get; }

    /// <summary>Whether the default policy reads the key before every use (open decision 9: false isolates that read).</summary>
    protected virtual bool InspectKeys => true;

    [Params(32, 1024, 65536, 1048576)]
    public int Size { get; set; }

    private BenchFixture _f = null!;
    private Pkcs11Key _aes = null!;
    private AesGcmPkcs11 _aesGcm = null!;
    private Mechanism _reused = null!;
    private byte[] _iv = null!, _aad = null!, _plaintext = null!, _ciphertext = null!;
    private byte[] _ctOut = null!, _tagOut = null!, _ptOut = null!;

    private nuint _rawKey;
    private CK_MECHANISM_RAW* _m;
    private byte* _pPlain, _pCipher, _pOut;
    private int _outCapacity;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend, inspectKeys: InspectKeys);
        _aes = _f.Session.GenerateAesKey(256, label: "bench-aes");
        _aesGcm = new AesGcmPkcs11(_aes, 16);
        _iv = Pinned.Bytes(12, 0x11);
        _aad = Pinned.Bytes(16, 0x22);
        _plaintext = Pinned.Bytes(Size, 0x33);
        _ctOut = new byte[Size];
        _tagOut = new byte[16];
        _ptOut = new byte[Size];
        _reused = NewGcm();

        _rawKey = _f.RawFindOne("bench-aes", Ck.CKO_SECRET_KEY);
        var gcm = Pinned.Alloc<CK_GCM_PARAMS_RAW>();
        *gcm = new CK_GCM_PARAMS_RAW
        {
            Iv = (nint)Pinned.Ptr(_iv), IvLen = 12, IvBits = 96,
            Aad = (nint)Pinned.Ptr(_aad), AadLen = 16, TagBits = 128,
        };
        _m = Pinned.Alloc<CK_MECHANISM_RAW>();
        *_m = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_AES_GCM, Parameter = (nint)gcm, ParameterLen = (nuint)sizeof(CK_GCM_PARAMS_RAW) };
        _pPlain = Pinned.Ptr(_plaintext);
        _outCapacity = Size + 64;
        _pOut = Pinned.Ptr(Pinned.Bytes(_outCapacity));

        // A real ciphertext||tag for the decrypt benchmarks (SoftHSM verifies the tag).
        _ciphertext = Pinned.Bytes(Size + 16);
        _aes.Encrypt(NewGcm(), _plaintext).CopyTo(_ciphertext, 0);
        _pCipher = Pinned.Ptr(_ciphertext);
        Array.Copy(_ciphertext, Size, _tagOut, 0, 16);

        if (Raw_Encrypt() != Ck.CKR_OK || Raw_Decrypt() != Ck.CKR_OK)
            throw new InvalidOperationException("raw GCM sanity check failed");
        if (Backend == Backend.SoftHsm && !Wrapper_Decrypt().AsSpan().SequenceEqual(_plaintext))
            throw new InvalidOperationException("wrapper GCM round trip failed");
    }

    private Mechanism NewGcm() => new(CKM.CKM_AES_GCM, new CkmAesGcmParams(_iv, _aad, 128));

    [GlobalCleanup]
    public void Cleanup()
    {
        _aesGcm.Dispose();
        _f.Dispose();
    }

    [Benchmark(Baseline = true), BenchmarkCategory("Encrypt")]
    public nuint Raw_Encrypt()
    {
        nuint rv = _f.Raw.EncryptInit(_f.RawSession, _m, _rawKey);
        if (rv != 0) return rv;
        nuint len = (nuint)_outCapacity;
        return _f.Raw.Encrypt(_f.RawSession, _pPlain, (nuint)Size, _pOut, &len);
    }

    [Benchmark, BenchmarkCategory("Encrypt")]
    public byte[] Wrapper_Encrypt() => _aes.Encrypt(NewGcm(), _plaintext);

    [Benchmark, BenchmarkCategory("Encrypt")]
    public byte[] Wrapper_Encrypt_ReusedMechanism() => _aes.Encrypt(_reused, _plaintext);

    [Benchmark, BenchmarkCategory("Encrypt")]
    public void Algorithm_AesGcm_Encrypt() => _aesGcm.Encrypt(_iv, _plaintext, _ctOut, _tagOut, _aad);

    [Benchmark(Baseline = true), BenchmarkCategory("Decrypt")]
    public nuint Raw_Decrypt()
    {
        nuint rv = _f.Raw.DecryptInit(_f.RawSession, _m, _rawKey);
        if (rv != 0) return rv;
        nuint len = (nuint)_outCapacity;
        return _f.Raw.Decrypt(_f.RawSession, _pCipher, (nuint)(Size + 16), _pOut, &len);
    }

    [Benchmark, BenchmarkCategory("Decrypt")]
    public byte[] Wrapper_Decrypt() => _aes.Decrypt(NewGcm(), _ciphertext);

    [Benchmark, BenchmarkCategory("Decrypt")]
    public void Algorithm_AesGcm_Decrypt()
        => _aesGcm.Decrypt(_iv, _ciphertext.AsSpan(0, Size), _ciphertext.AsSpan(Size, 16), _ptOut, _aad);
}

public class Noop_AesGcm : AesGcmBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_AesGcm : AesGcmBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}

/// <summary><see cref="Noop_AesGcm"/> under a policy that does not read the key before each use.</summary>
public class Noop_AesGcmNoKeyInspection : AesGcmBenchmarks
{
    protected override Backend Backend => Backend.Noop;

    protected override bool InspectKeys => false;
}
