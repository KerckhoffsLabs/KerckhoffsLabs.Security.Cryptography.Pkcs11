using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// <see cref="Pkcs11Key.TryEncrypt"/> / <see cref="Pkcs11Key.TryDecrypt"/> (CP-002, #199) into destinations
/// allocated once in setup. Same payloads as <see cref="AesGcmBenchmarks"/>; compare with its Wrapper_* and
/// Algorithm_* rows.
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory, BenchmarkLogicalGroupRule.ByParams)]
[CategoriesColumn]
public abstract class AesGcmTryBenchmarks
{
    protected abstract Backend Backend { get; }

    [Params(32, 1024, 65536, 1048576)]
    public int Size { get; set; }

    private BenchFixture _f = null!;
    private Pkcs11Key _aes = null!;
    private byte[] _iv = null!, _aad = null!, _plaintext = null!, _ciphertext = null!, _ctDest = null!, _ptDest = null!;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        _aes = _f.Session.GenerateAesKey(256, label: "bench-aes");
        _iv = Pinned.Bytes(12, 0x11);
        _aad = Pinned.Bytes(16, 0x22);
        _plaintext = Pinned.Bytes(Size, 0x33);
        _ctDest = new byte[Size + 16];
        _ptDest = new byte[Size + 16];   // ciphertext-sized: valid on modules that want output >= input (CP-004 question)
        _ciphertext = _aes.Encrypt(NewGcm(), _plaintext);
        if (Wrapper_TryEncrypt() != Size + 16 || Wrapper_TryDecrypt() != Size)
            throw new InvalidOperationException("Try* sanity check failed");
        if (Backend == Backend.SoftHsm && !_ptDest.AsSpan(0, Size).SequenceEqual(_plaintext))
            throw new InvalidOperationException("TryDecrypt round trip failed");
    }

    private Mechanism NewGcm() => new(CKM.CKM_AES_GCM, new CkmAesGcmParams(_iv, _aad, 128));

    [GlobalCleanup]
    public void Cleanup() => _f.Dispose();

    [Benchmark, BenchmarkCategory("Encrypt")]
    public int Wrapper_TryEncrypt()
    {
        if (!_aes.TryEncrypt(NewGcm(), _plaintext, _ctDest, out int written)) throw new InvalidOperationException();
        return written;
    }

    [Benchmark, BenchmarkCategory("Decrypt")]
    public int Wrapper_TryDecrypt()
    {
        if (!_aes.TryDecrypt(NewGcm(), _ciphertext, _ptDest, out int written)) throw new InvalidOperationException();
        return written;
    }
}

public class Noop_AesGcmTry : AesGcmTryBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_AesGcmTry : AesGcmTryBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
