using BenchmarkDotNet.Attributes;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// One-shot SHA-256: <see cref="Pkcs11Session.Digest"/> (known output length 32 → one C_Digest) and the
/// BCL-shaped <see cref="SHA256Pkcs11"/> (<c>HashAlgorithm.ComputeHash</c>: buffers the whole input in a
/// MemoryStream, then <c>ToArray()</c> and one Digest) vs. raw C_DigestInit + C_Digest.
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
public abstract unsafe class DigestBenchmarks
{
    protected abstract Backend Backend { get; }

    [Params(32, 1024, 65536, 1048576)]
    public int Size { get; set; }

    private BenchFixture _f = null!;
    private readonly Mechanism _sha256 = new(CKM.CKM_SHA256);
    private SHA256Pkcs11 _hashAlgorithm = null!;
    private byte[] _data = null!;
    private CK_MECHANISM_RAW* _m;
    private byte* _pData, _pOut;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        _hashAlgorithm = new SHA256Pkcs11(_f.Session);
        _data = Pinned.Bytes(Size, 0xA5);
        _pData = Pinned.Ptr(_data);
        _pOut = Pinned.Ptr(Pinned.Bytes(64));
        _m = Pinned.Alloc<CK_MECHANISM_RAW>();
        *_m = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_SHA256 };
        if (Raw_Digest() != Ck.CKR_OK) throw new InvalidOperationException("raw digest failed");
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _hashAlgorithm.Dispose();
        _f.Dispose();
    }

    [Benchmark(Baseline = true)]
    public nuint Raw_Digest()
    {
        nuint rv = _f.Raw.DigestInit(_f.RawSession, _m);
        if (rv != 0) return rv;
        nuint len = 64;
        return _f.Raw.Digest(_f.RawSession, _pData, (nuint)Size, _pOut, &len);
    }

    [Benchmark]
    public byte[] Wrapper_Digest() => _f.Session.Digest(_sha256, _data);

    [Benchmark]
    public byte[] Algorithm_SHA256Pkcs11_ComputeHash() => _hashAlgorithm.ComputeHash(_data);
}

public class Noop_Digest : DigestBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_Digest : DigestBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
