using BenchmarkDotNet.Attributes;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// Reading N attributes of an AES key: <see cref="Pkcs11Key.GetAttributeValue"/> (the public attribute
/// read; returns a ReadOnlyDisposableList of ObjectAttribute, disposed here) vs. raw C_GetAttributeValue.
/// <list type="bullet">
/// <item>Raw_OneCall (baseline): one call into pre-sized 64-byte buffers, as a caller who knows the
/// attributes' maximum sizes would make.</item>
/// <item>Raw_TwoCall: the generic length probe (pValue = NULL) then the fill — the same number of native
/// calls the wrapper makes, so Wrapper − Raw_TwoCall is the wrapper's per-call overhead and
/// Raw_TwoCall − Raw_OneCall is the cost of the extra round trip.</item>
/// </list>
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
public abstract unsafe class AttributeBenchmarks
{
    protected abstract Backend Backend { get; }

    private static readonly CKA[] All =
    [
        CKA.CKA_LABEL, CKA.CKA_CLASS, CKA.CKA_KEY_TYPE, CKA.CKA_ID, CKA.CKA_VALUE_LEN,
        CKA.CKA_TOKEN, CKA.CKA_PRIVATE, CKA.CKA_MODIFIABLE, CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE,
        CKA.CKA_ENCRYPT, CKA.CKA_DECRYPT, CKA.CKA_SIGN, CKA.CKA_VERIFY, CKA.CKA_WRAP,
        CKA.CKA_UNWRAP, CKA.CKA_DERIVE, CKA.CKA_LOCAL, CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE,
    ];

    [Params(1, 5, 20)]
    public int Count { get; set; }

    private BenchFixture _f = null!;
    private Pkcs11Key _key = null!;
    private CKA[] _types = null!;
    private nuint _rawKey;
    private CK_ATTRIBUTE_RAW* _t;
    private byte* _values;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        _key = _f.Session.GenerateAesKey(256, label: "bench-aes");
        _types = All[..Count];
        _rawKey = _f.RawFindOne("bench-aes", Ck.CKO_SECRET_KEY);
        _t = Pinned.Alloc<CK_ATTRIBUTE_RAW>(Count);
        _values = Pinned.Ptr(Pinned.Bytes(64 * Count));
        if (Raw_OneCall() != Ck.CKR_OK || Raw_TwoCall() != Ck.CKR_OK)
            throw new InvalidOperationException("raw attribute read failed");
        using var check = Wrapper_GetAttributeValue_Read();
        if (check.Count != Count) throw new InvalidOperationException("wrapper attribute read failed");
    }

    [GlobalCleanup]
    public void Cleanup() => _f.Dispose();

    [Benchmark(Baseline = true)]
    public nuint Raw_OneCall()
    {
        for (int i = 0; i < Count; i++)
            _t[i] = new CK_ATTRIBUTE_RAW { Type = (nuint)(ulong)_types[i], Value = (nint)(_values + 64 * i), ValueLen = 64 };
        return _f.Raw.GetAttributeValue(_f.RawSession, _rawKey, _t, (nuint)Count);
    }

    [Benchmark]
    public nuint Raw_TwoCall()
    {
        for (int i = 0; i < Count; i++)
            _t[i] = new CK_ATTRIBUTE_RAW { Type = (nuint)(ulong)_types[i] };
        nuint rv = _f.Raw.GetAttributeValue(_f.RawSession, _rawKey, _t, (nuint)Count);
        if (rv != 0) return rv;
        for (int i = 0; i < Count; i++)
            _t[i].Value = (nint)(_values + 64 * i);
        return _f.Raw.GetAttributeValue(_f.RawSession, _rawKey, _t, (nuint)Count);
    }

    [Benchmark]
    public int Wrapper_GetAttributeValue()
    {
        using var attributes = _key.GetAttributeValue(_types);
        return attributes.Count;
    }

    private ReadOnlyDisposableList<Objects.ObjectAttribute> Wrapper_GetAttributeValue_Read() => _key.GetAttributeValue(_types);
}

public class Noop_Attributes : AttributeBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_Attributes : AttributeBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
