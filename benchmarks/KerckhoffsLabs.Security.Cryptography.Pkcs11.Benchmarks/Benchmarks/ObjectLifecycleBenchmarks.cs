using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// Object creation with templates; every iteration destroys what it created (so SoftHSM's object store
/// stays the same size).
/// <list type="bullet">
/// <item>GenerateAesKey: raw C_GenerateKey (7-attribute template built once) + C_DestroyObject vs.
/// <see cref="Pkcs11Session.GenerateAesKey"/> (builds its template per call, enforces policy, appends
/// secure defaults, hydrates the key with C_GetAttributeValue) and <see cref="Pkcs11Session.GenerateKey"/>
/// with a template built once.</item>
/// <item>ImportKey: raw C_CreateObject vs. <see cref="Pkcs11Session.ImportKey"/> with a template built per
/// call through the fluent builder (the realistic shape: the key value changes per import).</item>
/// </list>
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory)]
[CategoriesColumn]
public abstract unsafe class ObjectLifecycleBenchmarks
{
    protected abstract Backend Backend { get; }

    private BenchFixture _f = null!;
    private ObjectTemplate _aesTemplate = null!;
    private readonly Mechanism _aesKeyGen = new(CKM.CKM_AES_KEY_GEN);
    private byte[] _keyValue = null!;
    private CK_ATTRIBUTE_RAW* _genTemplate, _importTemplate;
    private CK_MECHANISM_RAW* _mKeyGen;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        _aesTemplate = ObjectTemplate.ForSecretKey(CKK.CKK_AES).ValueLen(32).Sensitive().NonExtractable()
            .Encrypt().Decrypt().OnToken(false).Build();
        _keyValue = Pinned.Bytes(32, 0x42);

        var cls = Pinned.Alloc<nuint>(); *cls = Ck.CKO_SECRET_KEY;
        var kt = Pinned.Alloc<nuint>(); *kt = Ck.CKK_AES;
        var len = Pinned.Alloc<nuint>(); *len = 32;
        var t = Pinned.Alloc<byte>(); *t = 1;
        var f = Pinned.Alloc<byte>(); *f = 0;
        _genTemplate = Pinned.Alloc<CK_ATTRIBUTE_RAW>(7);
        _genTemplate[0] = new() { Type = Ck.CKA_CLASS, Value = (nint)cls, ValueLen = 8 };
        _genTemplate[1] = new() { Type = Ck.CKA_KEY_TYPE, Value = (nint)kt, ValueLen = 8 };
        _genTemplate[2] = new() { Type = Ck.CKA_VALUE_LEN, Value = (nint)len, ValueLen = 8 };
        _genTemplate[3] = new() { Type = Ck.CKA_TOKEN, Value = (nint)f, ValueLen = 1 };
        _genTemplate[4] = new() { Type = Ck.CKA_SENSITIVE, Value = (nint)t, ValueLen = 1 };
        _genTemplate[5] = new() { Type = Ck.CKA_EXTRACTABLE, Value = (nint)f, ValueLen = 1 };
        _genTemplate[6] = new() { Type = Ck.CKA_ENCRYPT, Value = (nint)t, ValueLen = 1 };
        _importTemplate = Pinned.Alloc<CK_ATTRIBUTE_RAW>(7);
        for (int i = 0; i < 7; i++) _importTemplate[i] = _genTemplate[i];
        _importTemplate[2] = new() { Type = Ck.CKA_VALUE, Value = (nint)Pinned.Ptr(_keyValue), ValueLen = 32 };
        _mKeyGen = Pinned.Alloc<CK_MECHANISM_RAW>();
        *_mKeyGen = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_AES_KEY_GEN };

        if (Raw_GenerateKey_Destroy() != Ck.CKR_OK || Raw_CreateObject_Destroy() != Ck.CKR_OK)
            throw new InvalidOperationException("raw object lifecycle failed");
        Wrapper_GenerateAesKey_Destroy();
        Wrapper_ImportKey_Destroy();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _aesTemplate.Dispose();
        _f.Dispose();
    }

    [Benchmark(Baseline = true), BenchmarkCategory("GenerateAesKey")]
    public nuint Raw_GenerateKey_Destroy()
    {
        nuint h;
        nuint rv = _f.Raw.GenerateKey(_f.RawSession, _mKeyGen, _genTemplate, 7, &h);
        if (rv != 0) return rv;
        return _f.Raw.DestroyObject(_f.RawSession, h);
    }

    [Benchmark, BenchmarkCategory("GenerateAesKey")]
    public void Wrapper_GenerateAesKey_Destroy()
    {
        using var key = _f.Session.GenerateAesKey();
        key.Destroy();
    }

    [Benchmark, BenchmarkCategory("GenerateAesKey")]
    public void Wrapper_GenerateKey_PrebuiltTemplate_Destroy()
    {
        using var key = _f.Session.GenerateKey(_aesKeyGen, _aesTemplate);
        key.Destroy();
    }

    [Benchmark(Baseline = true), BenchmarkCategory("ImportKey")]
    public nuint Raw_CreateObject_Destroy()
    {
        nuint h;
        nuint rv = _f.Raw.CreateObject(_f.RawSession, _importTemplate, 7, &h);
        if (rv != 0) return rv;
        return _f.Raw.DestroyObject(_f.RawSession, h);
    }

    [Benchmark, BenchmarkCategory("ImportKey")]
    public void Wrapper_ImportKey_Destroy()
    {
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES).Value(_keyValue).Sensitive().NonExtractable()
            .Encrypt().Decrypt().OnToken(false).Build();
        using var key = _f.Session.ImportKey(template);
        key.Destroy();
    }
}

public class Noop_ObjectLifecycle : ObjectLifecycleBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_ObjectLifecycle : ObjectLifecycleBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}

/// <summary>
/// EC P-256 key-pair generation through <see cref="Pkcs11Session.GenerateEcSigningKeyPair"/> (+ Destroy). No raw
/// baseline: on SoftHSM the module's own cost (EC keygen, ~ms) dominates; on the no-op module the number
/// is the wrapper's whole cost (templates, policy, defaults, hydration).
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
public abstract class KeyPairBenchmarks
{
    protected abstract Backend Backend { get; }

    private BenchFixture _f = null!;

    [GlobalSetup]
    public void Setup() => _f = BenchFixture.Open(Backend);

    [GlobalCleanup]
    public void Cleanup() => _f.Dispose();

    [Benchmark]
    public void Wrapper_GenerateEcSigningKeyPair_Destroy()
    {
        using var key = _f.Session.GenerateEcSigningKeyPair();
        key.Destroy();
    }
}

public class Noop_KeyPair : KeyPairBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[ShortRunJob]
public class SoftHsm_KeyPair : KeyPairBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
