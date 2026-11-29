using BenchmarkDotNet.Attributes;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// The dominant server pattern: open a private EC key by label, sign once, dispose the key.
/// The private key carries a CKA_ID and has a public companion with the same id (labelled differently). Since #410
/// the lookup is one search, its candidate read in one call, and the companion is resolved only when used (CP-008),
/// so signing never searches it. On the no-op module, under the default policy: 11 native calls (the search's 3,
/// 5 C_GetAttributeValue counting the key-strength read and the first use's CKA_ALWAYS_AUTHENTICATE, C_SignInit
/// and C_Sign ×2); run <c>--calls Noop_OpenKey</c>. Raw: C_FindObjectsInit/FindObjects/Final by label, then
/// C_SignInit + C_Sign.
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
public abstract unsafe class OpenKeyBenchmarks
{
    private const string Label = "ec-open";

    protected abstract Backend Backend { get; }

    private BenchFixture _f = null!;
    private readonly Mechanism _ecdsa = new(CKM.CKM_ECDSA);
    private byte[] _hash = null!;
    private byte* _pHash, _pOut;
    private CK_MECHANISM_RAW* _m;
    private CK_ATTRIBUTE_RAW* _t;
    private nuint* _handles;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        if (Backend == Backend.SoftHsm)
        {
            byte[] p256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
            byte[] id = [0x0E, 0xC0, 0x00, 0x01];
            using var pub = ObjectTemplate.ForPublicKey(CKK.CKK_EC).EcParams(p256).Verify().Id(id).Label(Label + "-pub").OnToken(false).Build();
            using var priv = ObjectTemplate.ForPrivateKey(CKK.CKK_EC).Sign().Sensitive().NonExtractable().Id(id).Label(Label).OnToken(false).Build();
            _f.Session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), pub, priv).Dispose();
        }
        _hash = Pinned.Bytes(32, 0x5A);
        _pHash = Pinned.Ptr(_hash);
        _pOut = Pinned.Ptr(Pinned.Bytes(512));
        _m = Pinned.Alloc<CK_MECHANISM_RAW>();
        *_m = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_ECDSA };
        byte[] label = Pinned.Bytes(Label.Length);
        System.Text.Encoding.ASCII.GetBytes(Label).CopyTo(label, 0);
        _t = Pinned.Alloc<CK_ATTRIBUTE_RAW>();
        *_t = new CK_ATTRIBUTE_RAW { Type = Ck.CKA_LABEL, Value = (nint)Pinned.Ptr(label), ValueLen = (nuint)label.Length };
        _handles = Pinned.Alloc<nuint>(16);
        if (Raw_FindByLabel_Sign() != Ck.CKR_OK) throw new InvalidOperationException("raw open+sign failed");
        if (Wrapper_OpenKey_Sign() == 0) throw new InvalidOperationException("wrapper open+sign failed");
    }

    [GlobalCleanup]
    public void Cleanup() => _f.Dispose();

    [Benchmark(Baseline = true)]
    public nuint Raw_FindByLabel_Sign()
    {
        nuint s = _f.RawSession, found;
        nuint rv = _f.Raw.FindObjectsInit(s, _t, 1);
        if (rv != 0) return rv;
        rv = _f.Raw.FindObjects(s, _handles, 16, &found);
        _f.Raw.FindObjectsFinal(s);
        if (rv != 0 || found == 0) return rv == 0 ? 1 : rv;
        rv = _f.Raw.SignInit(s, _m, _handles[0]);
        if (rv != 0) return rv;
        nuint len = 512;
        return _f.Raw.Sign(s, _pHash, 32, _pOut, &len);
    }

    [Benchmark]
    public int Wrapper_OpenKey_Sign()
    {
        using Pkcs11Key key = _f.Session.OpenKey(Label);
        return key.Sign(_ecdsa, _hash).Length;
    }
}

public class Noop_OpenKey : OpenKeyBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_OpenKey : OpenKeyBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
