using System.Text;
using BenchmarkDotNet.Attributes;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// Searching for N matching AES keys by label.
/// <list type="bullet">
/// <item>Raw (baseline): C_FindObjectsInit + C_FindObjects (batch 1024) + C_FindObjectsFinal; handles only.</item>
/// <item>Wrapper_FindObjects: <see cref="Pkcs11Session.FindObjects"/> — also hydrates every handle into a
/// Pkcs11Object (one C_GetAttributeValue size probe + fill per object, CKA_CLASS/LABEL/ID).</item>
/// <item>Wrapper_FindKeys: <see cref="Pkcs11Session.FindKeys"/> — hydrates into Pkcs11Key
/// (CKA_CLASS/KEY_TYPE/LABEL/ID per object).</item>
/// </list>
/// The filter template is built once (reused), as a caller searching repeatedly would.
/// <item>Wrapper_FindKeys_PrivateFilter: N private EC keys with a CKA_ID (and N public companions), resolved only
/// when used (CP-008): no companion search here. Each wrapper row is 3 + 2N native calls on the no-op module.</item>
/// SoftHSM: N session AES keys created in setup with a raw C_GenerateKey, plus N EC key pairs sharing a CKA_ID.
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
public abstract unsafe class FindBenchmarks
{
    protected abstract Backend Backend { get; }

    [Params(1, 100, 1000)]
    public int Objects { get; set; }

    private BenchFixture _f = null!;
    private ObjectTemplate _filter = null!;
    private ObjectTemplate _privateFilter = null!;
    private CK_ATTRIBUTE_RAW* _t;
    private nuint* _handles;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        _f.SetNoopFindCount(Objects);
        if (Backend == Backend.SoftHsm)
        {
            CreateSoftHsmKeys();
            CreateSoftHsmPairs();
        }
        // Private EC keys that carry a CKA_ID, each with a public companion of the same id. CKA_TOKEN=false keeps
        // the persistent "coldstart" token key out of the SoftHSM result; the no-op module ignores it.
        _privateFilter = ObjectTemplate.Empty()
            .Attribute(Common.CKA.CKA_CLASS, (ulong)Common.CKO.CKO_PRIVATE_KEY)
            .Attribute(Common.CKA.CKA_TOKEN, false)
            .Build();

        _filter = ObjectTemplate.Empty().Label("find").Build();
        byte[] label = Pinned.Bytes(4);
        Encoding.ASCII.GetBytes("find").CopyTo(label, 0);
        _t = Pinned.Alloc<CK_ATTRIBUTE_RAW>();
        *_t = new CK_ATTRIBUTE_RAW { Type = Ck.CKA_LABEL, Value = (nint)Pinned.Ptr(label), ValueLen = 4 };
        _handles = Pinned.Alloc<nuint>(1024);

        if (Raw_FindObjects() != Objects) throw new InvalidOperationException("raw find count mismatch");
        if (Wrapper_FindKeys() != Objects) throw new InvalidOperationException("wrapper find count mismatch");
        if (Wrapper_FindKeys_PrivateFilter() != Objects) throw new InvalidOperationException("private-filter find count mismatch");
    }

    private void CreateSoftHsmKeys()
    {
        nuint cls = Ck.CKO_SECRET_KEY, keyType = Ck.CKK_AES, len = 32;
        byte f = 0, t = 1;
        byte[] label = Encoding.ASCII.GetBytes("find");
        fixed (byte* pl = label)
        {
            CK_ATTRIBUTE_RAW* a = stackalloc CK_ATTRIBUTE_RAW[7];
            a[0] = new() { Type = Ck.CKA_CLASS, Value = (nint)(&cls), ValueLen = (nuint)sizeof(nuint) };
            a[1] = new() { Type = Ck.CKA_KEY_TYPE, Value = (nint)(&keyType), ValueLen = (nuint)sizeof(nuint) };
            a[2] = new() { Type = Ck.CKA_VALUE_LEN, Value = (nint)(&len), ValueLen = (nuint)sizeof(nuint) };
            a[3] = new() { Type = Ck.CKA_LABEL, Value = (nint)pl, ValueLen = (nuint)label.Length };
            a[4] = new() { Type = Ck.CKA_TOKEN, Value = (nint)(&f), ValueLen = 1 };
            a[5] = new() { Type = Ck.CKA_SENSITIVE, Value = (nint)(&t), ValueLen = 1 };
            a[6] = new() { Type = Ck.CKA_EXTRACTABLE, Value = (nint)(&f), ValueLen = 1 };
            var m = new CK_MECHANISM_RAW { Mechanism = Ck.CKM_AES_KEY_GEN };
            for (int i = 0; i < Objects; i++)
            {
                nuint h;
                RawCryptoki.Check(_f.Raw.GenerateKey(_f.RawSession, &m, a, 7, &h), "C_GenerateKey");
            }
        }
    }

    private void CreateSoftHsmPairs()
    {
        byte[] p256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        var mechanism = new Mechanism(Common.CKM.CKM_EC_KEY_PAIR_GEN);
        for (int i = 0; i < Objects; i++)
        {
            byte[] id = [(byte)(i >> 24), (byte)(i >> 16), (byte)(i >> 8), (byte)i];
            using var pub = ObjectTemplate.ForPublicKey(Common.CKK.CKK_EC).EcParams(p256).Verify().Id(id).OnToken(false).Build();
            using var priv = ObjectTemplate.ForPrivateKey(Common.CKK.CKK_EC).Sign().Sensitive().NonExtractable().Id(id).OnToken(false).Build();
            _f.Session.GenerateKeyPair(mechanism, pub, priv).Dispose();
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _privateFilter.Dispose();
        _filter.Dispose();
        _f.Dispose(); // closing the raw session destroys its session objects
    }

    [Benchmark(Baseline = true)]
    public int Raw_FindObjects()
    {
        nuint s = _f.RawSession;
        if (_f.Raw.FindObjectsInit(s, _t, 1) != 0) return -1;
        int total = 0;
        nuint found;
        do
        {
            if (_f.Raw.FindObjects(s, _handles, 1024, &found) != 0) return -1;
            total += (int)found;
        } while (found == 1024);
        _f.Raw.FindObjectsFinal(s);
        return total;
    }

    [Benchmark]
    public int Wrapper_FindObjects()
    {
        using var found = _f.Session.FindObjects(_filter);
        return found.Count;
    }

    [Benchmark]
    public int Wrapper_FindKeys()
    {
        using var found = _f.Session.FindKeys(_filter);
        return found.Count;
    }

    /// <summary>N private EC keys with CKA_ID; their public companions are resolved only when used (CP-008).</summary>
    [Benchmark]
    public int Wrapper_FindKeys_PrivateFilter()
    {
        using var found = _f.Session.FindKeys(_privateFilter);
        return found.Count;
    }
}

public class Noop_Find : FindBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_Find : FindBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
