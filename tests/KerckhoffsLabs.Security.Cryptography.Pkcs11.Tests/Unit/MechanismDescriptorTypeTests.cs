using System.Text.RegularExpressions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// The typed constructor of <see cref="Mechanism"/> takes, for a standard mechanism whose parameter has a fixed
/// layout, only the <see cref="MechanismParameters"/> types that build that layout
/// (<see cref="MechanismDescriptor.ParameterTypes"/>). Any other is refused before anything is marshalled: a module
/// that reads the whole layout regardless of the length it is told would read a block of another type as its own.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed partial class MechanismDescriptorTypeTests
{
    // One instance of every parameter type the library ships, keyed by type. Each builds the layout of the
    // mechanisms that list it, so the block it marshals must be one of their lengths.
    private static Dictionary<Type, MechanismParameters> Samples(ParameterKeys keys)
    {
        Pkcs11Key pair = keys.Pair(0x10, 0x11);
        MechanismParameters[] samples =
        [
            new CkmAesCcmParams(16, new byte[12], default, 16),
            new CkmAesCtrParams(new byte[16]),
            new CkmAesGcmParams(new byte[12], default, 128),
            CkmCcmMessageParams.ForEncrypt(16, new byte[12], 16),
            new CkmChaCha20Params(new byte[4], 32, new byte[12], 96),
            new CkmEcdh1DeriveParams(CKD.CKD_NULL, new byte[65]),
            new CkmEddsaParams(phFlag: false),
            CkmGcmMessageParams.ForEncrypt(new byte[12], 16),
            new CkmHashPqcSignParams(CKM.CKM_SHA256),
            CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256),
            new CkmIke1ExtendedDeriveParams(CKM.CKM_SHA256_HMAC, pair, [0x01]),
            new CkmIke1PrfDeriveParams(CKM.CKM_SHA256_HMAC, pair, null, [0x01], [0x02], keyNumber: 0),
            new CkmIke2PrfPlusDeriveParams(CKM.CKM_SHA256_HMAC, pair, [0x01]),
            new CkmIkePrfDeriveParams(CKM.CKM_SHA256_HMAC, dataAsKey: false, rekey: false, [0x01], [0x02]),
            new CkmPkcs5Pbkd2Params(new byte[16], 1000, CKP.CKP_PKCS5_PBKD2_HMAC_SHA256, new byte[8]),
            new CkmPqcSignParams(),
            new CkmRc2CbcParams(128, new byte[8]),
            new CkmRc2Params(128),
            new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256),
            new CkmRsaPkcsPssParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256, 32),
            CkmSalsa20ChaCha20Poly1305MsgParams.ForEncrypt(new byte[12]),
            new CkmSalsa20ChaCha20Poly1305Params(new byte[12], default),
            new CkmSalsa20Params(new byte[8], new byte[8], 64),
            CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC).IterationCounter().Build(),
            new CkmX2RatchetInitializeParams([0x01], pair, pair, pair, encryptedHeader: false, curve: 1, CKM.CKM_AES_GCM, CKM.CKM_SHA256_HMAC),
            new CkmX2RatchetRespondParams([0x01], pair, pair, pair, encryptedHeader: false, curve: 1, CKM.CKM_AES_GCM, CKM.CKM_SHA256_HMAC),
            new CkmX3dhInitiateParams(CKM.CKM_SHA256_HMAC, pair, pair, [0x01], [0x02], pair, pair),
            new CkmX3dhRespondParams(CKM.CKM_SHA256_HMAC, [0x01], [0x02], [0x03], pair, [0x04]),
            new CkmXeddsaParams(CKM.CKM_SHA512),
        ];
        return samples.ToDictionary(p => p.GetType());
    }

    private static IEnumerable<(CKM Type, MechanismDescriptor Descriptor)> Described()
        => Enum.GetValues<CKM>().Distinct()
            .Select(t => (Type: t, Descriptor: MechanismDescriptors.For(t)))
            .Where(d => d.Descriptor is not null)
            .Select(d => (d.Type, d.Descriptor!.Value));

    private static Type[] LibraryParameterTypes()
        => [.. typeof(MechanismParameters).Assembly.GetTypes()
            .Where(t => t.IsSubclassOf(typeof(MechanismParameters)) && !t.IsAbstract)];

    // Every parameter type the library ships has a sample here, and serves at least one mechanism: one
    // left out of the table would be refused by every mechanism that has a layout, its own included.
    [Fact]
    public void EveryLibraryParameterType_HasASample_AndADescriptorThatTakesIt()
    {
        using var keys = new ParameterKeys();
        Dictionary<Type, MechanismParameters> samples = Samples(keys);
        HashSet<Type> listed = [.. Described().SelectMany(d => d.Descriptor.ParameterTypes)];

        foreach (Type type in LibraryParameterTypes())
        {
            Assert.True(samples.ContainsKey(type), $"{type.Name} has no sample in this test.");
            Assert.True(listed.Contains(type), $"{type.Name} is not the parameter type of any mechanism.");
        }
        Assert.Equal(LibraryParameterTypes().Length, samples.Count);
    }

    // Every pairing of a library parameter type with a described mechanism: the types it lists are taken and
    // build a block of a length the layout allows; any other is refused, naming the mechanism and what it takes.
    [Fact]
    public void EveryPairing_IsTakenExactlyWhenTheDescriptorListsTheType()
    {
        using var keys = new ParameterKeys();
        Dictionary<Type, MechanismParameters> samples = Samples(keys);
        int taken = 0, refused = 0;

        foreach ((CKM type, MechanismDescriptor descriptor) in Described())
        {
            foreach (MechanismParameters sample in samples.Values)
            {
                if (descriptor.Takes(type, sample))
                {
                    var mechanism = new Mechanism(type, sample);
                    using var scope = keys.NewScope();
                    int length = (int)(ulong)mechanism.Marshal(scope, out _).ParameterLen;
                    Assert.True(descriptor.Lengths.Contains(length),
                        $"{sample.GetType().Name} built {length} bytes for {type}, which takes {descriptor.What}.");
                    taken++;
                    continue;
                }

                var e = Assert.Throws<ArgumentException>(() => new Mechanism(type, sample));
                Assert.Equal("parameter", e.ParamName);
                Assert.StartsWith($"{type} takes ", e.Message, StringComparison.Ordinal);
                Assert.Contains(sample.GetType().Name, e.Message, StringComparison.Ordinal);
                foreach (Type expected in descriptor.ParameterTypes)
                    Assert.Contains(expected.Name, e.Message, StringComparison.Ordinal);
                if (descriptor.ParameterTypes.Length == 0)
                    Assert.Contains("raw bytes", e.Message, StringComparison.Ordinal);
                refused++;
            }
        }
        Assert.True(taken >= 60, $"Only {taken} pairings were taken.");
        Assert.True(refused > 5000, $"Only {refused} pairings were refused.");
    }

    // The examples that motivate the check: each of the two is the other's wrong-shaped block.
    [Fact]
    public void GcmParameters_OnRsaPss_AndPssParameters_OnAesGcm_AreRefused()
    {
        var gcmOnPss = Assert.Throws<ArgumentException>(
            () => new Mechanism(CKM.CKM_RSA_PKCS_PSS, new CkmAesGcmParams(new byte[12], default, 128)));
        Assert.Equal(
            "CKM_RSA_PKCS_PSS takes a CkmRsaPkcsPssParams as its parameter, not a CkmAesGcmParams. (Parameter 'parameter')",
            gcmOnPss.Message);

        var pssOnGcm = Assert.Throws<ArgumentException>(
            () => new Mechanism(CKM.CKM_AES_GCM, new CkmRsaPkcsPssParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256, 32)));
        Assert.Equal(
            "CKM_AES_GCM takes a CkmAesGcmParams or a CkmGcmMessageParams as its parameter, not a CkmRsaPkcsPssParams. (Parameter 'parameter')",
            pssOnGcm.Message);
    }

    // A mechanism whose parameter is a bare byte string still takes it raw, and refuses a parameter object.
    [Fact]
#pragma warning disable KLPKCS11009 // CBC with padding is legacy; only the constructor is exercised here.
    public void ByteStringParameter_IsTakenRaw_AndRefusedAsAParameterObject()
    {
        _ = new Mechanism(CKM.CKM_AES_CBC_PAD, new byte[16]);

        var e = Assert.Throws<ArgumentException>(
            () => new Mechanism(CKM.CKM_AES_CBC_PAD, new CkmAesGcmParams(new byte[12], default, 128)));
        Assert.Contains("CKM_AES_CBC_PAD takes a 16-byte IV as its parameter", e.Message, StringComparison.Ordinal);
        Assert.Contains("raw bytes", e.Message, StringComparison.Ordinal);
    }
#pragma warning restore KLPKCS11009

    // The SP 800-108 modes share one type but not one layout: feedback mode's struct is the larger.
    public static TheoryData<CKM, string> Sp800108Modes => new()
    {
        { CKM.CKM_SP800_108_COUNTER_KDF, "Counter" },
        { CKM.CKM_SP800_108_FEEDBACK_KDF, "Feedback" },
        { CKM.CKM_SP800_108_DOUBLE_PIPELINE_KDF, "DoublePipeline" },
    };

    [Theory]
    [MemberData(nameof(Sp800108Modes))]
    public void Sp800108Parameters_AreTakenOnlyByTheirOwnMode(CKM own, string mode)
    {
        Sp800108KdfBuilder builder = mode switch
        {
            "Counter" => CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC).IterationCounter(),
            "Feedback" => CkmSp800108KdfParams.Feedback(CKM.CKM_SHA256_HMAC).WithIV(new byte[32]),
            _ => CkmSp800108KdfParams.DoublePipeline(CKM.CKM_SHA256_HMAC),
        };
        CkmSp800108KdfParams parameters = builder.ByteArray([0x01]).Build();

        _ = new Mechanism(own, parameters);
        foreach (CKM other in (CKM[])[CKM.CKM_SP800_108_COUNTER_KDF, CKM.CKM_SP800_108_FEEDBACK_KDF, CKM.CKM_SP800_108_DOUBLE_PIPELINE_KDF])
        {
            if (other == own)
                continue;
            var e = Assert.Throws<ArgumentException>(() => new Mechanism(other, parameters));
            Assert.StartsWith($"{other} takes a CkmSp800108KdfParams built for {other} as its parameter", e.Message, StringComparison.Ordinal);
        }
    }

    // Vendor mechanisms, and standard ones this library has no layout for, take any parameter object.
    [Fact]
    public void VendorAndUndescribedMechanisms_TakeAnyParameter()
    {
        var pss = new CkmRsaPkcsPssParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256, 32);

        _ = new Mechanism(CKM.CKM_VENDOR_DEFINED, pss);
        _ = new Mechanism((CKM)0x80010036UL, pss);
        _ = new Mechanism((CKM)0x7FFF_FFF0UL, pss);
        Assert.Null(MechanismDescriptors.For(CKM.CKM_ML_KEM));
        _ = new Mechanism(CKM.CKM_ML_KEM, pss);
    }

    // A vendor descriptor is taken for a standard mechanism, and its block is held to the layout's length when
    // the mechanism is marshalled, as a raw block is in the constructor.
    [Fact]
    public void VendorParameters_OnAStandardMechanism_AreHeldToItsLength()
    {
        int pssLength = Pkcs11Marshal.SizeOf<CK_RSA_PKCS_PSS_PARAMS>();
        using var scope = new MechanismParameterScope();

        var fits = new Mechanism(CKM.CKM_RSA_PKCS_PSS, new Zeros(pssLength));
        Assert.Equal((ulong)pssLength, (ulong)fits.Marshal(scope, out _).ParameterLen);

        var shortBlock = new Mechanism(CKM.CKM_RSA_PKCS_PSS, new Zeros(pssLength - 1));
        var e = Assert.Throws<ArgumentException>(() => shortBlock.Marshal(scope, out _));
        Assert.StartsWith("CKM_RSA_PKCS_PSS takes a CK_RSA_PKCS_PSS_PARAMS", e.Message, StringComparison.Ordinal);
        Assert.Contains($"not {pssLength - 1} bytes", e.Message, StringComparison.Ordinal);

        // A vendor mechanism's block is the vendor's to lay out.
        var vendor = new Mechanism((CKM)0x80010036UL, new Zeros(3));
        Assert.Equal(3UL, (ulong)vendor.Marshal(scope, out _).ParameterLen);
    }

    private sealed class Zeros(int length) : VendorMechanismParameters
    {
        protected override void Describe(Pkcs11ParameterWriter writer) => writer.InlineBytes(new byte[length], length);
    }

    // === Completeness ==========================================================================================

    // Values the spec gives a mechanism as a plain value rather than a struct; they are passed as raw bytes.
    private static readonly HashSet<string> PlainValues = ["CK_VERSION", "CK_BYTE", "CK_OBJECT_HANDLE", "CK_MAC_GENERAL_PARAMS"];

    // The parameter structs this library has no MechanismParameters type for yet, and why. Their mechanisms take
    // the struct as raw bytes or through a VendorMechanismParameters, and refuse every library parameter type.
    private static readonly Dictionary<string, string> NotYetDescribed = new()
    {
        ["CK_EXTRACT_PARAMS"] = "CKM_EXTRACT_KEY_FROM_KEY: a single bit index; legacy and rarely implemented.",
        ["CK_RC2_MAC_GENERAL_PARAMS"] = "RC2 general-length MAC: legacy cipher.",
        ["CK_RC5_PARAMS"] = "RC5: legacy cipher no tested module implements.",
        ["CK_RC5_MAC_GENERAL_PARAMS"] = "RC5: legacy cipher no tested module implements.",
        ["CK_RC5_CBC_PARAMS"] = "RC5: legacy cipher no tested module implements.",
        ["CK_CAMELLIA_CTR_PARAMS"] = "Camellia CTR: no tested module implements it.",
        ["CK_TLS_MAC_PARAMS"] = "TLS record MAC: TLS mechanisms are not wrapped.",
        ["CK_RSA_AES_KEY_WRAP_PARAMS"] = "RSA-AES key wrap: holds a nested OAEP parameter pointer, not yet modelled.",
        ["CK_ECMQV_DERIVE_PARAMS"] = "ECMQV: patent-encumbered and rarely implemented.",
        ["CK_ECDH_AES_KEY_WRAP_PARAMS"] = "ECDH-AES key wrap: not yet modelled.",
        ["CK_X9_42_DH1_DERIVE_PARAMS"] = "X9.42 DH: rarely implemented.",
        ["CK_X9_42_DH2_DERIVE_PARAMS"] = "X9.42 DH: rarely implemented.",
        ["CK_X9_42_MQV_DERIVE_PARAMS"] = "X9.42 MQV: rarely implemented.",
        ["CK_KEA_DERIVE_PARAMS"] = "KEA: Fortezza-era, deprecated.",
        ["CK_DSA_PARAMETER_GEN_PARAM"] = "DSA domain parameter generation: DSA itself is deprecated (FIPS 186-5).",
        ["CK_DES_CBC_ENCRYPT_DATA_PARAMS"] = "DES key derivation by encryption: legacy cipher.",
        ["CK_AES_CBC_ENCRYPT_DATA_PARAMS"] = "Key derivation by encryption: not yet modelled.",
        ["CK_ARIA_CBC_ENCRYPT_DATA_PARAMS"] = "Key derivation by encryption: not yet modelled.",
        ["CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS"] = "Key derivation by encryption: not yet modelled.",
        ["CK_SEED_CBC_ENCRYPT_DATA_PARAMS"] = "Key derivation by encryption: not yet modelled.",
        ["CK_KEY_DERIVATION_STRING_DATA"] = "Key derivation from a data string: not yet modelled.",
        ["CK_SKIPJACK_PRIVATE_WRAP_PARAMS"] = "Skipjack: Fortezza-era, deprecated.",
        ["CK_SKIPJACK_RELAYX_PARAMS"] = "Skipjack: Fortezza-era, deprecated.",
        ["CK_PBE_PARAMS"] = "PKCS#5 v1 PBE: obsolete; PBKDF2 has CkmPkcs5Pbkd2Params.",
        ["CK_KEY_WRAP_SET_OAEP_PARAMS"] = "SET OAEP key wrap: obsolete.",
        ["CK_SSL3_MASTER_KEY_DERIVE_PARAMS"] = "SSL 3.0 and TLS key derivation: TLS mechanisms are not wrapped.",
        ["CK_SSL3_KEY_MAT_PARAMS"] = "SSL 3.0 and TLS key derivation: TLS mechanisms are not wrapped.",
        ["CK_TLS_PRF_PARAMS"] = "TLS PRF: TLS mechanisms are not wrapped.",
        ["CK_TLS12_MASTER_KEY_DERIVE_PARAMS"] = "TLS 1.2 key derivation: TLS mechanisms are not wrapped.",
        ["CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS"] = "TLS 1.2 key derivation: TLS mechanisms are not wrapped.",
        ["CK_TLS12_KEY_MAT_PARAMS"] = "TLS 1.2 key derivation: TLS mechanisms are not wrapped.",
        ["CK_TLS_KDF_PARAMS"] = "TLS KDF: TLS mechanisms are not wrapped.",
        ["CK_WTLS_MASTER_KEY_DERIVE_PARAMS"] = "WTLS: obsolete.",
        ["CK_WTLS_PRF_PARAMS"] = "WTLS: obsolete.",
        ["CK_WTLS_KEY_MAT_PARAMS"] = "WTLS: obsolete.",
        ["CK_CMS_SIG_PARAMS"] = "CMS signature mechanism: rarely implemented.",
        ["CK_KIP_PARAMS"] = "KIP: rarely implemented.",
        ["CK_OTP_PARAMS"] = "OTP mechanisms: not yet modelled.",
        ["CK_GOSTR3410_KEY_WRAP_PARAMS"] = "GOST R 34.10 key wrap: not yet modelled.",
        ["CK_GOSTR3410_DERIVE_PARAMS"] = "GOST R 34.10 derivation: not yet modelled.",
    };

    [GeneratedRegex(@"CK_[A-Z0-9_]+")]
    private static partial Regex StructName();

    // Every standard mechanism whose parameter is a struct either names the library type that builds it, or its
    // struct is listed above with the reason it has none. A plain value or byte string (an IV) is passed raw.
    [Fact]
    public void EveryStructParameter_HasALibraryType_OrIsListedAsNotYetDescribed()
    {
        HashSet<string> undescribed = [];
        foreach ((CKM type, MechanismDescriptor descriptor) in Described())
        {
            string[] structs = [.. StructName().Matches(descriptor.What).Select(m => m.Value)];
            if (descriptor.ParameterTypes.Length > 0 || structs.Length == 0 || structs.All(PlainValues.Contains))
                continue;
            foreach (string name in structs)
            {
                Assert.True(NotYetDescribed.ContainsKey(name), $"{type} takes a {name}, which has no parameter type and is not listed as not yet described.");
                undescribed.Add(name);
            }
        }

        // And the list shrinks when a type is added: every entry still names a struct with no type.
        Assert.Empty(NotYetDescribed.Keys.Except(undescribed));
    }
}
