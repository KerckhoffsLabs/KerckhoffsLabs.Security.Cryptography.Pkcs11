using System.Reflection;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.KeyMaterial;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

// ML-KEM encapsulation-key import is an evaluation-only BCL API.
#pragma warning disable SYSLIB5006

#pragma warning disable KLPKCS11012 // the export opt-in is the subject under test

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Policy;

/// <summary>
/// An explicit, per-kind <see cref="KeyMaterialExportRule.Allow"/> opt-in over <c>Recommended</c> must make
/// the library's own read-back paths work, and nothing else: the extractable, non-sensitive template (and,
/// for ECDH, the <c>CKD_NULL</c> derivation) such a path creates is judged by the export rule for its kind,
/// while the same template or derivation coming from a caller is still judged by the template and KDF rules.
/// Runs against the in-process <see cref="ManagedSoftToken"/>.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class KeyMaterialExportOptInTests
{
    private static readonly HashAlgorithmName Sha256 = HashAlgorithmName.SHA256;
    private static readonly byte[] Ikm = Convert.FromHexString("0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B");
    private static readonly byte[] Salt = Convert.FromHexString("000102030405060708090A0B0C");
    private static readonly byte[] Info = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9");

    private static readonly KeyMaterialExportKind[] AllKinds =
        [KeyMaterialExportKind.KdfOutput, KeyMaterialExportKind.EcdhSharedSecret, KeyMaterialExportKind.KemSharedSecret];

    // Every scoped kind must name its scope. The tests that are not about scopes use the widest private-key scope and
    // the NeverProtected base-key scope, so only the kind decides.
    private static KdfBaseKeyScope? KdfScopeFor(KeyMaterialExportKind[] kinds, KdfBaseKeyScope scope) =>
        kinds.Contains(KeyMaterialExportKind.KdfOutput) ? scope : null;

    private static PrivateKeyScope? PrivateScopeFor(KeyMaterialExportKind[] kinds, PrivateKeyScope scope) =>
        kinds.Any(k => k is KeyMaterialExportKind.EcdhSharedSecret or KeyMaterialExportKind.KemSharedSecret) ? scope : null;

    private static ICryptoPolicy OptIn(params KeyMaterialExportKind[] kinds) =>
        OptIn(KdfBaseKeyScope.NeverProtected, PrivateKeyScope.Any, kinds);

    private static ICryptoPolicy OptIn(KdfBaseKeyScope kdfBaseKeys, params KeyMaterialExportKind[] kinds) =>
        OptIn(kdfBaseKeys, PrivateKeyScope.Any, kinds);

    private static ICryptoPolicy OptIn(PrivateKeyScope privateKeys, params KeyMaterialExportKind[] kinds) =>
        OptIn(KdfBaseKeyScope.NeverProtected, privateKeys, kinds);

    private static ICryptoPolicy OptIn(KdfBaseKeyScope kdfBaseKeys, PrivateKeyScope privateKeys, KeyMaterialExportKind[] kinds) =>
        CryptoPolicy.Recommended.ToBuilder("Opt-in")
            .WithKeyMaterialExportRule(KeyMaterialExportRule.Allow(
                kinds, "test", KdfScopeFor(kinds, kdfBaseKeys), PrivateScopeFor(kinds, privateKeys)))
            .Build();

    private static void WithSession(ICryptoPolicy policy, Action<Pkcs11Session> body)
    {
        using var library = ManagedToken.NewLibrary(policy);
        using var session = ManagedToken.OpenSession(library);
        body(session);
    }

    private static int SecretKeyCount(Pkcs11Session session)
    {
        using var filter = ObjectTemplate.Empty().Attribute(CKA.CKA_CLASS, (ulong)CKO.CKO_SECRET_KEY).Build();
        using var keys = session.FindKeys(filter);
        return keys.Count;
    }

    private static Pkcs11Key ImportIkm(Pkcs11Session session)
    {
        using var tpl = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).Value(Ikm).Derive().Build();
        return session.ImportKey(tpl);
    }

    private static Pkcs11Key GenerateMlKem(Pkcs11Session session, bool onToken = false)
    {
        using var pub = ObjectTemplate.ForPublicKey(CKK.CKK_ML_KEM)
            .Attribute(CKA.CKA_ENCAPSULATE, true)
            .Attribute(CKA.CKA_PARAMETER_SET, (ulong)CkpMlKem.CKP_ML_KEM_768).OnToken(onToken).Build();
        using var priv = ObjectTemplate.ForPrivateKey(CKK.CKK_ML_KEM)
            .Attribute(CKA.CKA_DECAPSULATE, true).OnToken(onToken).Build();
        return session.GenerateKeyPair(new Mechanism(CKM.CKM_ML_KEM_KEY_PAIR_GEN), pub, priv);
    }

    private static Mechanism HkdfMechanism() =>
        new(CKM.CKM_HKDF_DERIVE, CkmHkdfParams.WithSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, Salt, Info));

    // A fresh P-256 peer's point, encoded as DeriveRawSecret hands it to CK_ECDH1_DERIVE_PARAMS.
    private static byte[] PeerPoint()
    {
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ECParameters p = peer.ExportParameters(includePrivateParameters: false);
        return EcPointEncoding.Encode(p.Q.X!, p.Q.Y!);
    }

    // === An allowed kind covers its own read-back ==============================================

    [Fact]
    public void KdfOutputAllowed_HkdfBytes_Succeeds() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var ikm = ImportIkm(session);

        byte[] okm = HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info);

        Assert.Equal(HKDF.DeriveKey(Sha256, Ikm, 32, Salt, Info), okm);
    });

    [Fact]
    public void EcdhAllowed_DeriveRawSecret_Succeeds() => WithSession(OptIn(KeyMaterialExportKind.EcdhSharedSecret), session =>
    {
        using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var alicePublic = ECDiffieHellman.Create();
        alicePublic.ImportSubjectPublicKeyInfo(alice.Export(Pkcs11KeyBlobFormat.SubjectPublicKeyInfo), out _);

        byte[] z = alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo());

        Assert.Equal(bob.DeriveRawSecretAgreement(alicePublic.PublicKey), z);
    });

    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void KemAllowed_MLKemDecapsulate_Succeeds() => WithSession(OptIn(KeyMaterialExportKind.KemSharedSecret), session =>
    {
        using var key = GenerateMlKem(session);
        using var mlkem = new MLKemPkcs11(key);
        using var sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, mlkem.ExportEncapsulationKey());
        sender.Encapsulate(out byte[] ciphertext, out byte[] expected);

        Assert.Equal(expected, mlkem.Decapsulate(ciphertext));
    });

    // === Another kind does not ===================================================================

    [Fact]
    public void OnlyKdfOutputAllowed_DeriveRawSecret_Throws() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        var e = Assert.Throws<CryptoPolicyViolationException>(() => alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo()));

        Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.IsType<KeyMaterialExportRequest>(e.Request).Kind);
    });

    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void OnlyKdfOutputAllowed_MLKemDecapsulate_Throws() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var key = GenerateMlKem(session);
        using var mlkem = new MLKemPkcs11(key);
        using var sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, mlkem.ExportEncapsulationKey());
        sender.Encapsulate(out byte[] ciphertext, out _);

        var e = Assert.Throws<CryptoPolicyViolationException>(() => mlkem.Decapsulate(ciphertext));

        Assert.Equal(KeyMaterialExportKind.KemSharedSecret, Assert.IsType<KeyMaterialExportRequest>(e.Request).Kind);
    });

    // === A caller cannot ride on the opt-in ======================================================

    [Fact]
    public void ExportAllowed_CallerNonSensitiveTemplate_StillRefused() => WithSession(OptIn(AllKinds), session =>
    {
        using var ikm = ImportIkm(session);
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Sensitive(false).Build();

        var e = Assert.Throws<CryptoPolicyViolationException>(() => ikm.Derive(HkdfMechanism(), template));

        Assert.Null(Assert.IsType<KeyTemplateRequest>(e.Request).ReadBackFor);
    });

    // The exact template DeriveRawSecret uses, and a sensitive working key: a caller's CKD_NULL derive is
    // refused by the KDF rule either way.
    public static TheoryData<bool> ReadBackShapedTemplate => [true, false];

    [Theory]
    [MemberData(nameof(ReadBackShapedTemplate))]
    public void ExportAllowed_CallerCkdNullDerive_StillRefused(bool readBackShaped) => WithSession(OptIn(AllKinds), session =>
    {
        using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        var mechanism = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint()));
        using var template = readBackShaped
            ? ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Extractable().Sensitive(false).Build()
            : ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Sign().Build();

        var e = Assert.Throws<CryptoPolicyViolationException>(() => alice.Derive(mechanism, template));

        var request = Assert.IsType<KeyAgreementKdfRequest>(e.Request);
        Assert.Equal(CKD.CKD_NULL, request.Kdf);
        Assert.Null(request.ReadBackFor);
    });

    [Fact]
    public void Recommended_HkdfBytes_StillRefused() => WithSession(CryptoPolicy.Recommended, session =>
    {
        using var ikm = ImportIkm(session);

        Assert.Throws<CryptoPolicyViolationException>(() => HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info));
    });

    // === What a custom policy sees ===============================================================

    // Allows everything and records every request.
    private sealed class RecordingPolicy : ICryptoPolicy
    {
        public List<PolicyRequest> Seen { get; } = [];
        public string Name => "Recording";
        public bool AllowsOverride => false;
        public PolicyDecision Evaluate(PolicyRequest request)
        {
            Seen.Add(request);
            return PolicyDecision.Allow;
        }
    }

    [Fact]
    public void CustomPolicy_SeesReadBackFor()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            policy.Seen.Clear();

            HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info);

            KeyTemplateRequest readBack = Assert.Single(policy.Seen.OfType<KeyTemplateRequest>(), r => r.ReadBackFor is not null);
            Assert.Equal(KeyMaterialExportKind.KdfOutput, readBack.ReadBackFor);

            policy.Seen.Clear();
            using var aes = session.GenerateAesKey();

            Assert.NotEmpty(policy.Seen.OfType<KeyTemplateRequest>());
            Assert.All(policy.Seen.OfType<KeyTemplateRequest>(), r => Assert.Null(r.ReadBackFor));
        });
    }

    [Fact]
    public void CustomPolicy_SeesReadBackForOnTheEcdhKdf()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            policy.Seen.Clear();

            alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo());

            Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.Single(policy.Seen.OfType<KeyAgreementKdfRequest>()).ReadBackFor);
            Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.Single(policy.Seen.OfType<KeyTemplateRequest>()).ReadBackFor);

            policy.Seen.Clear();
            using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Extractable().Sensitive(false).Build();
            using var derived = alice.Derive(new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint())), template);

            Assert.Null(Assert.Single(policy.Seen.OfType<KeyAgreementKdfRequest>()).ReadBackFor);
            Assert.Null(Assert.Single(policy.Seen.OfType<KeyTemplateRequest>()).ReadBackFor);
        });
    }

    // === ML-KEM, where the platform cannot run it ================================================

    // MLKemPkcs11 over a fake ML-KEM-768 key whose module answers attribute reads only, so every policy
    // check runs and the token call then fails. Runs whether or not the platform supports ML-KEM.
    private static void WithFakeMlKem(ICryptoPolicy policy, bool publicOnly, Action<MLKemPkcs11> body)
    {
        using var key = FakeKeys.Create(CKK.CKK_ML_KEM, ca => ca switch
        {
            CKA.CKA_PARAMETER_SET => (CKR.CKR_OK, BitConverter.GetBytes((ulong)CkpMlKem.CKP_ML_KEM_768).AsSpan(0, UnmanagedMemory.NativeULongSize).ToArray()),
            _ => (CKR.CKR_ATTRIBUTE_TYPE_INVALID, null),
        }, policy, publicOnly: publicOnly);
        using var mlkem = new MLKemPkcs11(key);
        body(mlkem);
    }

    private static readonly Dictionary<string, (bool PublicOnly, Action<MLKemPkcs11> Run)> KemReadBacks = new()
    {
        ["Encapsulate"] = (true, k => k.Encapsulate(out _, out _)),
        ["Decapsulate"] = (false, k => k.Decapsulate(new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes])),
    };

    private static void AssertModuleRefused(Action call)
        => Assert.Equal(CKR.CKR_FUNCTION_NOT_SUPPORTED, Assert.ThrowsAny<Pkcs11Exception>(call).ReturnValue);

    public static TheoryData<string> KemReadBackNames() => [.. KemReadBacks.Keys];

    [Theory]
    [MemberData(nameof(KemReadBackNames))]
    public void KemReadBack_TemplateIsTaggedKemSharedSecret(string call)
    {
        var policy = new RecordingPolicy();
        (bool publicOnly, Action<MLKemPkcs11> run) = KemReadBacks[call];

        WithFakeMlKem(policy, publicOnly, mlkem => AssertModuleRefused(() => run(mlkem)));

        KeyTemplateRequest template = Assert.Single(policy.Seen.OfType<KeyTemplateRequest>());
        Assert.Equal(KeyMaterialExportKind.KemSharedSecret, template.ReadBackFor);
    }

    [Theory]
    [MemberData(nameof(KemReadBackNames))]
    public void KemAllowed_KemReadBack_PassesThePolicy(string call)
    {
        (bool publicOnly, Action<MLKemPkcs11> run) = KemReadBacks[call];

        // Past every policy check: the fake module, not the policy, refuses.
        WithFakeMlKem(OptIn(KeyMaterialExportKind.KemSharedSecret), publicOnly, mlkem => AssertModuleRefused(() => run(mlkem)));
    }

    // === Pkcs11Key.DeriveBytes =====================================================================

    private static readonly byte[] Label = "label"u8.ToArray();
    private static readonly byte[] Context = "context"u8.ToArray();

    [Fact]
    public void DeriveBytes_KdfOutputAllowed_Hkdf_MatchesBcl() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var ikm = ImportIkm(session);

        byte[] okm = ikm.DeriveBytes(HkdfMechanism(), 42);

        Assert.Equal(HKDF.DeriveKey(Sha256, Ikm, 42, Salt, Info), okm);
    });

    // A token that ignores CKA_VALUE_LEN hands back more or less than the caller asked for; the read-back
    // must refuse it rather than return a truncated or oversized key.
    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void DeriveBytes_TokenReturnsWrongLength_ThrowsCryptographicException(int skew)
    {
        var token = new ManagedSoftToken();
        using var library = token.Load(new Pkcs11LibraryOptions { Policy = OptIn(KeyMaterialExportKind.KdfOutput) });
        using var session = ManagedToken.OpenSession(library);
        using var ikm = ImportIkm(session);
        token.ValueLengthSkew = skew;

        Assert.Throws<Pkcs11ModuleContractException>(() => ikm.DeriveBytes(HkdfMechanism(), 42));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void HkdfDeriveKey_TokenReturnsWrongLength_ThrowsCryptographicException(int skew)
    {
        var token = new ManagedSoftToken();
        using var library = token.Load(new Pkcs11LibraryOptions { Policy = OptIn(KeyMaterialExportKind.KdfOutput) });
        using var session = ManagedToken.OpenSession(library);
        using var ikm = ImportIkm(session);
        token.ValueLengthSkew = skew; // after the import, whose CKA_VALUE read is not under test

        Assert.Throws<Pkcs11ModuleContractException>(() => HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info));
    }

    [Fact]
    public void DeriveBytes_Sp800108Counter_TokenReturnsWrongLength_Throws()
    {
        var token = new ManagedSoftToken();
        using var library = token.Load(new Pkcs11LibraryOptions { Policy = OptIn(KeyMaterialExportKind.KdfOutput) });
        using var session = ManagedToken.OpenSession(library);
        using var ikm = ImportIkm(session);
        token.ValueLengthSkew = 1;
        var mechanism = new Mechanism(CKM.CKM_SP800_108_COUNTER_KDF,
            CkmSp800108KdfParams.CounterModeHmac(CKM.CKM_SHA256_HMAC, Label, Context));

        Assert.Throws<Pkcs11ModuleContractException>(() => ikm.DeriveBytes(mechanism, 32));
    }

    [Fact]
    public void DeriveBytes_KdfOutputAllowed_Sp800108Counter_MatchesBcl() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var ikm = ImportIkm(session);
        var mechanism = new Mechanism(CKM.CKM_SP800_108_COUNTER_KDF,
            CkmSp800108KdfParams.CounterModeHmac(CKM.CKM_SHA256_HMAC, Label, Context));

        byte[] okm = ikm.DeriveBytes(mechanism, 32);

        Assert.Equal(SP800108HmacCounterKdf.DeriveBytes(Ikm, Sha256, Label, Context, 32), okm);
    });

    // Review Focus 1: DeriveBytes is the KdfOutput read-back, so a key-agreement mechanism handed to it must
    // never come back as Z. It is refused as the caller's argument, before the policy sees anything.
    [Fact]
    public void DeriveBytes_EcdhMechanism_ThrowsArgumentException()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            var mechanism = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint()));
            policy.Seen.Clear();

            var e = Assert.Throws<ArgumentException>(() => alice.DeriveBytes(mechanism, 32));

            Assert.Equal("mechanism", e.ParamName);
            Assert.Empty(policy.Seen);
        });

        // And under the KdfOutput opt-in, the policy that would otherwise let a KdfOutput read-back through.
        WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            var mechanism = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint()));

            Assert.Throws<ArgumentException>(() => alice.DeriveBytes(mechanism, 32));
        });
    }

    // GenerateBytes is the password-KDF read-back: a key-generation mechanism handed to it must never come back as
    // a fresh key's value. It is refused as the caller's argument, before the policy sees anything.
    public static TheoryData<string> NotAPasswordKdf => [.. NotAPasswordKdfMechanisms.Keys];

    private static readonly Dictionary<string, Func<Mechanism>> NotAPasswordKdfMechanisms = new()
    {
        ["AES key generation"] = () => new Mechanism(CKM.CKM_AES_KEY_GEN),
        ["generic secret generation"] = () => new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN),
        ["PBKDF2 with no parameters"] = () => new Mechanism(CKM.CKM_PKCS5_PBKD2),
        ["PBKDF2 with HKDF parameters"] = () => new Mechanism(CKM.CKM_PKCS5_PBKD2,
            CkmHkdfParams.WithSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, Salt, Info)),
    };

    [Theory]
    [MemberData(nameof(NotAPasswordKdf))]
    public void GenerateBytes_NotAPasswordKdf_ThrowsArgumentException(string name)
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            Mechanism mechanism = NotAPasswordKdfMechanisms[name]();
            policy.Seen.Clear();

            var e = Assert.Throws<ArgumentException>(() => session.GenerateBytes(mechanism, 32));

            Assert.Equal("mechanism", e.ParamName);
            Assert.Empty(policy.Seen);
        });
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void GenerateBytes_NonPositiveLength_ThrowsArgumentOutOfRangeException(int length) =>
        WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
        {
            using var password = new SecurePassword("password"u8);
            var mechanism = new Mechanism(CKM.CKM_PKCS5_PBKD2,
                new CkmPkcs5Pbkd2Params(Salt, 1000, CKP.CKP_PKCS5_PBKD2_HMAC_SHA256, password));

            Assert.Throws<ArgumentOutOfRangeException>(() => session.GenerateBytes(mechanism, length));
        });

    // The managed token has no CKM_PKCS5_PBKD2; the output itself is checked against the BCL by the
    // Rfc2898DeriveBytesPkcs11 backend tests, which derive through GenerateBytes.
    [Fact]
    public void GenerateBytes_WithoutTheKdfOutputOptIn_Throws() => WithSession(CryptoPolicy.Recommended, session =>
    {
        using var password = new SecurePassword("password"u8);
        var mechanism = new Mechanism(CKM.CKM_PKCS5_PBKD2,
            new CkmPkcs5Pbkd2Params(Salt, 1000, CKP.CKP_PKCS5_PBKD2_HMAC_SHA256, password));

        Assert.Throws<CryptoPolicyViolationException>(() => session.GenerateBytes(mechanism, 32));
        Assert.Equal(0, SecretKeyCount(session));
    });

    // EncapsulateSecret and DecapsulateSecret read only a KEM's shared secret back.
    public static TheoryData<string> NotAKem => [.. NotAKemMechanisms.Keys];

    private static readonly Dictionary<string, Func<Mechanism>> NotAKemMechanisms = new()
    {
        ["ECDH"] = () => new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint())),
        ["AES key generation"] = () => new Mechanism(CKM.CKM_AES_KEY_GEN),
        ["ML-KEM with parameters"] = () => new Mechanism(CKM.CKM_ML_KEM,
            CkmHkdfParams.WithSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, Salt, Info)),
    };

    // The managed token generates ML-KEM keys with the BCL, which macOS lacks.
    [Theory(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    [MemberData(nameof(NotAKem))]
    public void EncapsulateAndDecapsulateSecret_NotAKem_ThrowArgumentException(string name)
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var key = GenerateMlKem(session);
            Mechanism mechanism = NotAKemMechanisms[name]();
            byte[] sharedSecret = [.. Enumerable.Repeat((byte)0xA5, 32)];
            policy.Seen.Clear();

            var encapsulate = Assert.Throws<ArgumentException>(() =>
                key.EncapsulateSecret(mechanism, new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes], sharedSecret));
            var decapsulate = Assert.Throws<ArgumentException>(() =>
                key.DecapsulateSecret(mechanism, new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes], sharedSecret));

            Assert.Equal("mechanism", encapsulate.ParamName);
            Assert.Equal("mechanism", decapsulate.ParamName);
            Assert.Empty(policy.Seen);
            Assert.All(sharedSecret, b => Assert.Equal(0, b));
        });
    }

    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void EncapsulateAndDecapsulateSecret_EmptyBuffers_ThrowArgumentException() => WithSession(OptIn(KeyMaterialExportKind.KemSharedSecret), session =>
    {
        using var key = GenerateMlKem(session);
        var mlKem = new Mechanism(CKM.CKM_ML_KEM);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes];

        Assert.Equal("ciphertext", Assert.Throws<ArgumentException>(() => key.EncapsulateSecret(mlKem, [], new byte[32])).ParamName);
        Assert.Equal("sharedSecret", Assert.Throws<ArgumentException>(() => key.EncapsulateSecret(mlKem, ciphertext, [])).ParamName);
        Assert.Equal("ciphertext", Assert.Throws<ArgumentException>(() => key.DecapsulateSecret(mlKem, [], new byte[32])).ParamName);
        Assert.Equal("sharedSecret", Assert.Throws<ArgumentException>(() => key.DecapsulateSecret(mlKem, ciphertext, [])).ParamName);
    });

    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void EncapsulateSecret_ThenDecapsulateSecret_AgreeWithTheBcl() => WithSession(OptIn(KeyMaterialExportKind.KemSharedSecret), session =>
    {
        using var key = GenerateMlKem(session);
        var mlKem = new Mechanism(CKM.CKM_ML_KEM);
        using var sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, key.Export(Pkcs11KeyBlobFormat.RawPublicKey));
        sender.Encapsulate(out byte[] bclCiphertext, out byte[] bclSecret);

        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes];
        byte[] encapsulated = new byte[32];
        key.EncapsulateSecret(mlKem, ciphertext, encapsulated);
        byte[] decapsulated = new byte[32];
        key.DecapsulateSecret(mlKem, ciphertext, decapsulated);
        byte[] fromBcl = new byte[32];
        key.DecapsulateSecret(mlKem, bclCiphertext, fromBcl);

        Assert.Equal(encapsulated, decapsulated);
        Assert.Equal(bclSecret, fromBcl);
        Assert.Equal(0, SecretKeyCount(session));
    });

    public static TheoryData<string> NotAKdfOutput => [.. NotAKdfOutputMechanisms.Keys];

    private static readonly Dictionary<string, Func<Mechanism>> NotAKdfOutputMechanisms = new()
    {
        ["ECDH cofactor"] = () => new Mechanism(CKM.CKM_ECDH1_COFACTOR_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint())),
        ["SHA-256 HMAC"] = () => new Mechanism(CKM.CKM_SHA256_HMAC),
        ["AES ECB encrypt data"] = () => new Mechanism(CKM.CKM_AES_ECB_ENCRYPT_DATA),
        ["HKDF with ECDH parameters"] = () => new Mechanism(CKM.CKM_HKDF_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, PeerPoint())),
        ["HKDF with no parameters"] = () => new Mechanism(CKM.CKM_HKDF_DERIVE),
        // CKM_HKDF_DATA makes a data object, which the secret-key read-back cannot read; CKM_HKDF_DERIVE covers it.
        ["HKDF data"] = () => new Mechanism(CKM.CKM_HKDF_DATA, CkmHkdfParams.WithSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, Salt, Info)),
        ["SP 800-108 counter with HKDF parameters"] = () => new Mechanism(CKM.CKM_SP800_108_COUNTER_KDF,
            CkmHkdfParams.WithSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, Salt, Info)),
        ["SP 800-108 feedback with counter parameters"] = () => new Mechanism(CKM.CKM_SP800_108_FEEDBACK_KDF,
            CkmSp800108KdfParams.CounterModeHmac(CKM.CKM_SHA256_HMAC, Label, Context)),
        ["SP 800-108 with an additional derived key"] = () =>
        {
            // Not disposed: the mechanism keeps the sibling's attributes, and the call is refused before marshalling.
            ObjectTemplate sibling = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(16).Sensitive(false).Extractable().Build();
            return new Mechanism(CKM.CKM_SP800_108_COUNTER_KDF, CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC)
                .IterationCounter().ByteArray(Label).AddDerivedKey(sibling.Attributes).Build());
        },
    };

    [Theory]
    [MemberData(nameof(NotAKdfOutput))]
    public void DeriveBytes_NotAKdfOutputMechanism_ThrowsArgumentException(string name)
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            Mechanism mechanism = NotAKdfOutputMechanisms[name]();
            policy.Seen.Clear();

            Assert.Throws<ArgumentException>(() => ikm.DeriveBytes(mechanism, 32));

            Assert.Empty(policy.Seen);
        });
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void DeriveBytes_NonPositiveLength_Throws(int length) => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var ikm = ImportIkm(session);

        var e = Assert.Throws<ArgumentOutOfRangeException>(() => ikm.DeriveBytes(HkdfMechanism(), length));

        Assert.Equal("length", e.ParamName);
    });

    [Fact]
    public void DeriveBytes_NullMechanism_Throws() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using var ikm = ImportIkm(session);

        Assert.Throws<ArgumentNullException>(() => ikm.DeriveBytes(null!, 32));
    });

    [Fact]
    public void DeriveBytes_UnderRecommended_ThrowsPolicyViolation() => WithSession(CryptoPolicy.Recommended, session =>
    {
        using var ikm = ImportIkm(session);

        var e = Assert.Throws<CryptoPolicyViolationException>(() => ikm.DeriveBytes(HkdfMechanism(), 32));

        Assert.Equal(KeyMaterialExportKind.KdfOutput, Assert.IsType<KeyMaterialExportRequest>(e.Request).Kind);
    });

    [Fact]
    public void DeriveBytes_OnlyOtherKindsAllowed_ThrowsPolicyViolation() => WithSession(
        OptIn(KeyMaterialExportKind.EcdhSharedSecret, KeyMaterialExportKind.KemSharedSecret), session =>
    {
        using var ikm = ImportIkm(session);

        var e = Assert.Throws<CryptoPolicyViolationException>(() => ikm.DeriveBytes(HkdfMechanism(), 32));

        Assert.Equal(KeyMaterialExportKind.KdfOutput, Assert.IsType<KeyMaterialExportRequest>(e.Request).Kind);
    });

    [Fact]
    public void DeriveBytes_TagsItsTemplateKdfOutput()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            policy.Seen.Clear();

            ikm.DeriveBytes(HkdfMechanism(), 32);

            Assert.Equal(KeyMaterialExportKind.KdfOutput, Assert.Single(policy.Seen.OfType<KeyMaterialExportRequest>()).Kind);
            Assert.Equal(KeyMaterialExportKind.KdfOutput, Assert.Single(policy.Seen.OfType<KeyTemplateRequest>()).ReadBackFor);
        });
    }

    // === The KdfOutput tag never covers a CKD_NULL derivation ===================================

    // The controller ruling: a tagged KeyAgreementKdfRequest is judged by the export rule only for the
    // EcdhSharedSecret read-back. Any other tag is judged as if untagged, so a KdfOutput-only opt-in cannot
    // approve a CKD_NULL derivation, which would return Z.
    [Fact]
    public void KdfOutputTaggedCkdNullRequest_IsJudgedAsUntagged()
    {
        ICryptoPolicy policy = OptIn(KeyMaterialExportKind.KdfOutput);
        var untagged = new KeyAgreementKdfRequest(CKM.CKM_ECDH1_DERIVE, CKD.CKD_NULL);

        foreach (KeyMaterialExportKind kind in new[] { KeyMaterialExportKind.KdfOutput, KeyMaterialExportKind.KemSharedSecret })
        {
            PolicyDecision tagged = policy.Evaluate(untagged with { ReadBackFor = kind });

            Assert.False(tagged.IsAllowed);
            Assert.Equal(policy.Evaluate(untagged).Reason, tagged.Reason);
        }

        // Even with every kind allowed, only the EcdhSharedSecret tag reaches the export rule.
        ICryptoPolicy all = OptIn(AllKinds);
        Assert.False(all.Evaluate(untagged with { ReadBackFor = KeyMaterialExportKind.KdfOutput }).IsAllowed);
        Assert.True(all.Evaluate(untagged with { ReadBackFor = KeyMaterialExportKind.EcdhSharedSecret }).IsAllowed);
    }

    // An EcdhSharedSecret tag approves only the CKD_NULL derivation that returns Z. A tagged request naming any
    // other KDF still goes through the KDF allow-list, so no read-back can route around the SHA-1 KDF refusal.
    [Theory]
    [InlineData(CKD.CKD_SHA1_KDF)]
    [InlineData(CKD.CKD_SHA256_KDF)]
    public void EcdhTaggedRequest_OtherThanCkdNull_IsJudgedByTheKdfRule(CKD kdf)
    {
        ICryptoPolicy all = OptIn(AllKinds);
        var untagged = new KeyAgreementKdfRequest(CKM.CKM_ECDH1_DERIVE, kdf);

        PolicyDecision tagged = all.Evaluate(untagged with { ReadBackFor = KeyMaterialExportKind.EcdhSharedSecret });

        Assert.Equal(all.Evaluate(untagged).IsAllowed, tagged.IsAllowed);
        Assert.Equal(all.Evaluate(untagged).Reason, tagged.Reason);
        if (kdf == CKD.CKD_SHA1_KDF)
            Assert.False(tagged.IsAllowed);
    }

    // === DeriveRawSecret on a Montgomery (X25519 / X448) key =====================================

    // RFC 7748 §6.1 and §6.2: Bob's public key and the secret Alice shares with him.
    private static readonly byte[] X25519BobPublic =
        Convert.FromHexString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    private static readonly byte[] X25519Shared =
        Convert.FromHexString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    private static readonly byte[] X448BobPublic = Convert.FromHexString(
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
    private static readonly byte[] X448Shared = Convert.FromHexString(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");

    // CKA_EC_PARAMS: the RFC 8410 OID, or the PrintableString curve name PKCS#11 v3.0 §2.3.10 also allows.
    private static readonly byte[] X25519Oid = [0x06, 0x03, 0x2B, 0x65, 0x6E];
    private static readonly byte[] X448Oid = [0x06, 0x03, 0x2B, 0x65, 0x6F];
    private static readonly byte[] X25519Name = [0x13, 0x0A, .. "curve25519"u8];
    private static readonly byte[] X448Name = [0x13, 0x08, .. "curve448"u8];

    // RFC 8410 §4: SEQUENCE { SEQUENCE { OID [, parameters] }, BIT STRING key }.
    private static byte[] MontgomerySpki(string oid, byte[] key, bool withNullParameters = false)
    {
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
                if (withNullParameters)
                    writer.WriteNull();
            }
            writer.WriteBitString(key);
        }
        return writer.Encode();
    }

    private static void WithMontgomeryKey(byte[] ecParams, byte[] tokenSecret, ICryptoPolicy policy,
        Action<Pkcs11Key, MontgomeryAgreementModule> body)
    {
        var module = new MontgomeryAgreementModule(ecParams, tokenSecret);
        using var key = module.CreateKey(policy);
        body(key, module);
    }

    public static TheoryData<string> MontgomeryCurves => ["X25519", "X25519 (curve name)", "X448", "X448 (curve name)"];

    private static (byte[] EcParams, string Oid, byte[] Peer, byte[] Shared) Curve(string name) => name switch
    {
        "X25519" => (X25519Oid, "1.3.101.110", X25519BobPublic, X25519Shared),
        "X25519 (curve name)" => (X25519Name, "1.3.101.110", X25519BobPublic, X25519Shared),
        "X448" => (X448Oid, "1.3.101.111", X448BobPublic, X448Shared),
        "X448 (curve name)" => (X448Name, "1.3.101.111", X448BobPublic, X448Shared),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    [Theory]
    [MemberData(nameof(MontgomeryCurves))]
    public void EcdhAllowed_MontgomeryDeriveRawSecret_SendsTheRawUCoordinate(string curve)
    {
        (byte[] ecParams, string oid, byte[] peer, byte[] shared) = Curve(curve);
        WithMontgomeryKey(ecParams, shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            byte[] z = key.DeriveRawSecret(MontgomerySpki(oid, peer));

            Assert.Equal(shared, z);
            Assert.Equal(CKM.CKM_ECDH1_DERIVE, module.DerivedWith);
            Assert.Equal(CKD.CKD_NULL, module.Kdf);
            Assert.Equal(peer, module.PublicData);
            Assert.Equal((ulong)shared.Length, module.ValueLen);
            Assert.Equal([3UL], module.Destroyed);
        });
    }

    [Fact]
    public void OnlyKdfOutputAllowed_MontgomeryDeriveRawSecret_Throws() =>
        WithMontgomeryKey(X25519Oid, X25519Shared, OptIn(KeyMaterialExportKind.KdfOutput), (key, module) =>
        {
            var e = Assert.Throws<CryptoPolicyViolationException>(() => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic)));

            Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.IsType<KeyMaterialExportRequest>(e.Request).Kind);
            Assert.Null(module.DerivedWith);
        });

    [Fact]
    public void MontgomeryDeriveRawSecret_TagsTheKdfAndTemplate()
    {
        var policy = new RecordingPolicy();
        WithMontgomeryKey(X25519Oid, X25519Shared, policy, (key, _) =>
        {
            key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic));

            Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.Single(policy.Seen.OfType<KeyMaterialExportRequest>()).Kind);
            Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.Single(policy.Seen.OfType<KeyAgreementKdfRequest>()).ReadBackFor);
            Assert.Equal(KeyMaterialExportKind.EcdhSharedSecret, Assert.Single(policy.Seen.OfType<KeyTemplateRequest>()).ReadBackFor);
            Assert.Equal(CKK.CKK_EC_MONTGOMERY, Assert.Single(policy.Seen.OfType<KeyAgreementKeyRequest>()).KeyType);
        });
    }

    // Review Focus 5: a peer of the other Montgomery curve, or of another algorithm, never reaches the token.
    public static TheoryData<string> WrongCurvePeers => ["X448 peer", "Ed25519 peer", "P-256 peer"];

    [Theory]
    [MemberData(nameof(WrongCurvePeers))]
    public void X25519_WrongCurvePeer_ThrowsPkcs11ArgumentException(string peer)
    {
        using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = peer switch
        {
            "X448 peer" => MontgomerySpki("1.3.101.111", X448BobPublic),
            "Ed25519 peer" => MontgomerySpki("1.3.101.112", X25519BobPublic),
            _ => p256.ExportSubjectPublicKeyInfo(),
        };
        WithMontgomeryKey(X25519Oid, X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveRawSecret(spki));
            Assert.Null(module.DerivedWith);
        });
    }

    [Fact]
    public void X448_X25519Peer_ThrowsPkcs11ArgumentException() =>
        WithMontgomeryKey(X448Oid, X448Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic)));
            Assert.Null(module.DerivedWith);
        });

    // Review Focus 5: every low-order u-coordinate gives an all-zero secret whatever the private key, so each
    // is refused before the token sees it. X25519 (cofactor 8): 0, 1, the two points of order 8, p - 1, and
    // the non-canonical p and p + 1; X25519 ignores the top bit of the last byte (RFC 7748 §5), so each with
    // that bit set is the same point. X448 (cofactor 4): 0, 1, p - 1, p and p + 1. (Checked against an RFC 7748
    // ladder: each gives 0 for random scalars.)
    private static readonly string[] X25519LowOrderHex =
    [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    private static readonly string[] X448LowOrderHex =
    [
        new string('0', 112),
        "01" + new string('0', 110),
        "fe" + string.Concat(Enumerable.Repeat("ff", 27)) + "fe" + string.Concat(Enumerable.Repeat("ff", 27)),
        "ff" + string.Concat(Enumerable.Repeat("ff", 27)) + "fe" + string.Concat(Enumerable.Repeat("ff", 27)),
        new string('0', 56) + string.Concat(Enumerable.Repeat("ff", 28)),
    ];

    public static TheoryData<string, string> LowOrderPeers()
    {
        var data = new TheoryData<string, string>();
        foreach (string u in X25519LowOrderHex)
        {
            data.Add("X25519", u);
            byte[] topBit = Convert.FromHexString(u);
            topBit[^1] |= 0x80;
            data.Add("X25519", Convert.ToHexString(topBit));
        }
        foreach (string u in X448LowOrderHex)
            data.Add("X448", u);
        return data;
    }

    [Theory]
    [MemberData(nameof(LowOrderPeers))]
    public void Montgomery_LowOrderPeer_ThrowsPkcs11ArgumentException(string curve, string peerHex)
    {
        (byte[] ecParams, string oid, _, byte[] shared) = Curve(curve);
        WithMontgomeryKey(ecParams, shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveRawSecret(MontgomerySpki(oid, Convert.FromHexString(peerHex))));
            Assert.Null(module.DerivedWith);
        });
    }

    // The one peer validation is shared: the agreement that keeps Z on the token refuses the same points,
    // and has no all-zero check on the result to fall back on.
    [Theory]
    [MemberData(nameof(LowOrderPeers))]
    public void Montgomery_DeriveSecretAgreement_LowOrderPeer_ThrowsPkcs11ArgumentException(string curve, string peerHex)
    {
        (byte[] ecParams, string oid, _, byte[] shared) = Curve(curve);
        WithMontgomeryKey(ecParams, shared, CryptoPolicy.Recommended, (key, module) =>
        {
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveSecretAgreement(MontgomerySpki(oid, Convert.FromHexString(peerHex))));
            Assert.Null(module.DerivedWith);
        });
    }

    // RFC 7748 §6.1: the other low-order points also give an all-zero secret, and a token that does not check
    // returns it. It is refused, and the derived object is still destroyed.
    [Theory]
    [InlineData("X25519")]
    [InlineData("X448")]
    public void Montgomery_TokenReturnsAllZeroSecret_Throws(string curve)
    {
        (byte[] ecParams, string oid, byte[] peer, byte[] shared) = Curve(curve);
        WithMontgomeryKey(ecParams, new byte[shared.Length], OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveRawSecret(MontgomerySpki(oid, peer)));
            Assert.Equal([3UL], module.Destroyed);
        });
    }

    [Fact]
    public void X25519_TokenReturnsShortSecret_ThrowsCryptographicException() =>
        WithMontgomeryKey(X25519Oid, X25519Shared[1..], OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<Pkcs11ModuleContractException>(() => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic)));
            Assert.Equal([3UL], module.Destroyed);
        });

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(56)]
    public void X25519_PeerOfTheWrongLength_ThrowsPkcs11ArgumentException(int length) =>
        WithMontgomeryKey(X25519Oid, X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            byte[] peer = new byte[length];
            peer[0] = 9;
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", peer)));
            Assert.Null(module.DerivedWith);
        });

    // RFC 8410 §3: the parameters MUST be absent.
    [Fact]
    public void X25519_PeerWithParameters_ThrowsArgumentException() =>
        WithMontgomeryKey(X25519Oid, X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<ArgumentException>(() => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic, withNullParameters: true)));
            Assert.Null(module.DerivedWith);
        });

    [Fact]
    public void X25519_PeerNotAnSpki_ThrowsArgumentException() =>
        WithMontgomeryKey(X25519Oid, X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.Throws<ArgumentException>(() => key.DeriveRawSecret(X25519BobPublic));
            Assert.Null(module.DerivedWith);
        });

    // A Montgomery key whose CKA_EC_PARAMS names neither curve: its field size is unknown, so nothing is derived.
    [Fact]
    public void Montgomery_UnknownLocalCurve_ThrowsPkcs11Exception() =>
        WithMontgomeryKey([0x06, 0x03, 0x2B, 0x65, 0x70], X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            Assert.ThrowsAny<Pkcs11Exception>(() => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic)));
            Assert.Null(module.DerivedWith);
        });

    // === DeriveSecretAgreement on a Montgomery key ================================================

    private static bool TemplateBool(MontgomeryAgreementModule module, CKA type) =>
        Assert.Single(module.DeriveTemplate, a => a.Type == type).Value.Any(b => b != 0);

    // Z stays on the token, so no opt-in is needed: plain Recommended allows the derivation-only result.
    [Theory]
    [MemberData(nameof(MontgomeryCurves))]
    public void Montgomery_DeriveSecretAgreement_DerivesADerivationOnlySecretFromTheRawUCoordinate(string curve)
    {
        (byte[] ecParams, string oid, byte[] peer, byte[] shared) = Curve(curve);
        WithMontgomeryKey(ecParams, shared, CryptoPolicy.Recommended, (key, module) =>
        {
            using Pkcs11Key z = key.DeriveSecretAgreement(MontgomerySpki(oid, peer));

            Assert.Equal(CKM.CKM_ECDH1_DERIVE, module.DerivedWith);
            Assert.Equal(CKD.CKD_NULL, module.Kdf);
            Assert.Equal(peer, module.PublicData);
            Assert.Equal((ulong)shared.Length, module.ValueLen);
            Assert.True(TemplateBool(module, CKA.CKA_SENSITIVE));
            Assert.False(TemplateBool(module, CKA.CKA_EXTRACTABLE));
            Assert.True(TemplateBool(module, CKA.CKA_DERIVE));
            foreach (CKA usage in new[] { CKA.CKA_ENCRYPT, CKA.CKA_DECRYPT, CKA.CKA_SIGN, CKA.CKA_VERIFY, CKA.CKA_WRAP, CKA.CKA_UNWRAP })
                Assert.False(TemplateBool(module, usage));
            Assert.Empty(module.Destroyed);
        });
    }

    [Theory]
    [MemberData(nameof(WrongCurvePeers))]
    public void X25519_DeriveSecretAgreement_WrongCurvePeer_ThrowsPkcs11ArgumentException(string peer)
    {
        using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = peer switch
        {
            "X448 peer" => MontgomerySpki("1.3.101.111", X448BobPublic),
            "Ed25519 peer" => MontgomerySpki("1.3.101.112", X25519BobPublic),
            _ => p256.ExportSubjectPublicKeyInfo(),
        };
        WithMontgomeryKey(X25519Oid, X25519Shared, CryptoPolicy.Recommended, (key, module) =>
        {
            Assert.Throws<Pkcs11ArgumentException>(() => key.DeriveSecretAgreement(spki));
            Assert.Null(module.DerivedWith);
        });
    }

    // The local curve is read once per key: CKA_EC_PARAMS cannot change, and re-parsing it per agreement
    // is a token round trip for nothing.
    [Fact]
    public void Montgomery_LocalCurve_IsReadOncePerKey() =>
        WithMontgomeryKey(X25519Oid, X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            byte[] spki = MontgomerySpki("1.3.101.110", X25519BobPublic);

            key.DeriveRawSecret(spki);
            key.DeriveRawSecret(spki);
            using (key.DeriveSecretAgreement(spki)) { }

            Assert.Equal(1, module.EcParamsReads);
        });

    // A failed read is not cached: the next agreement reads the attribute again.
    [Fact]
    public void Montgomery_UnknownLocalCurve_IsNotCached() =>
        WithMontgomeryKey([0x06, 0x03, 0x2B, 0x65, 0x70], X25519Shared, OptIn(KeyMaterialExportKind.EcdhSharedSecret), (key, module) =>
        {
            byte[] spki = MontgomerySpki("1.3.101.110", X25519BobPublic);

            Assert.ThrowsAny<Pkcs11Exception>(() => key.DeriveRawSecret(spki));
            Assert.ThrowsAny<Pkcs11Exception>(() => key.DeriveSecretAgreement(spki));

            Assert.Equal(2, module.EcParamsReads);
        });

    // === The KdfOutput base-key scope ==============================================================

    // KDF output over the agreed secret Z of DeriveSecretAgreement IS the value of every key the token derives from
    // Z with the same mechanism. Z is CKA_ALWAYS_SENSITIVE (derived from a generated, sensitive private key), so the
    // NeverProtected scope refuses the read, and the sensitive key derived from Z stays on the token.
    [Fact]
    public void KdfOutputOptIn_DeriveBytesOverAnAgreedSecret_IsRefusedByNeverProtected() =>
        WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            using Pkcs11Key z = alice.DeriveSecretAgreement(bob.ExportSubjectPublicKeyInfo());

            var e = Assert.Throws<CryptoPolicyViolationException>(() => z.DeriveBytes(HkdfMechanism(), 32));

            ExportKeyInfo baseKey = Assert.IsType<KeyMaterialExportRequest>(e.Request).KdfBaseKey!;
            Assert.True(baseKey.AlwaysSensitive);
            Assert.Equal(CKK.CKK_GENERIC_SECRET, baseKey.KeyType);
            Assert.Contains("KdfOutput scope", e.Message);
        });

    // The same read under an explicit KdfBaseKeyScope.Any is allowed, and then reproduces the sensitive key: the
    // reason Any must be named, and justified, to get there.
    [Fact]
    public void KdfOutputOptIn_AnyScope_DeriveBytesOverAnAgreedSecret_ReproducesTheSensitiveKeyDerivedFromIt() =>
        WithSession(OptIn(KdfBaseKeyScope.Any, KeyMaterialExportKind.KdfOutput), session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            using Pkcs11Key z = alice.DeriveSecretAgreement(bob.ExportSubjectPublicKeyInfo());

            using var macTemplate = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Sign().Build();
            using Pkcs11Key macKey = z.Derive(HkdfMechanism(), macTemplate);
            byte[] tag = macKey.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), "probe"u8.ToArray());

            byte[] bytes = z.DeriveBytes(HkdfMechanism(), 32);

            Assert.Equal(tag, HMACSHA256.HashData(bytes, "probe"u8));
        });

    // A generated, sensitive secret key is always sensitive: refused by NeverProtected.
    [Fact]
    public void KdfOutputOptIn_GeneratedSensitiveKey_IsRefusedByNeverProtected() =>
        WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
        {
            using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Derive().Build();
            using Pkcs11Key master = session.GenerateKey(new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN), template);

            Assert.Throws<CryptoPolicyViolationException>(() => HkdfPkcs11.DeriveKey(Sha256, master, 32, Salt, Info));
        });

    // Imported key material, and a PRK the token extracted from it, are not always sensitive: NeverProtected
    // covers the BCL adapters' usual inputs, Expand over an on-token PRK included.
    [Fact]
    public void KdfOutputOptIn_ImportedIkmAndItsPrk_AreInNeverProtected() =>
        WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
        {
            using var ikm = ImportIkm(session);
            using Pkcs11Key prk = HkdfPkcs11.ExtractKey(Sha256, ikm, Salt);

            byte[] okm = HkdfPkcs11.Expand(Sha256, prk, 42, Info);

            Assert.Equal(HKDF.DeriveKey(Sha256, Ikm, 42, Salt, Info), okm);
        });

    // A Where scope decides alone, from what the library read off the base key.
    [Fact]
    public void KdfOutputOptIn_WhereScope_JudgesTheBaseKeysAttributes()
    {
        byte[] allowedId = [0x42];
        var scope = KdfBaseKeyScope.Where(k => k.Id.Span.SequenceEqual(allowedId), "the key with CKA_ID 42");
        WithSession(OptIn(scope, KeyMaterialExportKind.KdfOutput), session =>
        {
            using var inScopeTemplate = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).Value(Ikm).Id(allowedId).Derive().Build();
            using Pkcs11Key inScope = session.ImportKey(inScopeTemplate);
            using var other = ImportIkm(session);

            byte[] okm = HkdfPkcs11.DeriveKey(Sha256, inScope, 32, Salt, Info);
            Assert.Equal(HKDF.DeriveKey(Sha256, Ikm, 32, Salt, Info), okm);
            Assert.Throws<CryptoPolicyViolationException>(() => HkdfPkcs11.DeriveKey(Sha256, other, 32, Salt, Info));
        });
    }

    // What the request carries: the base key's type, id, label and protection history; and for PBKDF2, which has
    // no base key, nothing, so every scope admits it.
    [Fact]
    public void KdfOutputRequest_CarriesTheBaseKey()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).Value(Ikm).Id([7]).Label("ikm").Derive().Build();
            using Pkcs11Key ikm = session.ImportKey(template);
            policy.Seen.Clear();

            HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info);

            ExportKeyInfo baseKey = Assert.Single(policy.Seen.OfType<KeyMaterialExportRequest>()).KdfBaseKey!;
            Assert.Equal(CKK.CKK_GENERIC_SECRET, baseKey.KeyType);
            Assert.Equal([7], baseKey.Id.ToArray());
            Assert.Equal("ikm", baseKey.Label);
            Assert.False(baseKey.AlwaysSensitive);
        });
    }

    // === The EcdhSharedSecret / KemSharedSecret private-key scope ===================================

    // Z over a long-lived token key, with a peer public key anyone may have recorded, is the Z an earlier
    // DeriveSecretAgreement kept on the token. SessionObjects refuses it and names the key in the request.
    [Fact]
    public void EcdhOptIn_SessionObjectsScope_TokenPrivateKey_IsRefused() =>
        WithSession(OptIn(PrivateKeyScope.SessionObjects, KeyMaterialExportKind.EcdhSharedSecret), session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256, "static", persistOnToken: true);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

            var e = Assert.Throws<CryptoPolicyViolationException>(() => alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo()));

            ExportKeyInfo privateKey = Assert.IsType<KeyMaterialExportRequest>(e.Request).PrivateKey!;
            Assert.True(privateKey.Token);
            Assert.Equal(CKK.CKK_EC, privateKey.KeyType);
            Assert.Equal("static", privateKey.Label);
            Assert.Contains("private-key scope", e.Message);
        });

    // An ephemeral (session) key is in SessionObjects, and the read agrees with the BCL.
    [Fact]
    public void EcdhOptIn_SessionObjectsScope_SessionPrivateKey_Succeeds() =>
        WithSession(OptIn(PrivateKeyScope.SessionObjects, KeyMaterialExportKind.EcdhSharedSecret), session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            using var alicePublic = ECDiffieHellman.Create();
            alicePublic.ImportSubjectPublicKeyInfo(alice.Export(Pkcs11KeyBlobFormat.SubjectPublicKeyInfo), out _);

            byte[] z = alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo());

            Assert.Equal(bob.DeriveRawSecretAgreement(alicePublic.PublicKey), z);
        });

    // Under an explicit Any the same read over the token key is allowed, and then reproduces the sensitive key an
    // earlier agreement kept on the token: the reason Any must be named, and justified, to get there.
    [Fact]
    public void EcdhOptIn_AnyScope_TokenPrivateKey_ReproducesTheSensitiveKeyAnAgreementKept() =>
        WithSession(OptIn(PrivateKeyScope.Any, KeyMaterialExportKind.EcdhSharedSecret), session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256, persistOnToken: true);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            byte[] bobSpki = bob.ExportSubjectPublicKeyInfo();
            using Pkcs11Key kept = alice.DeriveSecretAgreement(bobSpki);
            using var macTemplate = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Sign().Build();
            using Pkcs11Key macKey = kept.Derive(HkdfMechanism(), macTemplate);
            byte[] tag = macKey.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), "probe"u8.ToArray());

            byte[] z = alice.DeriveRawSecret(bobSpki);

            byte[] okm = HKDF.DeriveKey(Sha256, z, 32, Salt, Info);
            Assert.Equal(tag, HMACSHA256.HashData(okm, "probe"u8));
        });

    // A Where scope decides alone, from what the library read off the private key.
    [Fact]
    public void EcdhOptIn_WhereScope_JudgesThePrivateKeysAttributes()
    {
        var scope = PrivateKeyScope.Where(k => k.Label == "agreement", "the key labelled agreement");
        WithSession(OptIn(scope, KeyMaterialExportKind.EcdhSharedSecret), session =>
        {
            using var inScope = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256, "agreement");
            using var other = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256, "other");
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

            Assert.NotEmpty(inScope.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo()));
            Assert.Throws<CryptoPolicyViolationException>(() => other.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo()));
        });
    }

    // A decapsulation over a long-lived token key returns the secret DecapsulateKey kept on the token for any
    // recorded ciphertext: SessionObjects refuses it.
    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void KemOptIn_SessionObjectsScope_TokenKeyDecapsulate_IsRefused() =>
        WithSession(OptIn(PrivateKeyScope.SessionObjects, KeyMaterialExportKind.KemSharedSecret), session =>
        {
            using var key = GenerateMlKem(session, onToken: true);
            using var mlkem = new MLKemPkcs11(key);
            using var sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, mlkem.ExportEncapsulationKey());
            sender.Encapsulate(out byte[] ciphertext, out _);

            var e = Assert.Throws<CryptoPolicyViolationException>(() => mlkem.Decapsulate(ciphertext));

            ExportKeyInfo privateKey = Assert.IsType<KeyMaterialExportRequest>(e.Request).PrivateKey!;
            Assert.True(privateKey.Token);
            Assert.Equal(CKK.CKK_ML_KEM, privateKey.KeyType);
        });

    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void KemOptIn_SessionObjectsScope_SessionKeyDecapsulate_Succeeds() =>
        WithSession(OptIn(PrivateKeyScope.SessionObjects, KeyMaterialExportKind.KemSharedSecret), session =>
        {
            using var key = GenerateMlKem(session);
            using var mlkem = new MLKemPkcs11(key);
            using var sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, mlkem.ExportEncapsulationKey());
            sender.Encapsulate(out byte[] ciphertext, out byte[] expected);

            Assert.Equal(expected, mlkem.Decapsulate(ciphertext));
        });

    // An encapsulation uses no private key: its fresh secret is in every scope, None included. None refuses every
    // decapsulation and agreement.
    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void KemOptIn_NoneScope_AllowsEncapsulationOnly() =>
        WithSession(OptIn(PrivateKeyScope.None, KeyMaterialExportKind.KemSharedSecret, KeyMaterialExportKind.EcdhSharedSecret), session =>
        {
            using var key = GenerateMlKem(session);
            using var mlkem = new MLKemPkcs11(key);

            mlkem.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
            Assert.Equal(32, sharedSecret.Length);

            Assert.Throws<CryptoPolicyViolationException>(() => mlkem.Decapsulate(ciphertext));
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            Assert.Throws<CryptoPolicyViolationException>(() => alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo()));
        });

    // What a custom policy sees: no private key for an encapsulation; the private key, read off the private object,
    // for a decapsulation and an agreement.
    [Fact(SkipUnless = nameof(MLKem.IsSupported), SkipType = typeof(MLKem), Skip = "Requires " + nameof(MLKem.IsSupported))]
    public void SharedSecretRequest_CarriesThePrivateKey()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var key = GenerateMlKem(session, onToken: true);
            using var mlkem = new MLKemPkcs11(key);
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256, "alice");
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            policy.Seen.Clear();

            mlkem.Encapsulate(out byte[] ciphertext, out _);
            mlkem.Decapsulate(ciphertext);
            alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo());

            KeyMaterialExportRequest[] exports = [.. policy.Seen.OfType<KeyMaterialExportRequest>()];
            Assert.Equal(3, exports.Length);
            Assert.Null(exports[0].PrivateKey);
            Assert.Equal(CKK.CKK_ML_KEM, exports[1].PrivateKey!.KeyType);
            Assert.True(exports[1].PrivateKey!.Token);
            Assert.Equal(CKK.CKK_EC, exports[2].PrivateKey!.KeyType);
            Assert.False(exports[2].PrivateKey!.Token);
            Assert.Equal("alice", exports[2].PrivateKey!.Label);
            Assert.All(exports, e => Assert.Null(e.KdfBaseKey));
        });
    }

    // A private key whose attributes the token does not report is judged persistent; a read with no private key is
    // in every scope.
    [Fact]
    public void PrivateKeyScope_UnreadPrivateKey_IsPersistent()
    {
        Assert.False(PrivateKeyScope.SessionObjects.Admits(ExportKeyInfo.Unread));
        Assert.False(PrivateKeyScope.None.Admits(ExportKeyInfo.Unread));
        Assert.True(PrivateKeyScope.Any.Admits(ExportKeyInfo.Unread));
        Assert.True(PrivateKeyScope.SessionObjects.Admits(null));
        Assert.True(PrivateKeyScope.None.Admits(null));
    }

    // A base key whose attributes the token does not report is judged as protected.
    [Fact]
    public void KdfBaseKeyScope_UnreadBaseKey_IsProtected()
    {
        Assert.False(KdfBaseKeyScope.NeverProtected.Admits(ExportKeyInfo.Unread));
        Assert.True(KdfBaseKeyScope.Any.Admits(ExportKeyInfo.Unread));
        Assert.True(KdfBaseKeyScope.NeverProtected.Admits(null));
    }

    // There is no default scope: an opt-in to a scoped kind names its scope, and a scope names a kind it applies to.
    [Fact]
    public void Allow_KdfOutputWithoutScope_Throws()
    {
        var e = Assert.Throws<ArgumentException>(() =>
            KeyMaterialExportRule.Allow([KeyMaterialExportKind.KdfOutput], "test"));
        Assert.Equal("kdfBaseKeys", e.ParamName);
        e = Assert.Throws<ArgumentException>(() =>
            KeyMaterialExportRule.Allow([KeyMaterialExportKind.KdfOutput, KeyMaterialExportKind.KemSharedSecret], "test",
                privateKeys: PrivateKeyScope.Any));
        Assert.Equal("kdfBaseKeys", e.ParamName);
    }

    [Theory]
    [InlineData(KeyMaterialExportKind.EcdhSharedSecret)]
    [InlineData(KeyMaterialExportKind.KemSharedSecret)]
    public void Allow_SharedSecretWithoutPrivateKeyScope_Throws(KeyMaterialExportKind kind)
    {
        var e = Assert.Throws<ArgumentException>(() => KeyMaterialExportRule.Allow([kind], "test"));
        Assert.Equal("privateKeys", e.ParamName);
        e = Assert.Throws<ArgumentException>(() =>
            KeyMaterialExportRule.Allow([kind, KeyMaterialExportKind.KdfOutput], "test", KdfBaseKeyScope.Any));
        Assert.Equal("privateKeys", e.ParamName);
    }

    [Fact]
    public void Allow_ScopeForAKindNotNamed_Throws()
    {
        var e = Assert.Throws<ArgumentException>(() =>
            KeyMaterialExportRule.Allow([KeyMaterialExportKind.EcdhSharedSecret], "test", KdfBaseKeyScope.Any, PrivateKeyScope.Any));
        Assert.Equal("kdfBaseKeys", e.ParamName);
        e = Assert.Throws<ArgumentException>(() =>
            KeyMaterialExportRule.Allow([KeyMaterialExportKind.KdfOutput], "test", KdfBaseKeyScope.Any, PrivateKeyScope.Any));
        Assert.Equal("privateKeys", e.ParamName);
        Assert.Throws<ArgumentException>(() => KdfBaseKeyScope.Where(_ => true, " "));
        Assert.Throws<ArgumentException>(() => PrivateKeyScope.Where(_ => true, " "));
        Assert.Throws<ArgumentNullException>(() => PrivateKeyScope.Where(null!, "d"));
    }

    // The catalogue names every scope.
    [Fact]
    public void Allow_Rationale_NamesTheScopes()
    {
        Assert.Contains("KdfOutput over base keys that are not CKA_ALWAYS_SENSITIVE",
            KeyMaterialExportRule.Allow([KeyMaterialExportKind.KdfOutput], "test", KdfBaseKeyScope.NeverProtected).Rationale);
        Assert.Contains("KdfOutput over any base key",
            KeyMaterialExportRule.Allow([KeyMaterialExportKind.KdfOutput], "test", KdfBaseKeyScope.Any).Rationale);
        string kem = KeyMaterialExportRule.Allow([KeyMaterialExportKind.KemSharedSecret], "test",
            privateKeys: PrivateKeyScope.SessionObjects).Rationale;
        Assert.DoesNotContain("KdfOutput over", kem);
        Assert.Contains("shared secrets over private keys that are session objects", kem);
    }

    // === A read-back template is still judged by the template rule, but for sensitivity ==========

    // A template rule that refuses CKA_VALUE_LEN above 32 bytes, and records what it was shown (the
    // attributes are the library's and released after the call, so only their types are kept).
    private static (ICryptoPolicy Policy, List<(KeyMaterialExportKind? ReadBackFor, CKA[] Types)> Seen) ValueLenCappedOptIn(params KeyMaterialExportKind[] kinds)
    {
        var seen = new List<(KeyMaterialExportKind?, CKA[])>();
        ICryptoPolicy policy = CryptoPolicy.Recommended.ToBuilder("Capped opt-in")
            .WithKeyMaterialExportRule(KeyMaterialExportRule.Allow(kinds, "test",
                KdfScopeFor(kinds, KdfBaseKeyScope.NeverProtected), PrivateScopeFor(kinds, PrivateKeyScope.Any)))
            .WithKeyTemplateRule(KeyTemplateRule.FromDelegate(r =>
            {
                seen.Add((r.ReadBackFor, [.. r.Attributes.Select(a => a.Type)]));
                return r.Attributes.Any(a => a.Type == CKA.CKA_VALUE_LEN && a.GetValueAsUlong() > 32)
                    ? PolicyDecision.Deny("CKA_VALUE_LEN above 32 bytes")
                    : PolicyDecision.Allow;
            }, "CKA_VALUE_LEN at most 32 bytes"))
            .Build();
        return (policy, seen);
    }

    [Fact]
    public void ReadBackTemplate_IsStillJudgedByTheTemplateRule_WithoutSensitivityOrExtractability()
    {
        (ICryptoPolicy policy, var seen) = ValueLenCappedOptIn(KeyMaterialExportKind.KdfOutput);
        WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            seen.Clear();

            Assert.Equal(32, ikm.DeriveBytes(HkdfMechanism(), 32).Length);

            (KeyMaterialExportKind? readBackFor, CKA[] types) = Assert.Single(seen);
            Assert.Equal(KeyMaterialExportKind.KdfOutput, readBackFor);
            Assert.DoesNotContain(types, t => t is CKA.CKA_SENSITIVE or CKA.CKA_EXTRACTABLE);
            Assert.Contains(CKA.CKA_VALUE_LEN, types);

            var e = Assert.Throws<CryptoPolicyViolationException>(() => ikm.DeriveBytes(HkdfMechanism(), 33));
            Assert.Contains("CKA_VALUE_LEN above 32 bytes", e.Message);
        });
    }

    // The template rule is consulted only once the export rule allowed the kind; it can refuse, never allow.
    [Fact]
    public void ReadBackTemplate_ExportRefused_TemplateRuleNotConsulted()
    {
        (ICryptoPolicy policy, var seen) = ValueLenCappedOptIn(KeyMaterialExportKind.EcdhSharedSecret);
        var tagged = new KeyTemplateRequest(CKO.CKO_SECRET_KEY, []) { ReadBackFor = KeyMaterialExportKind.KdfOutput };

        Assert.False(policy.Evaluate(tagged).IsAllowed);
        Assert.Empty(seen);
    }

    // === The read-back grant ======================================================================

    // The tag is set only on the operation the grant is passed to: the same derivation from the caller, before,
    // while the read-back is open but without the grant, or after, is untagged.
    [Fact]
    public void ReadBackGrant_TagsOnlyTheEphemeralKeysCreation()
    {
        var policy = new RecordingPolicy();
        WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Extractable().Sensitive(false).Build();
            policy.Seen.Clear();

            using (SecretReadBack readBack = session.BeginReadBack(KeyMaterialExportKind.KdfOutput))
            {
                using (Pkcs11Key insideGrant = ikm.Derive(HkdfMechanism(), template)) { }
                byte[] value = readBack.Read(grant => ikm.Derive(HkdfMechanism(), template, grant), 32, ReadBackFailures.KdfOutput);
                CryptographicOperations.ZeroMemory(value);
            }
            using Pkcs11Key after = ikm.Derive(HkdfMechanism(), template);

            KeyTemplateRequest[] templates = [.. policy.Seen.OfType<KeyTemplateRequest>()];
            Assert.Equal(3, templates.Length);
            Assert.Null(templates[0].ReadBackFor);
            Assert.Equal(KeyMaterialExportKind.KdfOutput, templates[1].ReadBackFor);
            Assert.Null(templates[2].ReadBackFor);
        });
    }

    // Only the grant open on the session tags: a closed grant, another session's, or anything else implementing the
    // interface is refused before the policy or the token is asked, so a tag can never outlive or escape its read-back.
    [Fact]
    public void ReadBackGrant_NotOpenOnTheSession_IsRefused()
    {
        ICryptoPolicy policy = OptIn(KeyMaterialExportKind.KdfOutput);
        using var library = ManagedToken.NewLibrary(policy);
        using var session = ManagedToken.OpenSession(library);
        using var other = ManagedToken.OpenSession(library);
        using var ikm = ImportIkm(session);
        using var otherIkm = ImportIkm(other);
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Extractable().Sensitive(false).Build();

        IReadBackGrant closed;
        using (SecretReadBack readBack = session.BeginReadBack(KeyMaterialExportKind.KdfOutput))
            closed = CaptureGrant(readBack, ikm, template);
        Assert.Throws<InvalidOperationException>(() => ikm.Derive(HkdfMechanism(), template, closed));
        Assert.Throws<InvalidOperationException>(() => ikm.Derive(HkdfMechanism(), template, new ForeignGrant()));

        using SecretReadBack otherReadBack = other.BeginReadBack(KeyMaterialExportKind.KdfOutput);
        IReadBackGrant otherGrant = CaptureGrant(otherReadBack, otherIkm, template);
        Assert.Throws<InvalidOperationException>(() => ikm.Derive(HkdfMechanism(), template, otherGrant));
    }

    // The grant a read-back hands its factory, captured after one successful read.
    private static IReadBackGrant CaptureGrant(SecretReadBack readBack, Pkcs11Key ikm, ObjectTemplate template)
    {
        IReadBackGrant? captured = null;
        byte[] value = readBack.Read(grant =>
        {
            captured = grant;
            return ikm.Derive(HkdfMechanism(), template, grant);
        }, 32, ReadBackFailures.KdfOutput);
        CryptographicOperations.ZeroMemory(value);
        return captured!;
    }

    private sealed class ForeignGrant : IReadBackGrant
    {
        public void ReportExport() { }
        public void Dispose() { }
    }

    // A logger sink that calls back into the session while the library creates a read-back's ephemeral key
    // (the lock is reentrant) is the caller, not the read-back: its non-sensitive template is refused.
    [Fact]
    public void ReentrantLoggerSink_DuringReadBack_IsNotTagged()
    {
        var sink = new ReentrantLogger();
        using var library = new ManagedSoftToken().Load(new Pkcs11LibraryOptions { LoggerFactory = new CapturingLoggerFactory(sink), Policy = OptIn(KeyMaterialExportKind.KdfOutput) });
        using var session = ManagedToken.OpenSession(library);
        using var ikm = ImportIkm(session);
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Extractable().Sensitive(false).Build();

        Exception? reentrant = null;
        sink.OnDeriveTrace = () => reentrant = Record.Exception(() => ikm.Derive(HkdfMechanism(), template).Dispose());

        byte[] okm = HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info);
        CryptographicOperations.ZeroMemory(okm);

        var e = Assert.IsType<CryptoPolicyViolationException>(reentrant);
        Assert.Null(Assert.IsType<KeyTemplateRequest>(e.Request).ReadBackFor);
    }

    // Runs OnDeriveTrace once, from inside the session's DeriveKey trace.
    private sealed class ReentrantLogger : Microsoft.Extensions.Logging.ILogger
    {
        public Action? OnDeriveTrace { get; set; }
        IDisposable? Microsoft.Extensions.Logging.ILogger.BeginScope<TState>(TState state) => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (OnDeriveTrace is { } run && formatter(state, exception).EndsWith("::DeriveKey", StringComparison.Ordinal))
            {
                OnDeriveTrace = null;
                run();
            }
        }
    }

    // A custom policy that calls back into the session while judging a read-back's own request is the caller
    // too: what it submits is untagged, and judged by the opt-in policy it delegates to.
    [Fact]
    public void ReentrantPolicy_DuringReadBack_IsNotTagged()
    {
        var policy = new ReentrantPolicy(OptIn(KeyMaterialExportKind.KdfOutput));
        WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Extractable().Sensitive(false).Build();
            Exception? reentrant = null;
            policy.OnTaggedRequest = () => reentrant = Record.Exception(() => ikm.Derive(HkdfMechanism(), template).Dispose());

            byte[] okm = HkdfPkcs11.DeriveKey(Sha256, ikm, 32, Salt, Info);
            CryptographicOperations.ZeroMemory(okm);

            var e = Assert.IsType<CryptoPolicyViolationException>(reentrant);
            Assert.Null(Assert.IsType<KeyTemplateRequest>(e.Request).ReadBackFor);
        });
    }

    // Delegates to inner; runs OnTaggedRequest once, from inside the first tagged template's evaluation.
    private sealed class ReentrantPolicy(ICryptoPolicy inner) : ICryptoPolicy
    {
        public Action? OnTaggedRequest { get; set; }
        public string Name => inner.Name;
        public bool AllowsOverride => inner.AllowsOverride;
        public PolicyDecision Evaluate(PolicyRequest request)
        {
            if (request is KeyTemplateRequest { ReadBackFor: not null } && OnTaggedRequest is { } run)
            {
                OnTaggedRequest = null;
                run();
            }
            return inner.Evaluate(request);
        }
    }

    // A refused export opens no grant, and leaves the session usable.
    [Fact]
    public void ReadBackGrant_ExportRefused_OpensNothing() => WithSession(CryptoPolicy.Recommended, session =>
    {
        Assert.Throws<CryptoPolicyViolationException>(() => session.BeginReadBack(KeyMaterialExportKind.KdfOutput));

        // The session's lease was released: another thread can use it.
        Exception? other = null;
        var thread = new Thread(() => other = Record.Exception(() => session.GenerateAesKey().Dispose()));
        thread.Start();
        thread.Join();
        Assert.Null(other);
    });

    // A refused export is reported as the policy refusal even while another thread holds the session: the
    // policy is asked before the lock is taken.
    [Fact]
    public void ReadBackGrant_ExportRefused_WhileSessionBusy_ReportsThePolicy() => WithSession(CryptoPolicy.Recommended, session =>
    {
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var holder = new Thread(() =>
        {
            using (session.Core.AcquireExclusive())
            {
                held.Set();
                release.Wait();
            }
        });
        holder.Start();
        held.Wait();
        try
        {
            Assert.Throws<CryptoPolicyViolationException>(() => session.BeginReadBack(KeyMaterialExportKind.KdfOutput));
        }
        finally
        {
            release.Set();
            holder.Join();
        }
    });

    // Another thread cannot use the session, so it can never be judged under the grant's tag.
    [Fact]
    public void ReadBackGrant_HoldsTheSessionExclusively() => WithSession(OptIn(KeyMaterialExportKind.KdfOutput), session =>
    {
        using (session.BeginReadBack(KeyMaterialExportKind.KdfOutput))
        {
            Exception? other = null;
            var thread = new Thread(() => other = Record.Exception(() => session.GenerateAesKey().Dispose()));
            thread.Start();
            thread.Join();

            Assert.IsType<InvalidOperationException>(other);
            Assert.Throws<InvalidOperationException>(() => session.BeginReadBack(KeyMaterialExportKind.KdfOutput));
        }
    });

    // === The tag is the library's alone ==========================================================

    [Theory]
    [InlineData(typeof(KeyTemplateRequest))]
    [InlineData(typeof(KeyAgreementKdfRequest))]
    public void ReadBackFor_CannotBeSetFromOutsideTheLibrary(Type requestType)
    {
        PropertyInfo property = requestType.GetProperty("ReadBackFor")!;

        Assert.True(property.GetMethod!.IsPublic);
        Assert.True(property.SetMethod!.IsAssembly);
    }

    [Fact]
    public void Describe_NamesTheReadBack()
    {
        var request = new KeyTemplateRequest(CKO.CKO_SECRET_KEY, []) { ReadBackFor = KeyMaterialExportKind.KdfOutput };

        Assert.Equal("key template (CKO_SECRET_KEY) (read-back for KdfOutput)", request.Describe());
        Assert.Equal("key template (CKO_SECRET_KEY)", new KeyTemplateRequest(CKO.CKO_SECRET_KEY, []).Describe());
    }

    // === Inventory of the requests a read-back tags ===============================================

    // A tagged request is exempt from part of the policy (a template from CKA_SENSITIVE / CKA_EXTRACTABLE, an ECDH
    // CKD_NULL from the KDF allow-list). Whatever the operation handed the read-back's grant submits is tagged. This
    // pins, for every read-back path, exactly which requests that is, so a change that hands the grant further (a
    // helper object, a vendor-quirk retry) fails here and gets reviewed instead of silently inheriting the exemption.

    // Allows everything and records each tagged request as it is judged: its description and, for a template, the
    // attribute types it carries (the attributes are released after the call, so they are read here).
    private sealed class TagInventoryPolicy : ICryptoPolicy
    {
        public List<string> Tagged { get; } = [];
        public string Name => "Tag inventory";
        public bool AllowsOverride => false;

        public PolicyDecision Evaluate(PolicyRequest request)
        {
            switch (request)
            {
                case KeyTemplateRequest { ReadBackFor: not null } template:
                    Tagged.Add($"{template.Describe()} [{string.Join(", ", template.Attributes.Select(a => a.Type))}]");
                    break;
                case KeyAgreementKdfRequest { ReadBackFor: not null } kdf:
                    Tagged.Add(kdf.Describe());
                    break;
            }
            return PolicyDecision.Allow;
        }
    }

    private static readonly Dictionary<string, Action<TagInventoryPolicy>> ReadBackPaths = new()
    {
        ["Pkcs11Key.DeriveRawSecret (P-256)"] = policy => WithSession(policy, session =>
        {
            using var alice = session.GenerateEcKeyAgreementKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
            using var bob = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            alice.DeriveRawSecret(bob.ExportSubjectPublicKeyInfo());
        }),
        ["Pkcs11Key.DeriveRawSecret (X25519)"] = policy =>
            WithMontgomeryKey(X25519Oid, X25519Shared, policy, (key, _) => key.DeriveRawSecret(MontgomerySpki("1.3.101.110", X25519BobPublic))),
        ["Pkcs11Key.DeriveBytes (HKDF)"] = policy => WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            ikm.DeriveBytes(HkdfMechanism(), 42);
        }),
        ["HkdfPkcs11.DeriveKey"] = policy => WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            HkdfPkcs11.DeriveKey(Sha256, ikm, 42, Salt, Info);
        }),
        ["SP800108HmacCounterKdfPkcs11.DeriveKey"] = policy => WithSession(policy, session =>
        {
            using var ikm = ImportIkm(session);
            using var kdf = new SP800108HmacCounterKdfPkcs11(ikm, Sha256);
            kdf.DeriveKey(Salt, Info, 32);
        }),
        // The managed token has no CKM_PKCS5_PBKD2: the policy judges the template, then the token refuses.
        ["Rfc2898DeriveBytesPkcs11.Pbkdf2"] = policy => WithSession(policy, session =>
            Assert.ThrowsAny<Pkcs11Exception>(() => Rfc2898DeriveBytesPkcs11.Pbkdf2(session, Ikm, Salt, 1000, Sha256, 32))),
        // The fake ML-KEM module answers attribute reads only: the policy judges the template, then it refuses.
        ["MLKemPkcs11.Encapsulate"] = policy => WithFakeMlKem(policy, publicOnly: true, mlkem =>
            AssertModuleRefused(() => mlkem.Encapsulate(out _, out _))),
        ["MLKemPkcs11.Decapsulate"] = policy => WithFakeMlKem(policy, publicOnly: false, mlkem =>
            AssertModuleRefused(() => mlkem.Decapsulate(new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes]))),
    };

    // The ephemeral object every read-back creates: a generic secret, non-sensitive and extractable so it can be read,
    // with every usage attribute present and false.
    private const string EphemeralSecretAttributes =
        "CKA_CLASS, CKA_KEY_TYPE, CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_ENCRYPT, CKA_DECRYPT, CKA_SIGN, CKA_VERIFY, CKA_WRAP, CKA_UNWRAP, CKA_DERIVE";

    private const string EcdhCkdNull = "CKM_ECDH1_DERIVE with CKD_NULL (read-back for EcdhSharedSecret)";
    private const string EcdhTemplate = $"key template (read-back for EcdhSharedSecret) [{EphemeralSecretAttributes}, CKA_VALUE_LEN]";
    private const string KdfTemplate = $"key template (read-back for KdfOutput) [{EphemeralSecretAttributes}, CKA_VALUE_LEN]";
    private const string KemTemplate = $"key template (read-back for KemSharedSecret) [{EphemeralSecretAttributes}, CKA_TOKEN, CKA_VALUE_LEN]";

    // Changing a row is a security review: say in the PR why the new request needs the read-back exemption.
    private static readonly Dictionary<string, string[]> ExpectedTags = new()
    {
        ["Pkcs11Key.DeriveRawSecret (P-256)"] = [EcdhCkdNull, EcdhTemplate],
        ["Pkcs11Key.DeriveRawSecret (X25519)"] = [EcdhCkdNull, EcdhTemplate],
        ["Pkcs11Key.DeriveBytes (HKDF)"] = [KdfTemplate],
        ["HkdfPkcs11.DeriveKey"] = [KdfTemplate],
        ["SP800108HmacCounterKdfPkcs11.DeriveKey"] = [KdfTemplate],
        // C_GenerateKey is the one path that knows the class for certain.
        ["Rfc2898DeriveBytesPkcs11.Pbkdf2"] = [$"key template (CKO_SECRET_KEY) (read-back for KdfOutput) [{EphemeralSecretAttributes}, CKA_VALUE_LEN]"],
        ["MLKemPkcs11.Encapsulate"] = [KemTemplate],
        ["MLKemPkcs11.Decapsulate"] = [KemTemplate],
    };

    public static TheoryData<string> ReadBackPathNames() => [.. ReadBackPaths.Keys];

    [Theory]
    [MemberData(nameof(ReadBackPathNames))]
    public void ReadBack_TagsExactlyTheInventoriedRequests(string path)
    {
        var policy = new TagInventoryPolicy();

        ReadBackPaths[path](policy);

        Assert.Equal(ExpectedTags[path], policy.Tagged);
    }

    // Every read-back path is inventoried, and only these two request types can carry the tag: a new one would be
    // exempted by the evaluator without appearing here.
    [Fact]
    public void ReadBack_InventoryCoversEveryPathAndTaggableRequestType()
    {
        Assert.Equal(ExpectedTags.Keys.Order(), ReadBackPaths.Keys.Order());

        Type[] taggable = [.. typeof(PolicyRequest).Assembly.GetTypes()
            .Where(t => t.IsSubclassOf(typeof(PolicyRequest)) && t.GetProperty(nameof(KeyTemplateRequest.ReadBackFor)) is not null)
            .OrderBy(t => t.Name)];
        Assert.Equal([typeof(KeyAgreementKdfRequest), typeof(KeyTemplateRequest)], taggable);
    }
}
