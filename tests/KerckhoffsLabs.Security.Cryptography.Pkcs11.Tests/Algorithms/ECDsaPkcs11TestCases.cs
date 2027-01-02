using System.Security.Cryptography;
using BclECCurve = System.Security.Cryptography.ECCurve;
using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

/// <summary>
/// Backend-agnostic ECDsaPkcs11 tests: sign/verify (byte[] + span overloads) cross-verified under the
/// BCL, raw SignHash/VerifyHash, public-parameter export, and the unsupported BCL surface. Curve is a
/// parameter so each wrapper supplies the curves its backend implements (SoftHSM: P-256/384/521;
/// opencryptoki: P-256). Cases skip where the backend lacks EC key-pair generation + ECDSA.
/// </summary>
internal static class ECDsaPkcs11TestCases
{
    // Curve under test -> (CKA_EC_PARAMS OID, hash paired with the curve, expected exported OID value).
    private static (byte[] oid, HashAlgorithmName hash, string? expectedOidValue) Spec(string curve) => curve switch
    {
        "P-256" => (TestKeys.EcP256Oid, HashAlgorithmName.SHA256, BclECCurve.NamedCurves.nistP256.Oid.Value),
        "P-384" => (TestKeys.EcP384Oid, HashAlgorithmName.SHA384, BclECCurve.NamedCurves.nistP384.Oid.Value),
        "P-521" => (TestKeys.EcP521Oid, HashAlgorithmName.SHA512, BclECCurve.NamedCurves.nistP521.Oid.Value),
        "brainpoolP256r1" => (TestKeys.EcBrainpoolP256r1Oid, HashAlgorithmName.SHA256, "1.3.36.3.3.2.8.1.1.7"),
        "brainpoolP384r1" => (TestKeys.EcBrainpoolP384r1Oid, HashAlgorithmName.SHA384, "1.3.36.3.3.2.8.1.1.11"),
        "brainpoolP512r1" => (TestKeys.EcBrainpoolP512r1Oid, HashAlgorithmName.SHA512, "1.3.36.3.3.2.8.1.1.13"),
        "secp256k1" => (TestKeys.EcSecp256k1Oid, HashAlgorithmName.SHA256, "1.3.132.0.10"),
        _ => throw new ArgumentOutOfRangeException(nameof(curve), curve, "Unknown EC curve."),
    };

    private static Pkcs11Session OpenSession(IPkcs11Backend backend) =>
        backend.OpenSession();

    private static Pkcs11Key GenerateEcKey(Pkcs11Session session, byte[] ecOid)
    {
        string label = $"ec-prov-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);

        using var pubTpl = ObjectTemplate.ForPublicKey(CKK.CKK_EC)
            .Label(label).Id(id).Verify().EcParams(ecOid).Build();
        using var privTpl = ObjectTemplate.ForPrivateKey(CKK.CKK_EC)
            .Label(label).Id(id).Sign().Build();

        return session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), pubTpl, privTpl);
    }

    private static void DestroyByLabel(Pkcs11Session session, string label)
    {
        using var filter = ObjectTemplate.Empty().Label(label).Build();
        foreach (var k in session.FindKeys(filter))
        {
            k.Destroy();
            k.Dispose();
        }
    }

    // Generates an EC key pair for the curve, wraps it as ECDsaPkcs11, runs the body with the
    // curve-matched hash, then destroys the key. Skips where the backend lacks EC keygen / ECDSA.
    private static void WithEcDsa(IPkcs11Backend backend, string curve, Action<ECDsaPkcs11, HashAlgorithmName> body) =>
        WithEcDsa(backend, curve, ec => body(ec, Spec(curve).hash));

    private static void WithEcDsa(IPkcs11Backend backend, string curve, Action<ECDsaPkcs11> body) =>
        WithEcDsa(backend, curve, (_, ec) => body(ec));

    // Overload exposing the session for tests that need UsePolicy(CryptoPolicy.AllowInsecure) (e.g. SHA-224/SHA-1).
    private static void WithEcDsa(IPkcs11Backend backend, string curve, Action<Pkcs11Session, ECDsaPkcs11> body)
    {
        if (!backend.Supports(CKM.CKM_EC_KEY_PAIR_GEN) || !backend.Supports(CKM.CKM_ECDSA))
            Assert.Skip("Backend does not advertise CKM_EC_KEY_PAIR_GEN + CKM_ECDSA.");

        var (oid, _, _) = Spec(curve);
        using var session = OpenSession(backend);
        using var key = GenerateEcKey(session, oid);
        try
        {
            using var ec = new ECDsaPkcs11(key);
            body(session, ec);
        }
        finally
        {
            try { key.Destroy(); } catch { /* best-effort cleanup */ }
        }
    }

    // A token reports a signature of the wrong length as CKR_SIGNATURE_LEN_RANGE, which PKCS#11 defines as
    // invalid solely because of its length: like the BCL, the signature does not verify, rather than throwing.
    // NSS 3.51 reports it as CKR_DATA_LEN_RANGE instead, a code PKCS#11 reserves for input data of a bad
    // length, which the library does not take as a verdict; on that token the call may throw it.
    internal static void Assert_VerifyData_SignatureOfTheWrongLength_ReturnsFalse(
        IPkcs11Backend backend, bool tokenReportsItAsDataLenRange = false) =>
        WithEcDsa(backend, "P-256", (ec, hash) =>
        {
            byte[] data = Encoding.UTF8.GetBytes("a signature of the wrong length");
            byte[] sig = ec.SignData(data, hash);

            AssertDoesNotVerify(() => ec.VerifyData(data.AsSpan(), sig.AsSpan(0, sig.Length - 1), hash), tokenReportsItAsDataLenRange);
            AssertDoesNotVerify(() => ec.VerifyData(data.AsSpan(), [.. sig, 0], hash), tokenReportsItAsDataLenRange);
            AssertDoesNotVerify(() => ec.VerifyHash(SHA256.HashData(data), sig[..^1]), tokenReportsItAsDataLenRange);
        });

    private static void AssertDoesNotVerify(Func<bool> verify, bool dataLenRangeAllowed)
    {
        try
        {
            Assert.False(verify());
        }
        catch (Pkcs11Exception e) when (dataLenRangeAllowed && e.ReturnValue == CKR.CKR_DATA_LEN_RANGE)
        {
            // The token's misreport of a signature of the wrong length; see above.
        }
    }

    internal static void Assert_Ctor_NonEcKey_Throws(IPkcs11Backend backend)
    {
        using var session = OpenSession(backend);
        string label = $"ec-wrongtype-{Guid.NewGuid():N}";
        using (var t = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label(label).ValueLen(32).Encrypt().Decrypt().OnToken(backend.SupportsTokenObjects).Build())
        {
            using var _ = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), t);
        }
        try
        {
            using var key = session.OpenKey(label);
            var ex = Assert.Throws<ArgumentException>(() => new ECDsaPkcs11(key));
            Assert.Equal("key", ex.ParamName);
        }
        finally { DestroyByLabel(session, label); }
    }

    // Curve × hash matrix: ECDSA signs whatever digest it is handed, so curve and digest are
    // independent. Cross-verify each signature under the BCL from the exported public key (raw r‖s).
    internal static void Assert_SignVerifyData_CurveHashMatrix_RoundTrips(IPkcs11Backend backend, string curve, string hashName) =>
        WithEcDsa(backend, curve, ec =>
        {
            var hash = new HashAlgorithmName(hashName);
            byte[] data = Encoding.UTF8.GetBytes($"ecdsa {curve}/{hashName}");
            byte[] sig = ec.SignData(data, hash);
            Assert.True(ec.VerifyData(data, sig, hash));

            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            Assert.True(bcl.VerifyData(data, sig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

            byte[] tampered = [.. data];
            tampered[0] ^= 0xFF;
            Assert.False(ec.VerifyData(tampered, sig, hash));
        });

    internal static void Assert_TrySignData_Span_VerifyData_Span_RoundTrips(IPkcs11Backend backend, string curve) =>
        WithEcDsa(backend, curve, (ec, hash) =>
        {
            byte[] data = Encoding.UTF8.GetBytes("combined hash+sign on token");
            byte[] dest = new byte[256];

            Assert.True(ec.TrySignData(data, dest, hash, out int written));
            Assert.True(written > 0);

            var sig = dest.AsSpan(0, written);
            Assert.True(ec.VerifyData(data.AsSpan(), sig, hash));

            byte[] tampered = [.. data];
            tampered[0] ^= 0xFF;
            Assert.False(ec.VerifyData(tampered.AsSpan(), sig, hash));
        });

    // SHA-224 ECDSA signing maps to CKM_ECDSA_SHA224, gated like SHA-1 (no BCL HashAlgorithmName
    // constant, no benefit over SHA-256), so it requires the AllowInsecure policy. Uses the span TrySignData /
    // VerifyData(ReadOnlySpan, …) overloads; every array and span overload takes the same on-token path
    // (Assert_EveryDataOverload_InBothFormats_SignsOnTokenAndInteroperatesWithBcl).
    internal static void Assert_TrySignData_Sha224_UnderAllowInsecure_RoundTrips(IPkcs11Backend backend, string curve)
    {
        backend.RequireMechanisms(CKM.CKM_ECDSA_SHA224);
        WithEcDsa(backend, curve, (session, ec) =>
        {
            using (session.UsePolicy(CryptoPolicy.AllowInsecure))
            {
                var hash = new HashAlgorithmName("SHA224");
                byte[] data = Encoding.UTF8.GetBytes("sha224 combined hash+sign on token");
                byte[] dest = new byte[256];

                Assert.True(ec.TrySignData(data, dest, hash, out int written));
                Assert.True(written > 0);

                var sig = dest.AsSpan(0, written);
                Assert.True(ec.VerifyData(data.AsSpan(), sig, hash));

                byte[] tampered = [.. data];
                tampered[0] ^= 0xFF;
                Assert.False(ec.VerifyData(tampered.AsSpan(), sig, hash));
            }
        });
    }

    // Requires CKM_ECDSA_SHA224 for the same reason the round-trip case above does: SignDataInternal
    // checks _key.SupportsMechanism first and only reaches the combined-mechanism path guarded by the
    // session's crypto policy check when the token advertises it. Without that check here, a build that doesn't advertise it
    // (confirmed in CI: SoftHSM 2.5 / PKCS11 v2.40 does not, unlike the SoftHSM2 build used elsewhere in
    // this suite) takes the managed HashData fallback instead, which throws NotSupportedException, not
    // CryptoPolicyViolationException — a real failure this exact gap caused, not a hypothetical one.
    internal static void Assert_TrySignData_Sha224_WithoutAllowInsecure_Throws(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_ECDSA_SHA224);
        WithEcDsa(backend, "P-256", (_, ec) =>
            Assert.Throws<CryptoPolicyViolationException>(() =>
                ec.TrySignData(Encoding.UTF8.GetBytes("x"), new byte[256], new HashAlgorithmName("SHA224"), out int _)));
    }

    private static bool BclSupports(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA3-256" => SHA3_256.IsSupported,
        "SHA3-384" => SHA3_384.IsSupported,
        "SHA3-512" => SHA3_512.IsSupported,
        _ => throw new ArgumentOutOfRangeException(nameof(hash), hash.Name, "Not a SHA-3 hash."),
    };

    // Every array and span overload signs and verifies with the combined CKM_ECDSA_SHA3_* where the token has
    // it, or hashes with the BCL's SHA-3 before raw CKM_ECDSA. Returns whether the BCL has the hash, which the
    // BCL's own cross-check needs.
    private static bool RequireSha3(IPkcs11Backend backend, HashAlgorithmName hash)
    {
        bool bcl = BclSupports(hash);
        if (!bcl && !backend.Supports(Pkcs11MechanismMap.EcdsaSign(hash).Type))
            Assert.Skip($"Neither the token's combined ECDSA mechanism nor the host BCL has {hash.Name}.");
        return bcl;
    }

    // SHA-3 signs and verifies through every overload that takes a hash name, and they all agree: each one's
    // P1363 signature verifies through the others, and under the BCL from the exported public key.
    internal static void Assert_Sha3_SignVerifyData_EveryOverload_RoundTrips(IPkcs11Backend backend, string hashName)
    {
        var hash = new HashAlgorithmName(hashName);
        bool bcl = RequireSha3(backend, hash);
        WithEcDsa(backend, "P-256", ec =>
        {
            byte[] data = Encoding.UTF8.GetBytes($"ecdsa over {hashName}");
            byte[] tampered = [.. data];
            tampered[0] ^= 0xFF;

            byte[] destination = new byte[256];
            Assert.True(ec.TrySignData(data, destination, hash, out int written));
            List<byte[]> signatures = [destination[..written], ec.SignData(data, hash), ec.SignData(data, 0, data.Length, hash)];

            using var bclEc = bcl ? ECDsa.Create(ec.ExportParameters(includePrivateParameters: false)) : null;
            foreach (byte[] sig in signatures)
            {
                Assert.True(ec.VerifyData(data.AsSpan(), sig, hash));
                Assert.False(ec.VerifyData(tampered.AsSpan(), sig, hash));
                Assert.True(ec.VerifyData(data, sig, hash));
                Assert.False(ec.VerifyData(tampered, sig, hash));
                if (bclEc is not null)
                    Assert.True(bclEc.VerifyData(data, sig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            }
        });
    }

    // ecdsa_secp256r1_sha3_256_test.json from C2SP/wycheproof, tcId 2 ("valid"): a DER signature over "Msg"
    // under a fixed P-256 public key.
    private static readonly byte[] WycheproofEcPoint = Convert.FromHexString(
        "04410404AAEC73635726F213FB8A9E64DA3B8632E41495A944D0045B522EBA7240FAD587D9315798AAA3A5BA01775787CED05EAAF7B4E09FC81D6D1AA546E8365D525D");
    private static readonly byte[] WycheproofMessage = Convert.FromHexString("4D7367");
    private static readonly byte[] WycheproofDerSignature = Convert.FromHexString(
        "3044022010228BEAF773CAEFF22A94602E9EFF1923DCC51B277F64B482EA63218C350B0D02202104C8343F8970A28C9EB221A63C857EF385E758EACCC5F7D2AE975553A1534B");

    // The vector verifies through VerifyData(span) as r‖s, and, where the BCL has SHA3-256, through the byte[]
    // overload as r‖s and as DER; a tampered message or signature does not.
    internal static void Assert_Sha3_256_WycheproofVector_Verifies_AndTamperedDoesNot(IPkcs11Backend backend)
    {
        if (!backend.Supports(CKM.CKM_ECDSA))
            Assert.Skip("Backend does not advertise CKM_ECDSA.");
        var hash = HashAlgorithmName.SHA3_256;
        bool bcl = RequireSha3(backend, hash);

        using var session = OpenSession(backend);
        using var template = ObjectTemplate.ForPublicKey(CKK.CKK_EC)
            .Label($"ec-wycheproof-{Guid.NewGuid():N}").Verify().OnToken(false)
            .EcParams(TestKeys.EcP256Oid)
            .Attribute(CKA.CKA_EC_POINT, WycheproofEcPoint)
            .Build();
        using var key = session.ImportKey(template);
        try
        {
            using var ec = new ECDsaPkcs11(key);
            byte[] der = WycheproofDerSignature;
            byte[] ieee = [.. der.AsSpan(4, 32), .. der.AsSpan(38, 32)];
            byte[] tampered = [.. WycheproofMessage];
            tampered[^1] ^= 0x01;
            byte[] badIeee = [.. ieee];
            badIeee[^1] ^= 0x01;
            byte[] badDer = [.. der];
            badDer[^1] ^= 0x01;

            Assert.True(ec.VerifyData(WycheproofMessage.AsSpan(), ieee, hash));
            Assert.False(ec.VerifyData(tampered.AsSpan(), ieee, hash));
            Assert.False(ec.VerifyData(WycheproofMessage.AsSpan(), badIeee, hash));
            if (!bcl)
                return;

            Assert.True(ec.VerifyData(WycheproofMessage, ieee, hash));
            Assert.True(ec.VerifyData(WycheproofMessage, der, hash, DSASignatureFormat.Rfc3279DerSequence));
            Assert.False(ec.VerifyData(tampered, der, hash, DSASignatureFormat.Rfc3279DerSequence));
            Assert.False(ec.VerifyData(WycheproofMessage, badDer, hash, DSASignatureFormat.Rfc3279DerSequence));
        }
        finally
        {
            try { key.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }

    internal static void Assert_TrySignData_DestinationTooSmall_ReturnsFalse(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, hash) =>
        {
            byte[] data = Encoding.UTF8.GetBytes("too small destination");
            Assert.False(ec.TrySignData(data, new byte[1], hash, out int written));
            Assert.Equal(0, written);
        });

    internal static void Assert_SignHash_VerifyHash_RoundTrips(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("raw ecdsa over a digest"));
            byte[] sig = ec.SignHash(hash);
            Assert.True(ec.VerifyHash(hash, sig));

            hash[0] ^= 0xFF;
            Assert.False(ec.VerifyHash(hash, sig));
        });

    internal static void Assert_SignHash_NullHash_Throws(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
            Assert.Throws<ArgumentNullException>(() => ec.SignHash(null!)));

    internal static void Assert_VerifyHash_NullArguments_Throw(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
        {
            Assert.Throws<ArgumentNullException>(() => ec.VerifyHash(null!, new byte[64]));
            Assert.Throws<ArgumentNullException>(() => ec.VerifyHash(new byte[32], null!));
        });

    internal static void Assert_ExportParameters_PublicOnly_FromPublicHandle_ReturnsPoint(IPkcs11Backend backend, string curve)
    {
        var (_, _, expectedOidValue) = Spec(curve);
        WithEcDsa(backend, curve, (ec, _) =>
        {
            var p = ec.ExportParameters(includePrivateParameters: false);
            Assert.Equal(expectedOidValue, p.Curve.Oid.Value);
            Assert.NotNull(p.Q.X);
            Assert.NotNull(p.Q.Y);
            Assert.Null(p.D); // private parts must not be set
        });
    }

    // Cross-library verification: export the public key, rebuild an ECDsa from it, verify the PKCS#11
    // signature under the BCL — catches a wrong named-curve OID or mangled point. CKM_ECDSA emits raw
    // r‖s, so the BCL interprets the signature as IEEE P1363.
    internal static void Assert_SignData_VerifiesUnderBclFromExportedPublicKey(IPkcs11Backend backend, string curve)
    {
        PropertyTestSupport.RequireBclCurve(curve);
        WithEcDsa(backend, curve, (ec, hash) =>
        {
            byte[] data = Encoding.UTF8.GetBytes("cross-library verify");
            byte[] sig = ec.SignData(data, hash);

            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            Assert.True(bcl.VerifyData(data, sig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        });
    }

    internal static void Assert_ExportParameters_Private_ThrowsInsecure(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
            Assert.Throws<CryptoPolicyViolationException>(() => ec.ExportParameters(includePrivateParameters: true)));

    internal static void Assert_ExportExplicitParameters_Throws(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
            Assert.Throws<NotSupportedException>(() => ec.ExportExplicitParameters(includePrivateParameters: false)));

    internal static void Assert_ImportParameters_Throws(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
            Assert.Throws<NotSupportedException>(() => ec.ImportParameters(default)));

    internal static void Assert_GenerateKey_Throws(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) =>
            Assert.Throws<NotSupportedException>(() => ec.GenerateKey(BclECCurve.NamedCurves.nistP256)));

    // === Curves whose group order is one bit longer than the field ====================
    // On secp160r1 and secp224k1, n is just above 2^160 and 2^224, so r and s can take one byte more than a
    // coordinate. A DER signature is converted to r‖s sized from n for the token, not from KeySize (the
    // field size, as the BCL reports it). Valid signatures from the Wycheproof test vectors (C2SP/wycheproof),
    // ecdsa_secp224k1_sha256_test.json and ecdsa_secp160r1_sha256_test.json, each with its own public key.

    private sealed record WycheproofVector(string Curve, string Wx, string Wy, string Msg, string Sig);

    private static readonly Dictionary<string, WycheproofVector> OrderVectors = new(StringComparer.Ordinal)
    {
        // tcId 352, "k*G has a large x-coordinate": s is 29 bytes.
        ["secp224k1/352"] = new("secp224k1",
            "2cad534f3a9b9f7af75ef6b52b34e98b39afca1f76cdb3a3478d5e04",
            "05f4b39f0b8e0e89e4d21c43d7046501cbc5506344f717487860c76a",
            "313233343030",
            "303e021d00fffffffffffffffffffffffffffffffffffffffffffffffeffffe56c021d010000000000000000000000000001dce8d2ec6184caf0a971769fb1f4"),
        // tcId 1, "valid pseudorandom signature": r is 28 bytes, s 28 bytes with its sign-padding zero.
        ["secp224k1/1"] = new("secp224k1",
            "2ef983fa542b64472e2bc405d9eedd861acc9a7f814fad8275ce6b9a",
            "3459ba4ab52164883bd29eb6ac7e6d22ac7d302c053dc39684928ef9",
            "",
            "303d021c464bb0fb437b06922073e124528486e500b1394a05e86b0bf58aa70b021d00f2819cdd8f311adae3930586d1fb883ae071cc8d60435904ffb9d872"),
        // tcId 351, "k*G has a large x-coordinate": s is 21 bytes.
        ["secp160r1/351"] = new("secp160r1",
            "9452cac89fd846036b3f4ddf995da4bc958e1911",
            "5f8b30d6cca6988ab496ff2f17e24f08faac75b7",
            "313233343030",
            "302e021500ffffffffffffffffffffffffffffffff7ffffffc02150100000000000000000001f4c8f927aed3ca752254"),
        // tcId 1, "valid pseudorandom signature".
        ["secp160r1/1"] = new("secp160r1",
            "b0046a56f874d30ea2ba7ac1a935fd9d754ee641",
            "7b9a54d275806819ec30b15618f5625115241f46",
            "",
            "302c021449c9656cd8cbee4456548d63a7fc480791909c4202146ff78980793ee086a2e66e01a490bdfc03f2d302"),
        // tcId 168, "Signature with special case values r=0 and s=0": invalid.
        ["secp160r1/168"] = new("secp160r1",
            "50cd6584a80522992ecc20c20280c358c15e5085",
            "e0a12cbbb20fbec12ce194c0f90b72331db90fce",
            "313233343030",
            "3006020100020100"),
    };

    // r and s each take the group order's byte length in the token's r‖s form.
    private static int SignatureFieldSize(string curve)
    {
        Assert.True(Pkcs11CurveCatalog.Default.TryGetByName(curve, out Pkcs11CurveInfo? info));
        return (info.OrderSizeBits + 7) / 8;
    }

    // Imports the vector's public key and runs the body on it. The curves are below the default policy's
    // floor, so the body runs under AllowInsecure. Tokens don't agree on the error for a curve they don't
    // implement; one that refuses the key skips when its CKM_ECDSA key-size range leaves the curve out.
    private static void WithVectorKey(IPkcs11Backend backend, WycheproofVector v, Action<ECDsaPkcs11> body)
    {
        backend.RequireMechanism(CKM.CKM_ECDSA);
        Assert.True(Pkcs11CurveCatalog.Default.TryGetByName(v.Curve, out Pkcs11CurveInfo? info));
        using var session = OpenSession(backend);
        using IDisposable insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var template = ObjectTemplate.ForPublicKey(CKK.CKK_EC)
            .EcParams(info.ToCurve().GetEcParams())
            .Attribute(CKA.CKA_EC_POINT, TestKeys.DerEcPoint(Convert.FromHexString(v.Wx), Convert.FromHexString(v.Wy)))
            .Verify()
            .OnToken(false)
            .Build();
        Pkcs11Key key;
        try
        {
            key = backend.SkipIfRefusedOutsideKeySize(CKM.CKM_ECDSA, info.FieldSizeBits, () => session.ImportKey(template));
        }
        // A token can generate keys on a curve and still not import public keys on it: FreeHSM's C_CreateObject
        // takes P-256, P-384 and P-521 only, and answers secp256k1 with CKR_CURVE_NOT_SUPPORTED.
        catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_CURVE_NOT_SUPPORTED or CKR.CKR_DOMAIN_PARAMS_INVALID)
        {
            Assert.Skip($"The token does not import public keys on {v.Curve} ({ex.ReturnValue}).");
            throw; // unreachable: Assert.Skip throws
        }

        using (key)
        {
            using var ec = new ECDsaPkcs11(key);
            body(ec);
        }
    }

    internal static void Assert_VerifyHash_DerSignature_OrderLongerThanField_Verifies(IPkcs11Backend backend, string vector)
    {
        WycheproofVector v = OrderVectors[vector];
        WithVectorKey(backend, v, ec =>
        {
            byte[] msg = Convert.FromHexString(v.Msg);
            byte[] der = Convert.FromHexString(v.Sig);
            byte[] hash = SHA256.HashData(msg);

            Assert.True(ec.VerifyHash(hash, der, DSASignatureFormat.Rfc3279DerSequence));
            Assert.True(ec.VerifyData(msg, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

            // The same signature in the token's r‖s form, r and s each as long as the order.
            byte[] ieee = DssSignatureEncoding.DerToIeeeP1363(der, SignatureFieldSize(v.Curve))!;
            Assert.True(ec.VerifyHash(hash, ieee));
            Assert.True(ec.VerifyHash(hash, ieee, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

            byte[] tampered = [.. der];
            tampered[^1] ^= 0x01;
            Assert.False(ec.VerifyHash(hash, tampered, DSASignatureFormat.Rfc3279DerSequence));
        });
    }

    // r and s are numbers below the order, so about one P-256 signature in 128 has one of them a byte or more
    // shorter than the order. The r‖s form pads it with zeros to 32 bytes and DER encodes it in its fewest bytes; both
    // must verify on the token. And a signature the token makes comes back at the full width whatever its r and s:
    // the case signs until one of them is short, checking every signature's length and that the BCL verifies it.
    // After pkcs11-check's fixed-vector width cases (https://github.com/mingulov/pkcs11-check, ckr/test_ckr_verify.py,
    // 0.3.0); the short signatures here are found at run time, by the BCL and by the token.
    internal static void Assert_SignatureWithAShortRorS_VerifiesAndComesBackAtFullWidth(IPkcs11Backend backend)
    {
        const int Width = 32;
        const int Attempts = 4096; // the chance of no short r or s in 4096 signatures is about 1e-14
        byte[] hash = SHA256.HashData("kl short r or s"u8);
        static bool HasAShortHalf(byte[] ieee) => ieee[0] == 0 || ieee[Width] == 0;

        // The BCL signs until r or s is short; the token verifies that signature in both forms.
        using (ECDsa bcl = ECDsa.Create(BclECCurve.NamedCurves.nistP256))
        {
            byte[] ieee = Enumerable.Range(0, Attempts).Select(_ => bcl.SignHash(hash)).FirstOrDefault(HasAShortHalf)
                ?? throw new InvalidOperationException($"No BCL signature with a short r or s in {Attempts}.");
            byte[] der = ToDer(ieee, Width);
            ECParameters pub = bcl.ExportParameters(includePrivateParameters: false);
            var vector = new WycheproofVector("nistP256", Convert.ToHexString(pub.Q.X!), Convert.ToHexString(pub.Q.Y!), "", "");
            WithVectorKey(backend, vector, ec =>
            {
                Assert.True(ec.VerifyHash(hash, ieee), "The token refuses an r‖s signature with a short r or s.");
                Assert.True(ec.VerifyHash(hash, der, DSASignatureFormat.Rfc3279DerSequence), "The token refuses a DER signature with a short r or s.");
                byte[] tampered = [.. ieee];
                tampered[^1] ^= 0x01;
                Assert.False(ec.VerifyHash(hash, tampered));
            });
        }

        // The token signs until r or s is short; every signature is full width and verifies under the BCL.
        WithEcDsa(backend, "P-256", ec =>
        {
            using ECDsa verifier = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            for (int i = 0; i < Attempts; i++)
            {
                byte[] signature = ec.SignHash(hash);
                Assert.Equal(2 * Width, signature.Length);
                Assert.True(verifier.VerifyHash(hash, signature), "The BCL refuses a signature the token made.");
                if (HasAShortHalf(signature))
                    return;
            }
            Assert.Fail($"No token signature with a short r or s in {Attempts}.");
        });
    }

    // The DER SEQUENCE of two INTEGERs for an r‖s signature, each integer in its fewest bytes.
    private static byte[] ToDer(byte[] ieee, int width)
    {
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(new System.Numerics.BigInteger(ieee.AsSpan(0, width), isUnsigned: true, isBigEndian: true));
            writer.WriteInteger(new System.Numerics.BigInteger(ieee.AsSpan(width), isUnsigned: true, isBigEndian: true));
        }
        return writer.Encode();
    }

    // An r‖s signature's length is checked against the order's, not KeySize's: the vector's signature, 2 * 29
    // bytes on secp224k1 and 2 * 21 on secp160r1, verifies through every IEEE P1363 entry point, and one
    // of twice the field's length, or one byte off, does not.
    internal static void Assert_VerifyHash_P1363_OrderLongerThanField_TakesTheOrdersLength(IPkcs11Backend backend, string vector)
    {
        WycheproofVector v = OrderVectors[vector];
        WithVectorKey(backend, v, ec =>
        {
            const DSASignatureFormat p1363 = DSASignatureFormat.IeeeP1363FixedFieldConcatenation;
            byte[] msg = Convert.FromHexString(v.Msg);
            byte[] hash = SHA256.HashData(msg);
            int fieldSize = SignatureFieldSize(v.Curve);
            byte[] ieee = DssSignatureEncoding.DerToIeeeP1363(Convert.FromHexString(v.Sig), fieldSize)!;
            Assert.Equal(2 * ((ec.KeySize + 7) / 8) + 2, ieee.Length);

            Assert.True(ec.VerifyHash(hash, ieee));
            Assert.True(ec.VerifyHash(hash.AsSpan(), ieee.AsSpan()));
            Assert.True(ec.VerifyHash(hash, ieee, p1363));
            Assert.True(ec.VerifyData(msg, ieee, HashAlgorithmName.SHA256));
            Assert.True(ec.VerifyData(msg.AsSpan(), ieee.AsSpan(), HashAlgorithmName.SHA256));
            Assert.True(ec.VerifyData(msg, ieee, HashAlgorithmName.SHA256, p1363));

            // Each half's leading byte dropped: twice the field's length.
            byte[] fieldLength = [.. ieee.AsSpan(1, fieldSize - 1), .. ieee.AsSpan(fieldSize + 1)];
            foreach (byte[] wrong in (byte[][])[fieldLength, ieee[..^1], [.. ieee, 0x00]])
            {
                string length = $"a {wrong.Length}-byte signature";
                Assert.False(ec.VerifyHash(hash, wrong), length);
                Assert.False(ec.VerifyHash(hash, wrong, p1363), length);
                Assert.False(ec.VerifyData(msg.AsSpan(), wrong.AsSpan(), HashAlgorithmName.SHA256), length);
                Assert.False(ec.VerifyData(msg, wrong, HashAlgorithmName.SHA256, p1363), length);
            }
        });
    }

    internal static void Assert_VerifyHash_DerZeroSignature_ReturnsFalse(IPkcs11Backend backend)
    {
        WycheproofVector v = OrderVectors["secp160r1/168"];
        WithVectorKey(backend, v, ec =>
        {
            byte[] msg = Convert.FromHexString(v.Msg);
            byte[] der = Convert.FromHexString(v.Sig);

            Assert.False(ec.VerifyHash(SHA256.HashData(msg), der, DSASignatureFormat.Rfc3279DerSequence));
            Assert.False(ec.VerifyData(msg, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        });
    }

    // Wycheproof ecdsa_secp256k1_sha256_bitcoin_test.json, tcId 464 ("r = p - n + 1, x(k*G) = 1"), added upstream
    // after pkcs11-check 0.3.0 refreshed its Wycheproof pin (https://github.com/mingulov/pkcs11-check, sources.toml).
    // s = 1 and the empty message put x(u1·G + u2·Q) at 1, so x mod n is 1, not r: the signature is invalid in plain
    // ECDSA, not only in Bitcoin's. On secp256k1, p - n is about 2^128, so r + n can reach p. A verifier that skips
    // the reduction mod n by also comparing x against r + n must first check r + n < p; one that does not takes
    // (r + n) mod p = p + 1 mod p = 1 = x, and accepts.
    private static readonly WycheproofVector RPlusNPastTheFieldVector = new("secp256k1",
        "2ff2a886e60b814963cf60db62cc4d0510efca3220833013e1f97891b655f9c6",
        "aa6df83c7e059539e4342f82067d80502f31bdb81cdfaf56a348b8201ad0b092",
        "",
        "30160211014551231950b75fc4402da1722fc9baef020101");

    internal static void Assert_Secp256k1_RPlusNPastTheField_ReturnsFalse(IPkcs11Backend backend)
    {
        WycheproofVector v = RPlusNPastTheFieldVector;
        WithVectorKey(backend, v, ec =>
        {
            // The token holds the vector's point, so a false below is the signature's, not the key's.
            ECParameters imported = ec.ExportParameters(includePrivateParameters: false);
            Assert.Equal(Convert.FromHexString(v.Wx), imported.Q.X);
            Assert.Equal(Convert.FromHexString(v.Wy), imported.Q.Y);

            byte[] msg = Convert.FromHexString(v.Msg);
            byte[] der = Convert.FromHexString(v.Sig);
            byte[] hash = SHA256.HashData(msg);
            byte[] ieee = DssSignatureEncoding.DerToIeeeP1363(der, SignatureFieldSize(v.Curve))!;

            Assert.False(ec.VerifyHash(hash, ieee));
            Assert.False(ec.VerifyHash(hash, der, DSASignatureFormat.Rfc3279DerSequence));
            Assert.False(ec.VerifyData(msg, ieee, HashAlgorithmName.SHA256));
            Assert.False(ec.VerifyData(msg, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        });
    }

    // A key generated on the curve: the token's r‖s takes the order's length for r and s, and a DER
    // signature made from it verifies, under the BCL too.
    internal static void Assert_SignHash_OrderLongerThanField_RoundTrips(IPkcs11Backend backend, string curve)
    {
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA);
        Assert.True(Pkcs11CurveCatalog.Default.TryGetByName(curve, out Pkcs11CurveInfo? info));
        using var session = OpenSession(backend);
        using IDisposable insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var key = backend.SkipIfRefusedOutsideKeySize(CKM.CKM_EC_KEY_PAIR_GEN, info.FieldSizeBits,
            () => GenerateEcKey(session, info.ToCurve().GetEcParams()));
        try
        {
            using var ec = new ECDsaPkcs11(key);
            Assert.Equal(info.FieldSizeBits, ec.KeySize);
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"ecdsa on {curve}"));

            // The IEEE P1363 sign goes into an array sized from the order, not the field, so r‖s must be the
            // order's width and verify: a signature cut to the field's width would fail here.
            byte[] p1363 = ec.SignHash(hash);
            Assert.Equal(2 * SignatureFieldSize(curve), p1363.Length);
            Assert.True(ec.VerifyHash(hash, p1363));

            byte[] der = ec.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence);
            Assert.True(ec.VerifyHash(hash, der, DSASignatureFormat.Rfc3279DerSequence));

            byte[] data = Encoding.UTF8.GetBytes("signed data");
            byte[] derData = ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            Assert.True(ec.VerifyData(data, derData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

            // Under the BCL too, where the platform implements the curve (macOS has neither). DER only: the BCL
            // sizes IEEE P1363 from the field (56 bytes on secp224k1, 40 on secp160r1), one byte short of an r or
            // s that needs the order's width, so it refuses the order-width signature this library produces.
            using ECDsa? bcl = TryCreateBcl(ec.ExportParameters(includePrivateParameters: false));
            if (bcl is not null)
                Assert.True(bcl.VerifyHash(hash, der, DSASignatureFormat.Rfc3279DerSequence));
        }
        finally
        {
            try { key.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }

    // Raw CKM_ECDSA signs the hash it is given. A module that digested it again verified its own signatures
    // (verification digested too), so only a third party can tell: the BCL verifies the token's signature.
    internal static void Assert_SignHash_VerifiesUnderBcl(IPkcs11Backend backend, string curve)
    {
        PropertyTestSupport.RequireBclCurve(curve);
        WithEcDsa(backend, curve, (ec, hash) =>
        {
            byte[] digest = hash.Name switch
            {
                "SHA256" => SHA256.HashData(Encoding.UTF8.GetBytes("raw ecdsa, checked elsewhere")),
                "SHA384" => SHA384.HashData(Encoding.UTF8.GetBytes("raw ecdsa, checked elsewhere")),
                _ => SHA512.HashData(Encoding.UTF8.GetBytes("raw ecdsa, checked elsewhere")),
            };
            byte[] signature = ec.SignHash(digest);

            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            Assert.True(bcl.VerifyHash(digest, signature));
        });
    }

    public static TheoryData<string, int> DigestLengthsByCurve => new()
    {
        { "P-256", 20 }, { "P-256", 48 }, { "P-256", 64 },
        { "P-384", 32 }, { "P-384", 64 },
        { "P-521", 48 }, { "P-521", 64 },
    };

    // Raw CKM_ECDSA with a digest of another length than the curve's order: FIPS 186-5 §6.4.1 takes the leftmost
    // bits of a longer digest, as many as the order has, and a shorter one whole, so SHA-512's 64 bytes sign on P-256
    // as their first 32. The BCL does the same, so it verifies the token's signature of each, and the token verifies
    // its own. A module that hands the TPM, or its own code, the digest as it is, refuses or signs another number
    // (tpm2-pkcs11 before 3980772 picked the TPM's hash by the curve and refused the rest).
    internal static void Assert_SignHash_DigestOfAnyLength_VerifiesUnderBcl(IPkcs11Backend backend, string curve, int digestLength)
    {
        PropertyTestSupport.RequireBclCurve(curve);
        byte[] digest = RandomNumberGenerator.GetBytes(digestLength);
        byte[] changed = [.. digest];
        changed[^1] ^= 0x01;
        WithEcDsa(backend, curve, ec =>
        {
            byte[] signature = ec.SignHash(digest);
            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            Assert.True(bcl.VerifyHash(digest, signature), $"The BCL refuses the token's {curve} signature of a {digestLength}-byte digest.");
            Assert.True(ec.VerifyHash(digest, signature), $"The token refuses its own {curve} signature of a {digestLength}-byte digest.");
            // A change in the digest's last byte is cut off past the order's length on P-256 and P-384, so only the
            // digests the order covers whole are checked with it.
            if (digestLength * 8 <= ec.KeySize)
                Assert.False(bcl.VerifyHash(changed, signature), "The token's signature verified for a changed digest.");
        });
    }

    public static TheoryData<CKM> EcdsaHashMechanisms =>
    [
        CKM.CKM_ECDSA_SHA1, CKM.CKM_ECDSA_SHA256, CKM.CKM_ECDSA_SHA384, CKM.CKM_ECDSA_SHA512,
        CKM.CKM_ECDSA_SHA3_256, CKM.CKM_ECDSA_SHA3_384, CKM.CKM_ECDSA_SHA3_512,
    ];

    // A combined ECDSA mechanism the token advertises for signing hashes the data and signs the hash (§6.3.13): its
    // P-256 signature, an r ‖ s of 64 bytes, verifies under the BCL over the data with that hash. A token that
    // advertises one whose hash it lacks fails here (tpm2-pkcs11 before 02ba5f7 listed CKM_ECDSA_SHA* whatever the
    // TPM's hashes). SHA-1 signs under an AllowInsecure lease. CKM_ECDSA_SHA224 is left out: .NET has no SHA-224 to
    // check it with. A mechanism not advertised with CKF_SIGN skips, as does a SHA-3 hash this platform's .NET lacks.
    internal static void Assert_AdvertisedEcdsaHashMechanism_VerifiesUnderBcl(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        backend.RequireMechanismFlags(mechanism, f => f.Sign, "CKF_SIGN");
        (HashAlgorithmName hash, bool available) = mechanism switch
        {
            CKM.CKM_ECDSA_SHA1 => (HashAlgorithmName.SHA1, true),
            CKM.CKM_ECDSA_SHA256 => (HashAlgorithmName.SHA256, true),
            CKM.CKM_ECDSA_SHA384 => (HashAlgorithmName.SHA384, true),
            CKM.CKM_ECDSA_SHA512 => (HashAlgorithmName.SHA512, true),
            CKM.CKM_ECDSA_SHA3_256 => (HashAlgorithmName.SHA3_256, SHA3_256.IsSupported),
            CKM.CKM_ECDSA_SHA3_384 => (HashAlgorithmName.SHA3_384, SHA3_384.IsSupported),
            _ => (HashAlgorithmName.SHA3_512, SHA3_512.IsSupported),
        };
        byte[] data = Encoding.UTF8.GetBytes($"signed with {mechanism}");
        if (!available)
            Assert.Skip($"This platform's .NET has no {hash.Name} to check {mechanism} against.");
        using var session = OpenSession(backend);
        using IDisposable? insecure = mechanism == CKM.CKM_ECDSA_SHA1 ? session.UsePolicy(CryptoPolicy.AllowInsecure) : null;
        using var key = GenerateEcKey(session, Spec("P-256").oid);
        try
        {
            byte[] signature = session.Core.Sign(new Mechanism(mechanism), key.PrivateHandle, data);
            Assert.Equal(64, signature.Length);
            using var ec = new ECDsaPkcs11(key);
            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            Assert.True(bcl.VerifyData(data, signature, hash), $"The BCL refuses the token's {mechanism} signature.");
        }
        finally
        {
            try { key.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }

    // Raw CKM_ECDSA on P-521 with a digest shorter than the 66-byte field: SHA-1's 20 bytes, SHA-224's 28 and
    // SHA-256's 32. FIPS 186-5 §6.4.1 takes such a digest whole as the integer e (only a digest longer than the
    // order is truncated), so the token's signature verifies under the BCL, a BCL signature verifies on the token,
    // and neither verifies for a changed digest. RustCrypto's bits2field refuses a digest under half the field,
    // which a module that passes the digest straight through answers with CKR_DATA_LEN_RANGE.
    internal static void Assert_P521_SignHash_ShortDigest_InteroperatesWithBcl(IPkcs11Backend backend, int digestLength)
    {
        PropertyTestSupport.RequireBclCurve("P-521");
        byte[] digest = RandomNumberGenerator.GetBytes(digestLength);
        byte[] changed = [.. digest];
        changed[0] ^= 0x01;

        WithEcDsa(backend, "P-521", ec =>
        {
            byte[] signature = ec.SignHash(digest);
            Assert.Equal(132, signature.Length);
            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            Assert.True(bcl.VerifyHash(digest, signature), "The BCL refuses the token's signature.");
            Assert.True(ec.VerifyHash(digest, signature), "The token refuses its own signature.");
            Assert.False(ec.VerifyHash(changed, signature), "The token's signature verified for a changed digest.");
        });

        using ECDsa signer = ECDsa.Create(BclECCurve.NamedCurves.nistP521);
        byte[] bclSignature = signer.SignHash(digest);
        ECParameters pub = signer.ExportParameters(includePrivateParameters: false);
        var vector = new WycheproofVector("nistP521", Convert.ToHexString(pub.Q.X!), Convert.ToHexString(pub.Q.Y!), "", "");
        WithVectorKey(backend, vector, ec =>
        {
            Assert.True(ec.VerifyHash(digest, bclSignature), "The token refuses the BCL's signature.");
            Assert.False(ec.VerifyHash(changed, bclSignature), "The BCL's signature verified on the token for a changed digest.");
        });
    }

    // Wycheproof ecdsa_secp256r1_sha256_p1363_test.json, tcId 169 ("point at infinity during verify") and
    // tcId 208 ("comparison with point at infinity"): (public key, message, r||s). Verification reaches the
    // point at infinity; the signature is invalid, so VerifyData returns false instead of throwing, as the
    // BCL does. A module answered CKR_FUNCTION_FAILED here rather than CKR_SIGNATURE_INVALID.
    public static TheoryData<int, string, string> PointAtInfinityVectors =>
    [
        (169, "04b533d4695dd5b8c5e07757e55e6e516f7e2c88fa0239e23f60e8ec07dd70f2871b134ee58cc583278456863f33c3a85d881f7d4a39850143e29d4eaf009afe47",
            "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8555555550000000055555555555555553ef7a8e48d07df81a693439654210c70"),
        (208, "04dd86d3b5f4a13e8511083b78002081c53ff467f11ebd98a51a633db76665d25045d5c8200c89f2fa10d849349226d21d8dfaed6ff8d5cb3e1b7e17474ebc18f7",
            "555555550000000055555555555555553ef7a8e48d07df81a693439654210c703333333300000000333333333333333325c7cbbc549e52e763f1f55a327a3aa9"),
    ];

    internal static void Assert_VerifyData_PointAtInfinityVector_ReturnsFalse(IPkcs11Backend backend, int tcId, string publicKey, string signature)
    {
        if (!backend.Supports(CKM.CKM_ECDSA))
            Assert.Skip("Backend does not advertise CKM_ECDSA.");
        byte[] point = Convert.FromHexString(publicKey);
        byte[] message = Convert.FromHexString("313233343030");
        byte[] sig = Convert.FromHexString(signature);

        using var session = OpenSession(backend);
        using var template = ObjectTemplate.ForPublicKey(CKK.CKK_EC)
            .Label($"ec-wycheproof-{tcId}-{Guid.NewGuid():N}").Verify().OnToken(false)
            .EcParams(TestKeys.EcP256Oid)
            .Attribute(CKA.CKA_EC_POINT, [0x04, (byte)point.Length, .. point])
            .Build();
        using var key = session.ImportKey(template);
        try
        {
            using var ec = new ECDsaPkcs11(key);
            Assert.False(ec.VerifyData(message, sig, HashAlgorithmName.SHA256));
            Assert.False(ec.VerifyHash(SHA256.HashData(message), sig));
        }
        finally
        {
            try { key.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }

    private static ECDsa? TryCreateBcl(ECParameters parameters)
    {
        try
        {
            return ECDsa.Create(parameters);
        }
        catch (Exception e) when (e is PlatformNotSupportedException or CryptographicException)
        {
            return null;
        }
    }

    // One nonce reused across two signatures gives the private key away. Signs NonceSamples distinct digests and one
    // digest NonceSamples times, and takes r, the first half of each r‖s signature: the r of distinct digests are all
    // distinct, and the repeated digest's either are too (a random nonce) or all its signatures are the same
    // (a deterministic nonce, RFC 6979), whose r is then distinct from the others'. After pkcs11-check's
    // nonce-quality probe (2a47895b).
    private const int NonceSamples = 32;

    private static void AssertNoNonceRepeats(Func<byte[], byte[]> signHash, Func<int, byte[]> digest)
    {
        static string R(byte[] signature) => Convert.ToHexString(signature, 0, signature.Length / 2);
        string[] distinct = [.. Enumerable.Range(1, NonceSamples).Select(i => R(signHash(digest(i))))];
        byte[] same = digest(0);
        byte[][] repeated = [.. Enumerable.Range(0, NonceSamples).Select(_ => signHash(same))];
        bool deterministic = repeated.All(s => s.AsSpan().SequenceEqual(repeated[0]));
        string[] repeatedR = deterministic ? [R(repeated[0])] : [.. repeated.Select(R)];
        string[] all = [.. distinct, .. repeatedR];
        string[] reused = [.. all.GroupBy(r => r, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key)];
        Assert.True(reused.Length == 0, $"{reused.Length} r value(s) repeat across {all.Length} signatures ({(deterministic ? "deterministic" : "random")} nonces): {string.Join(", ", reused)}.");
    }

    internal static void Assert_SignHash_NeverRepeatsItsNonce(IPkcs11Backend backend) =>
        WithEcDsa(backend, "P-256", (ec, _) => AssertNoNonceRepeats(ec.SignHash, i => SHA256.HashData(BitConverter.GetBytes(i))));

    // === Every data overload, in both formats ==============================

    internal static readonly DSASignatureFormat[] BothFormats =
        [DSASignatureFormat.IeeeP1363FixedFieldConcatenation, DSASignatureFormat.Rfc3279DerSequence];

    /// <summary>
    /// Signs <paramref name="data"/> through every public <see cref="ECDsa"/> overload that takes the message as
    /// an array or a span: each overload's name, the format its signature is in, and the signature. The
    /// offset/count overloads sign the data from inside a longer buffer.
    /// </summary>
    internal static List<(string Overload, DSASignatureFormat Format, byte[] Signature)> SignEveryWay(ECDsa ec, byte[] data, HashAlgorithmName hash)
    {
        const DSASignatureFormat P1363 = DSASignatureFormat.IeeeP1363FixedFieldConcatenation;
        byte[] padded = [0xA5, .. data, 0x5A];
        byte[] destination = new byte[512];
        List<(string, DSASignatureFormat, byte[])> signatures =
        [
            ("SignData(byte[], h)", P1363, ec.SignData(data, hash)),
            ("SignData(byte[], int, int, h)", P1363, ec.SignData(padded, 1, data.Length, hash)),
            ("SignData(ReadOnlySpan, h)", P1363, ec.SignData((ReadOnlySpan<byte>)data, hash)),
            ("SignData(ReadOnlySpan, Span, h)", P1363, destination[..ec.SignData(data, destination, hash)]),
            ("TrySignData(ReadOnlySpan, Span, h)", P1363, ec.TrySignData(data, destination, hash, out int written) ? destination[..written] : []),
        ];
        foreach (DSASignatureFormat format in BothFormats)
        {
            signatures.Add(($"SignData(byte[], h, {format})", format, ec.SignData(data, hash, format)));
            signatures.Add(($"SignData(byte[], int, int, h, {format})", format, ec.SignData(padded, 1, data.Length, hash, format)));
            signatures.Add(($"SignData(ReadOnlySpan, h, {format})", format, ec.SignData((ReadOnlySpan<byte>)data, hash, format)));
            signatures.Add(($"SignData(ReadOnlySpan, Span, h, {format})", format, destination[..ec.SignData(data, destination, hash, format)]));
            signatures.Add(($"TrySignData(ReadOnlySpan, Span, h, {format})", format,
                ec.TrySignData(data, destination, hash, format, out written) ? destination[..written] : []));
        }
        return signatures;
    }

    /// <summary>
    /// Verifies <paramref name="signature"/>, in <paramref name="format"/>, through every public <see cref="ECDsa"/>
    /// overload that takes the message as an array or a span and accepts that format: each overload's name and
    /// its verdict.
    /// </summary>
    internal static List<(string Overload, bool Verified)> VerifyEveryWay(ECDsa ec, byte[] data, byte[] signature, HashAlgorithmName hash, DSASignatureFormat format)
    {
        byte[] padded = [0xA5, .. data, 0x5A];
        List<(string, bool)> verdicts =
        [
            ($"VerifyData(byte[], byte[], h, {format})", ec.VerifyData(data, signature, hash, format)),
            ($"VerifyData(byte[], int, int, byte[], h, {format})", ec.VerifyData(padded, 1, data.Length, signature, hash, format)),
            ($"VerifyData(ReadOnlySpan, ReadOnlySpan, h, {format})", ec.VerifyData((ReadOnlySpan<byte>)data, signature, hash, format)),
        ];
        if (format == DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        {
            verdicts.Add(("VerifyData(byte[], byte[], h)", ec.VerifyData(data, signature, hash)));
            verdicts.Add(("VerifyData(byte[], int, int, byte[], h)", ec.VerifyData(padded, 1, data.Length, signature, hash)));
            verdicts.Add(("VerifyData(ReadOnlySpan, ReadOnlySpan, h)", ec.VerifyData((ReadOnlySpan<byte>)data, (ReadOnlySpan<byte>)signature, hash)));
        }
        return verdicts;
    }

    // CKA_ALLOWED_MECHANISMS as the token reads it: a CK_ULONG array, at the platform's width.
    internal static byte[] AllowedMechanisms(params CKM[] mechanisms)
        => [.. mechanisms.SelectMany(m => BitConverter.GetBytes((ulong)m).AsSpan(0, KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.UnmanagedMemory.NativeULongSize).ToArray())];

    /// <summary>
    /// Every <c>SignData</c>, <c>TrySignData</c> and <c>VerifyData</c> overload that takes the message as an array
    /// or a span, in both signature formats, signs and verifies with a P-256 key whose CKA_ALLOWED_MECHANISMS names
    /// only <c>CKM_ECDSA_SHA256</c> (PKCS#11 v3.2 §4.8): the adapter sends each one to the token's combined
    /// mechanism, so a token that enforces the list refuses none of them, where it would refuse raw
    /// <c>CKM_ECDSA</c> over a host-computed digest (§5.1.6, <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>). Every
    /// signature verifies under the BCL from the exported public key in its own format and through every verify
    /// overload of that format; a tampered message does not. On a module that refuses the list on a public key
    /// only the private key carries it, and on one that refuses it on an EC key at all neither does.
    /// </summary>
    internal static void Assert_EveryDataOverload_InBothFormats_SignsOnTokenAndInteroperatesWithBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA_SHA256);
        HashAlgorithmName hash = HashAlgorithmName.SHA256;

        using var session = OpenSession(backend);
        string label = $"ec-dispatch-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);
        byte[] allowed = AllowedMechanisms(CKM.CKM_ECDSA_SHA256);
        // The list on both keys; then, for a module that refuses it on a public key, on the private key alone,
        // which is the one whose use matters most; then, for one that refuses it on an EC key at all
        // (wolfPKCS11), on neither, where the case still checks every overload against the BCL.
        Pkcs11Key? generated = null;
        foreach ((bool onPublicKey, bool onPrivateKey) in ((bool, bool)[])[(true, true), (false, true), (false, false)])
        {
            using var pubBuilder = ObjectTemplate.ForPublicKey(CKK.CKK_EC).Label(label).Id(id).Verify().EcParams(TestKeys.EcP256Oid);
            using var privBuilder = ObjectTemplate.ForPrivateKey(CKK.CKK_EC).Label(label).Id(id).Sign();
            if (onPublicKey)
                pubBuilder.Attribute(CKA.CKA_ALLOWED_MECHANISMS, allowed);
            if (onPrivateKey)
                privBuilder.Attribute(CKA.CKA_ALLOWED_MECHANISMS, allowed);
            using var pubTpl = pubBuilder.Build();
            using var privTpl = privBuilder.Build();
            try
            {
                generated = session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), pubTpl, privTpl);
                break;
            }
            catch (Pkcs11Exception) when (onPrivateKey)
            {
                // Try with fewer lists.
            }
        }
        Assert.NotNull(generated);

        using var key = generated;
        try
        {
            using var ec = new ECDsaPkcs11(key);
            using var bcl = ECDsa.Create(ec.ExportParameters(includePrivateParameters: false));
            byte[] data = Encoding.UTF8.GetBytes("every overload signs on the token");
            byte[] tampered = [.. data];
            tampered[0] ^= 0xFF;

            foreach ((string overload, DSASignatureFormat format, byte[] signature) in SignEveryWay(ec, data, hash))
            {
                Assert.True(bcl.VerifyData(data, signature, hash, format), $"The BCL does not verify {overload}'s signature.");
                foreach ((string verifier, bool verified) in VerifyEveryWay(ec, data, signature, hash, format))
                    Assert.True(verified, $"{verifier} does not verify {overload}'s signature.");
                foreach ((string verifier, bool verified) in VerifyEveryWay(ec, tampered, signature, hash, format))
                    Assert.False(verified, $"{verifier} verifies {overload}'s signature over a tampered message.");
            }
        }
        finally
        {
            try
            {
                key.Destroy();
            }
            catch (Pkcs11Exception ex)
            {
                TestContext.Current.SendDiagnosticMessage($"Cleanup could not destroy the key pair: {ex.Message}");
            }
        }
    }
}
