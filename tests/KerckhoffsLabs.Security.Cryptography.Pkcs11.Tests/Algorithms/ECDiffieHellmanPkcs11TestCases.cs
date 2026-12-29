using System.Security.Cryptography;
using BclECCurve = System.Security.Cryptography.ECCurve;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

/// <summary>
/// Backend-agnostic ECDiffieHellmanPkcs11 tests. Uses <c>CKM_ECDH1_DERIVE</c> with
/// <see cref="CKD.CKD_NULL"/> (raw secret on the token, KDF in managed code). A P-256 key pair is
/// generated on the token and the derived keys / raw secret are cross-checked against a BCL
/// <see cref="ECDiffieHellman"/> peer. Agreement cases skip where the backend does not advertise
/// EC key-pair generation + ECDH derivation; the non-EC-key constructor check runs anywhere.
/// </summary>
internal static class ECDiffieHellmanPkcs11TestCases
{
    private static Pkcs11Session OpenSession(IPkcs11Backend backend) =>
        backend.OpenSession();

    private static void DestroyByLabel(Pkcs11Session session, string label)
    {
        using var filter = ObjectTemplate.Empty().Label(label).Build();
        foreach (var k in session.FindKeys(filter))
        {
            k.Destroy();
            k.Dispose();
        }
    }

    // Generates a P-256 key pair on the token (private half CKA_DERIVE) and hands the adapter to the
    // body. Skips where the backend lacks EC key-pair generation or ECDH derivation.
    /// <summary>
    /// Runs <paramref name="body"/> against an on-token EC key with the session opted in.
    /// </summary>
    /// <remarks>
    /// Every <c>ECDiffieHellman</c> method returns <c>byte[]</c>, so this adapter reads the agreement
    /// off the token in all of them — it cannot be implemented without extraction. The single gate in
    /// <c>Pkcs11SessionCore.BuildSecureKeyDefaults</c> therefore refuses the whole adapter unless the
    /// caller opts in, which is what these tests do. The refusal is made before the token is called, so
    /// it does not vary by backend; <see cref="ECDiffieHellmanPkcs11Tests_Managed.WithoutAllowInsecure_EveryDerivationIsRefused"/>
    /// covers it.
    /// </remarks>
    private static void WithEcdh(IPkcs11Backend backend, Action<ECDiffieHellmanPkcs11> body)
        => WithEcdh(backend, TestKeys.EcP256Oid, body);

    // As above, on the curve ecParams selects; skips where the token does not generate keys on it.
    private static void WithEcdh(IPkcs11Backend backend, byte[] ecParams, Action<ECDiffieHellmanPkcs11> body)
    {
        if (!backend.Supports(CKM.CKM_EC_KEY_PAIR_GEN) || !backend.Supports(CKM.CKM_ECDH1_DERIVE))
            Assert.Skip("Backend does not advertise CKM_EC_KEY_PAIR_GEN + CKM_ECDH1_DERIVE.");

        using var session = OpenSession(backend);
        using IDisposable insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        string label = $"ecdh-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);

        using var pubTpl = ObjectTemplate.ForPublicKey(CKK.CKK_EC)
            .Label(label).Id(id).EcParams(ecParams).Build();
        using var privTpl = ObjectTemplate.ForPrivateKey(CKK.CKK_EC)
            .Label(label).Id(id).Derive().Build();

        using var key = GenerateKeyPairOrSkip(session, pubTpl, privTpl);
        try
        {
            using var ecdh = new ECDiffieHellmanPkcs11(key);
            body(ecdh);
        }
        finally
        {
            try { key.Destroy(); } catch { /* best-effort */ }
        }
    }

    private static Pkcs11Key GenerateKeyPairOrSkip(Pkcs11Session session, ObjectTemplate publicKey, ObjectTemplate privateKey)
    {
        try
        {
            return session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), publicKey, privateKey);
        }
        catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_CURVE_NOT_SUPPORTED or CKR.CKR_DOMAIN_PARAMS_INVALID)
        {
            Assert.Skip($"The token does not generate keys on this curve ({ex.ReturnValue}).");
            throw; // unreachable: Assert.Skip throws
        }
    }

    internal static void Assert_Ctor_NonEcKey_Throws(IPkcs11Backend backend)
    {
        using var session = OpenSession(backend);
        string label = $"ecdh-wrongtype-{Guid.NewGuid():N}";
        using (var t = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label(label).ValueLen(32).Encrypt().Decrypt().OnToken(backend.SupportsTokenObjects).Build())
        {
            using var _ = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), t);
        }
        try
        {
            using var key = session.OpenKey(label);
            var ex = Assert.Throws<ArgumentException>(() => new ECDiffieHellmanPkcs11(key));
            Assert.Equal("key", ex.ParamName);
        }
        finally { DestroyByLabel(session, label); }
    }

    internal static void Assert_DeriveKeyFromHash_AgreesWithBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);

            byte[] aliceKey = alice.DeriveKeyFromHash(bob.PublicKey, HashAlgorithmName.SHA256);
            byte[] bobKey = bob.DeriveKeyFromHash(alice.PublicKey, HashAlgorithmName.SHA256);

            Assert.Equal(32, aliceKey.Length);
            Assert.Equal(bobKey, aliceKey);
        });

    internal static void Assert_DeriveKeyFromHash_WithPrependAppend_AgreesWithBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);
            byte[] prepend = [1, 2, 3];
            byte[] append = [9, 8, 7, 6];

            byte[] aliceKey = alice.DeriveKeyFromHash(bob.PublicKey, HashAlgorithmName.SHA384, prepend, append);
            byte[] bobKey = bob.DeriveKeyFromHash(alice.PublicKey, HashAlgorithmName.SHA384, prepend, append);

            Assert.Equal(bobKey, aliceKey);
        });

    internal static void Assert_DeriveKeyFromHmac_AgreesWithBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);
            byte[] hmacKey = [0xAA, 0xBB, 0xCC, 0xDD];

            byte[] aliceKey = alice.DeriveKeyFromHmac(bob.PublicKey, HashAlgorithmName.SHA256, hmacKey, null, null);
            byte[] bobKey = bob.DeriveKeyFromHmac(alice.PublicKey, HashAlgorithmName.SHA256, hmacKey, null, null);

            Assert.Equal(bobKey, aliceKey);
        });

    internal static void Assert_DeriveKeyFromHmac_NullKey_UsesSecret_AgreesWithBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);

            byte[] aliceKey = alice.DeriveKeyFromHmac(bob.PublicKey, HashAlgorithmName.SHA256, hmacKey: null, null, null);
            byte[] bobKey = bob.DeriveKeyFromHmac(alice.PublicKey, HashAlgorithmName.SHA256, hmacKey: null, null, null);

            Assert.Equal(bobKey, aliceKey);
        });

    internal static void Assert_DeriveRawSecretAgreement_MatchesBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);

            byte[] aliceZ = alice.DeriveRawSecretAgreement(bob.PublicKey);
            byte[] bobZ = bob.DeriveRawSecretAgreement(alice.PublicKey);

            Assert.Equal(32, aliceZ.Length);
            Assert.Equal(bobZ, aliceZ);
        });

    // P-521's field is 521 bits, so its secret is 66 bytes: a byte count rounded down to 65 used to
    // truncate the secret the token derives.
    internal static void Assert_DeriveRawSecretAgreement_P521_MatchesBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, Pkcs11ECCurve.NamedCurves.NistP521.GetEcParams(), alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP521);

            byte[] aliceZ = alice.DeriveRawSecretAgreement(bob.PublicKey);
            byte[] bobZ = bob.DeriveRawSecretAgreement(alice.PublicKey);

            Assert.Equal(66, aliceZ.Length);
            Assert.Equal(bobZ, aliceZ);
        });

    internal static void Assert_DeriveKeyMaterial_AgreesWithBcl(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);

            // DeriveKeyMaterial defaults to DeriveKeyFromHash with SHA-256.
            Assert.Equal(bob.DeriveKeyMaterial(alice.PublicKey), alice.DeriveKeyMaterial(bob.PublicKey));
        });

    internal static void Assert_PublicKey_ExportsTokenPoint(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            ECParameters fromExport = alice.ExportParameters(includePrivateParameters: false);
            ECParameters fromPublicKey = alice.PublicKey.ExportParameters();

            Assert.Equal(fromExport.Q.X, fromPublicKey.Q.X);
            Assert.Equal(fromExport.Q.Y, fromPublicKey.Q.Y);
            Assert.Equal(BclECCurve.NamedCurves.nistP256.Oid.Value, fromPublicKey.Curve.Oid.Value);
        });

    internal static void Assert_DeriveKeyTls_NotSupported(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
        {
            using var bob = ECDiffieHellman.Create(BclECCurve.NamedCurves.nistP256);
            Assert.Throws<NotSupportedException>(
                () => alice.DeriveKeyTls(bob.PublicKey, new byte[16], new byte[64]));
        });

    internal static void Assert_ExportParameters_Private_ThrowsInsecure(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
            Assert.Throws<CryptoPolicyViolationException>(() => alice.ExportParameters(includePrivateParameters: true)));

    internal static void Assert_ImportParameters_NotSupported(IPkcs11Backend backend) =>
        WithEcdh(backend, alice =>
            Assert.Throws<NotSupportedException>(() => alice.ImportParameters(new ECParameters())));

    // CKM_ECDH1_DERIVE takes the peer's point raw (04 || X || Y) or as a DER OCTET STRING (04 len ...). A module
    // that told them apart from the first two bytes took a raw P-256 point whose X begins 0x3F (P-384: 0x5F)
    // for a 63-byte (95-byte) OCTET STRING and dropped two bytes. One peer in 256 does that; this test makes
    // one, and the secret must still match the BCL's.
    internal static void Assert_DeriveRawSecretAgreement_PeerXLooksLikeADerLength_MatchesBcl(IPkcs11Backend backend, string curve)
    {
        var (ecParams, bclCurve, length) = curve == "P-256"
            ? (TestKeys.EcP256Oid, BclECCurve.NamedCurves.nistP256, 32)
            : (TestKeys.EcP384Oid, BclECCurve.NamedCurves.nistP384, 48);
        byte lengthByte = (byte)(2 * length - 1);

        WithEcdh(backend, ecParams, alice =>
        {
            ECDiffieHellman bob = ECDiffieHellman.Create(bclCurve);
            while (bob.ExportParameters(includePrivateParameters: false).Q.X![0] != lengthByte)
            {
                bob.Dispose();
                bob = ECDiffieHellman.Create(bclCurve);
            }
            using (bob)
            {
                byte[] aliceZ = alice.DeriveRawSecretAgreement(bob.PublicKey);
                byte[] bobZ = bob.DeriveRawSecretAgreement(alice.PublicKey);

                Assert.Equal(length, aliceZ.Length);
                Assert.Equal(bobZ, aliceZ);
            }
        });
    }

    // The raw ECDH secret is the X coordinate of the shared point at the field's full width (SEC 1 3.3.1, and
    // CKD_NULL hands it over unchanged), so one secret in 256 begins with a zero byte. A module or adapter that
    // stripped it as a leading zero of an integer gives a 31-byte (P-384: 47-byte) secret, which a random peer
    // makes once in 256 runs. This test searches BCL peers until the secret begins 0x00, and the token's must be
    // the BCL's, at the full width. Bob's public key goes into a failure message; the secret does not.
    internal static void Assert_DeriveRawSecretAgreement_SecretWithALeadingZero_MatchesBcl(IPkcs11Backend backend, string curve)
    {
        var (ecParams, bclCurve, length) = curve == "P-256"
            ? (TestKeys.EcP256Oid, BclECCurve.NamedCurves.nistP256, 32)
            : (TestKeys.EcP384Oid, BclECCurve.NamedCurves.nistP384, 48);

        WithEcdh(backend, ecParams, alice =>
        {
            ECDiffieHellman bob = ECDiffieHellman.Create(bclCurve);
            byte[] bobZ = bob.DeriveRawSecretAgreement(alice.PublicKey);
            for (int tries = 1; bobZ[0] != 0; tries++)
            {
                Assert.True(tries < 16384, $"No {curve} peer of 16384 gave a secret with a leading zero byte.");
                bob.Dispose();
                bob = ECDiffieHellman.Create(bclCurve);
                bobZ = bob.DeriveRawSecretAgreement(alice.PublicKey);
            }
            using (bob)
            {
                Assert.Equal(length, bobZ.Length);
                InputsOnFailure.Run(() =>
                {
                    byte[] aliceZ = alice.DeriveRawSecretAgreement(bob.PublicKey);
                    Assert.Equal(length, aliceZ.Length);
                    Assert.True(bobZ.AsSpan().SequenceEqual(aliceZ), "The token's secret is not the BCL's.");
                }, ("Bob's public key (SubjectPublicKeyInfo)", bob.ExportSubjectPublicKeyInfo()));
            }
        });
    }
}
