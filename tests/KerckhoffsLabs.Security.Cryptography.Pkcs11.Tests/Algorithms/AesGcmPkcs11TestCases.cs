using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

/// <summary>
/// Backend-agnostic AesGcmPkcs11 tests: argument validation, AEAD round-trips (with/without AAD,
/// various tag sizes), authenticity negatives, and a published known-answer vector. Operations skip
/// where the backend does not advertise <c>CKM_AES_GCM</c>. Authentication-failure cases assert an
/// <see cref="AuthenticationTagMismatchException"/> (forgery rejected, not a crash) and pin the module's
/// inner CKR only where the backend declares one, since that code varies by backend (SoftHSM:
/// CKR_ENCRYPTED_DATA_INVALID; opencryptoki may differ).
/// </summary>
internal static class AesGcmPkcs11TestCases
{
    private static byte[] H(string hex) => Convert.FromHexString(hex);

    private static byte[] Iota(int length)
    {
        byte[] b = new byte[length];
        for (int i = 0; i < length; i++) b[i] = (byte)i;
        return b;
    }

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

    // Generates an ephemeral AES-256 key, wraps it as AesGcmPkcs11, runs the body, then destroys it.
    // Skips when the backend does not advertise CKM_AES_GCM.
    private static void WithGcm(IPkcs11Backend backend, Action<AesGcmPkcs11> body, int tagSizeInBytes = 16)
    {
        if (!backend.Supports(CKM.CKM_AES_GCM))
            Assert.Skip("Backend does not advertise CKM_AES_GCM.");

        using var session = OpenSession(backend);
        string label = $"gcm-{Guid.NewGuid():N}";
        using (var t = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label(label).ValueLen(32).Encrypt().Decrypt().OnToken(backend.SupportsTokenObjects).Build())
        {
            using var _ = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), t);
        }
        try
        {
            using var key = session.OpenKey(label);
            using var gcm = new AesGcmPkcs11(key, tagSizeInBytes);
            body(gcm);
        }
        finally { DestroyByLabel(session, label); }
    }

    // Imports a known AES key (by value) so a deterministic vector can be checked.
    private static void WithImportedGcm(IPkcs11Backend backend, byte[] rawKey, Action<AesGcmPkcs11> body, int tagSizeInBytes = 16)
    {
        if (!backend.Supports(CKM.CKM_AES_GCM))
            Assert.Skip("Backend does not advertise CKM_AES_GCM.");

        using var session = OpenSession(backend);
        string label = $"gcm-kat-{Guid.NewGuid():N}";
        using var tpl = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label(label).Value(rawKey).Encrypt().Decrypt().OnToken(backend.SupportsTokenObjects).Build();
        try
        {
            using var key = session.ImportKey(tpl);
            using var gcm = new AesGcmPkcs11(key, tagSizeInBytes);
            body(gcm);
        }
        finally { DestroyByLabel(session, label); }
    }

    // === Construction =====================================================

    internal static void Assert_Ctor_NonAesKey_Throws(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN);
        using var session = OpenSession(backend);
        string label = $"gcm-nonaes-{Guid.NewGuid():N}";
        using (var t = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET)
            .Label(label).ValueLen(32).Sign().OnToken(backend.SupportsTokenObjects).Build())
        {
            using var _ = session.GenerateKey(new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN), t);
        }
        try
        {
            using var key = session.OpenKey(label);
            var ex = Assert.Throws<ArgumentException>(() => new AesGcmPkcs11(key, 16));
            Assert.Equal("key", ex.ParamName);
        }
        finally { DestroyByLabel(session, label); }
    }

    // === Argument validation ==============================================

    internal static void Assert_Encrypt_InvalidNonceLength_Throws(IPkcs11Backend backend, int nonceLength) =>
        WithGcm(backend, gcm =>
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                gcm.Encrypt(new byte[nonceLength], new byte[8], new byte[8], new byte[16]));
            Assert.Equal("nonce", ex.ParamName);
        });

    internal static void Assert_Decrypt_InvalidNonceLength_Throws(IPkcs11Backend backend, int nonceLength) =>
        WithGcm(backend, gcm =>
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                gcm.Decrypt(new byte[nonceLength], new byte[8], new byte[16], new byte[8]));
            Assert.Equal("nonce", ex.ParamName);
        });

    internal static void Assert_Encrypt_InvalidTagLength_Throws(IPkcs11Backend backend, int tagLength) =>
        WithGcm(backend, gcm =>
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                gcm.Encrypt(new byte[12], new byte[8], new byte[8], new byte[tagLength]));
            Assert.Equal("tag", ex.ParamName);
        });

    internal static void Assert_Decrypt_InvalidTagLength_Throws(IPkcs11Backend backend, int tagLength) =>
        WithGcm(backend, gcm =>
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                gcm.Decrypt(new byte[12], new byte[8], new byte[tagLength], new byte[8]));
            Assert.Equal("tag", ex.ParamName);
        });

    internal static void Assert_Encrypt_CiphertextLengthMismatch_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                gcm.Encrypt(new byte[12], new byte[8], new byte[7], new byte[16]));
            Assert.Equal("ciphertext", ex.ParamName);
        });

    internal static void Assert_Decrypt_PlaintextLengthMismatch_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                gcm.Decrypt(new byte[12], new byte[8], new byte[16], new byte[7]));
            Assert.Equal("plaintext", ex.ParamName);
        });

    internal static void Assert_Encrypt_AfterDispose_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            gcm.Dispose();
            Assert.Throws<ObjectDisposedException>(() =>
                gcm.Encrypt(new byte[12], new byte[8], new byte[8], new byte[16]));
        });

    internal static void Assert_Decrypt_AfterDispose_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            gcm.Dispose();
            Assert.Throws<ObjectDisposedException>(() =>
                gcm.Decrypt(new byte[12], new byte[8], new byte[16], new byte[8]));
        });

    // === Round-trips ======================================================

    internal static void Assert_EncryptDecrypt_RoundTrips_WithAad(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Encoding.UTF8.GetBytes("AES-GCM round trip");
            byte[] aad = Encoding.UTF8.GetBytes("associated-data");
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            byte[] decrypted = new byte[plaintext.Length];
            gcm.Decrypt(nonce, ciphertext, tag, decrypted, aad);

            Assert.Equal(plaintext, decrypted);
            Assert.NotEqual(plaintext, ciphertext); // sanity: data was actually transformed
        });

    internal static void Assert_EncryptDecrypt_RoundTrips_NoAad(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Encoding.UTF8.GetBytes("no associated data");
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag);
            byte[] decrypted = new byte[plaintext.Length];
            gcm.Decrypt(nonce, ciphertext, tag, decrypted);

            Assert.Equal(plaintext, decrypted);
        });

    internal static void Assert_EncryptDecrypt_RoundTrips_VariousTagSizes(IPkcs11Backend backend, int tagLen)
    {
        // AesGcmPkcs11.TagByteSizes mirrors the BCL AesGcm, which on macOS is 16..16 — so sub-16
        // tags are unsupported there regardless of the token. Skip those rather than fail.
        if (tagLen < AesGcm.TagByteSizes.MinSize)
            Assert.Skip($"Platform AesGcm minimum tag size is {AesGcm.TagByteSizes.MinSize} bytes.");

        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Iota(40);
            byte[] aad = Iota(13);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[tagLen];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            byte[] decrypted = new byte[plaintext.Length];
            gcm.Decrypt(nonce, ciphertext, tag, decrypted, aad);

            Assert.Equal(plaintext, decrypted);
        }, tagLen);
    }

    // === Authenticity negatives ===========================================

    internal static void Assert_Decrypt_TamperedTag_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Encoding.UTF8.GetBytes("authenticity");
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag);
            tag[0] ^= 0xFF;

            byte[] dest = new byte[plaintext.Length];
            AeadTestSupport.AssertAuthFailure(backend, CKM.CKM_AES_GCM, () => gcm.Decrypt(nonce, ciphertext, tag, dest));
        });

    internal static void Assert_Decrypt_TamperedCiphertext_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Encoding.UTF8.GetBytes("integrity matters");
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag);
            ciphertext[0] ^= 0xFF;

            byte[] dest = new byte[plaintext.Length];
            AeadTestSupport.AssertAuthFailure(backend, CKM.CKM_AES_GCM, () => gcm.Decrypt(nonce, ciphertext, tag, dest));
        });

    internal static void Assert_Decrypt_WrongAad_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Encoding.UTF8.GetBytes("bound to its aad");
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag, Encoding.UTF8.GetBytes("aad-A"));

            byte[] dest = new byte[plaintext.Length];
            AeadTestSupport.AssertAuthFailure(backend, CKM.CKM_AES_GCM, () =>
                gcm.Decrypt(nonce, ciphertext, tag, dest, Encoding.UTF8.GetBytes("aad-B")));
        });

    internal static void Assert_Decrypt_WrongNonce_Throws(IPkcs11Backend backend) =>
        WithGcm(backend, gcm =>
        {
            byte[] nonce = Iota(12);
            byte[] plaintext = Encoding.UTF8.GetBytes("nonce bound");
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];

            gcm.Encrypt(nonce, plaintext, ciphertext, tag);
            byte[] wrongNonce = Iota(12);
            wrongNonce[0] ^= 0xFF;

            byte[] dest = new byte[plaintext.Length];
            AeadTestSupport.AssertAuthFailure(backend, CKM.CKM_AES_GCM, () => gcm.Decrypt(wrongNonce, ciphertext, tag, dest));
        });

    // === byte[] overloads: validated and computed as the BCL's ============

    internal static void Assert_ByteArrayOverloads_NullArguments_FailAsBcl(IPkcs11Backend backend) =>
        WithGcm(backend, AssertNullArgumentsFailAsBcl);

    internal static void Assert_ByteArrayOverloads_MatchBcl(IPkcs11Backend backend)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        WithImportedGcm(backend, key, gcm => AssertArrayOverloadsMatchBcl(gcm, key));
    }

    // Shared with the managed-token suite, which builds its AesGcmPkcs11 without a backend.
    internal static void AssertNullArgumentsFailAsBcl(AesGcmPkcs11 gcm)
    {
        using var bcl = new AesGcm(RandomNumberGenerator.GetBytes(32), 16);
        AeadTestSupport.AssertNullArgumentsFailAsBcl([12, 8, 8, 16], bcl.Encrypt, (n, a, b, c, ad) => gcm.Encrypt(n, a, b, c, ad));
        AeadTestSupport.AssertNullArgumentsFailAsBcl([12, 8, 16, 8], bcl.Decrypt, (n, a, b, c, ad) => gcm.Decrypt(n, a, b, c, ad));
    }

    internal static void AssertArrayOverloadsMatchBcl(AesGcmPkcs11 gcm, byte[] key)
    {
        using var bcl = new AesGcm(key, 16);
        AeadTestSupport.AssertArrayOverloadsMatchBcl(12, 16, bcl.Encrypt,
            (n, a, b, c, ad) => gcm.Encrypt(n, a, b, c, ad), (n, a, b, c, ad) => gcm.Decrypt(n, a, b, c, ad));
    }

    // === Known-answer test ================================================

    // McGrew & Viega AES-GCM test case 16 (256-bit key, 96-bit IV, with AAD): exercises encrypt/decrypt
    // and tag handling end-to-end against a published vector.
    internal static void Assert_Encrypt_KnownAnswer_MatchesReferenceVector(IPkcs11Backend backend)
    {
        byte[] key = H("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        byte[] nonce = H("cafebabefacedbaddecaf888");
        byte[] aad = H("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        byte[] pt = H("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        byte[] expectedCt = H("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
        byte[] expectedTag = H("76fc6ece0f4e1768cddf8853bb2d551b");

        WithImportedGcm(backend, key, gcm =>
        {
            byte[] ct = new byte[pt.Length];
            byte[] tag = new byte[expectedTag.Length];
            gcm.Encrypt(nonce, pt, ct, tag, aad);
            Assert.Equal(expectedCt, ct);
            Assert.Equal(expectedTag, tag);

            byte[] dec = new byte[pt.Length];
            gcm.Decrypt(nonce, expectedCt, expectedTag, dec, aad);
            Assert.Equal(pt, dec);
        });
    }

    // === Edge rows ========================================================

    // Keys, nonces, plaintexts and associated data of all 0x00 or all 0xFF bytes, which the random rows draw almost
    // never: (key bytes, key fill, nonce fill, data fill, plaintext length, associated-data length). No two rows share
    // a key and nonce, since Craton HSM refuses a nonce it has seen under the same key value. The first two are
    // McGrew & Viega test cases 1 and 14.
    public static TheoryData<int, byte, byte, byte, int, int> FilledRows => new()
    {
        { 16, 0x00, 0x00, 0x00, 0, 0 },
        { 32, 0x00, 0x00, 0x00, 16, 0 },
        { 16, 0xFF, 0xFF, 0xFF, 17, 13 },
        { 32, 0xFF, 0xFF, 0xFF, 64, 0 },
        { 16, 0xFF, 0x00, 0x00, 32, 16 },
        { 32, 0x00, 0xFF, 0xFF, 1, 1 },
    };

    private static readonly Dictionary<(int, int), (string Ciphertext, string Tag)> McGrewViega = new()
    {
        [(16, 0)] = ("", "58E2FCCEFA7E3061367F1D57A4E7455A"),
        [(32, 16)] = ("CEA7403D4D606B6E074EC5D3BAF39D18", "D0D1C8A799996BF0265B98B5D48AB919"),
    };

    // The token's ciphertext and tag for a FilledRows row are the BCL's (and the published ones for the two all-zero
    // rows), and it opens the BCL's.
    internal static void Assert_EncryptDecrypt_FilledInputs_MatchBcl(
        IPkcs11Backend backend, int keyBytes, byte keyFill, byte nonceFill, byte dataFill, int plaintextLength, int aadLength)
    {
        static byte[] Filled(int length, byte fill)
        {
            byte[] b = new byte[length];
            b.AsSpan().Fill(fill);
            return b;
        }
        byte[] rawKey = Filled(keyBytes, keyFill);
        byte[] nonce = Filled(12, nonceFill);
        byte[] plaintext = Filled(plaintextLength, dataFill);
        byte[] aad = Filled(aadLength, dataFill);

        byte[] expectedCiphertext = new byte[plaintextLength];
        byte[] expectedTag = new byte[16];
        using (var bcl = new AesGcm(rawKey, 16))
            bcl.Encrypt(nonce, plaintext, expectedCiphertext, expectedTag, aad);
        if (keyFill == 0 && nonceFill == 0 && dataFill == 0 && McGrewViega.TryGetValue((keyBytes, plaintextLength), out var published))
        {
            Assert.Equal(published.Ciphertext, Convert.ToHexString(expectedCiphertext));
            Assert.Equal(published.Tag, Convert.ToHexString(expectedTag));
        }

        WithImportedGcm(backend, rawKey, gcm =>
        {
            byte[] ciphertext = new byte[plaintextLength];
            byte[] tag = new byte[16];
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            Assert.Equal(expectedCiphertext, ciphertext);
            Assert.Equal(expectedTag, tag);

            byte[] decrypted = new byte[plaintextLength];
            gcm.Decrypt(nonce, expectedCiphertext, expectedTag, decrypted, aad);
            Assert.Equal(plaintext, decrypted);
        });
    }

    // === Agreement with the BCL ===========================================

    // A module that ignored ulTagBits round-tripped with itself at every tag size. The token's ciphertext
    // and truncated tag equal the BCL's.
    internal static void Assert_Encrypt_TagSize_MatchesBcl(IPkcs11Backend backend, int tagLen)
    {
        if (tagLen < AesGcm.TagByteSizes.MinSize)
            Assert.Skip($"Platform AesGcm minimum tag size is {AesGcm.TagByteSizes.MinSize} bytes.");
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        WithImportedGcm(backend, rawKey, gcm =>
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] plaintext = Iota(40);
            byte[] aad = Iota(13);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[tagLen];
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            using var bcl = new AesGcm(rawKey, tagLen);
            byte[] expectedCiphertext = new byte[plaintext.Length];
            byte[] expectedTag = new byte[tagLen];
            bcl.Encrypt(nonce, plaintext, expectedCiphertext, expectedTag, aad);
            InputsOnFailure.Run(() =>
            {
                Assert.Equal(expectedCiphertext, ciphertext);
                Assert.Equal(expectedTag, tag);
            }, ("nonce", nonce));
        }, tagLen);
    }

    // Associated data far larger than the tests otherwise use: 8 KiB and 0xFF00 bytes.
    internal static void Assert_EncryptDecrypt_LargeAad_MatchesBcl(IPkcs11Backend backend)
    {
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        WithImportedGcm(backend, rawKey, gcm =>
        {
            using var bcl = new AesGcm(rawKey, 16);
            foreach (int aadLength in (int[])[8192, 0xFF00])
            {
                byte[] nonce = RandomNumberGenerator.GetBytes(12);
                byte[] plaintext = Iota(40);
                byte[] aad = new byte[aadLength];
                for (int i = 0; i < aad.Length; i++) aad[i] = (byte)(i % 251);
                byte[] ciphertext = new byte[plaintext.Length];
                byte[] tag = new byte[16];
                gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);

                byte[] expectedCiphertext = new byte[plaintext.Length];
                byte[] expectedTag = new byte[16];
                bcl.Encrypt(nonce, plaintext, expectedCiphertext, expectedTag, aad);
                Assert.Equal(expectedCiphertext, ciphertext);
                Assert.Equal(expectedTag, tag);

                byte[] decrypted = new byte[plaintext.Length];
                gcm.Decrypt(nonce, ciphertext, tag, decrypted, aad);
                Assert.Equal(plaintext, decrypted);
            }
        });
    }
}
