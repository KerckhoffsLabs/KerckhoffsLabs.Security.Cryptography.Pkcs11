using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

// The OAEP key-transport case compares two AES keys by what CKM_AES_CBC makes of one block under each, and the
// PKCS#1 v1.5 case checks that mechanism's length bound. The compile-time policy analyzer flags both, so its
// warnings are suppressed for this file only.
#pragma warning disable KLPKCS11008, KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>
/// What the algorithms compute, checked on every real backend against a reference the test holds: the RSA-PSS
/// salt and mask the token was asked for, read back out of its signatures, and the PSS parameters it refuses;
/// RSA-OAEP's randomisation, key transport and wrapped-key length; the PKCS#1 v1.5 length bound; raw RSA
/// verification; the RFC 8032 EdDSA variants other than pure Ed25519, and an Ed25519 signature under a mixed-order
/// public key that must not verify; ECDSA on the curves the rest of the suite
/// does not reach; the 224-bit digests; <c>C_DigestKey</c>; key agreement with a KDF, with the cofactor and on
/// X448, the ECDH parameters it refuses and a derived AES key of a length AES does not have; HKDF with SHA-512
/// and with a salt key; SHA-256 key derivation; AES key wrap's IV and integrity check; ML-KEM and HashML-DSA
/// under the wrong key or hash; and a saved digest state, with the refusals of saving and restoring one.
/// </summary>
/// <remarks>
/// <para>
/// A derived secret is compared through an HMAC under it rather than by reading it, so a module that derives
/// only sensitive keys (NSS) runs the same case. The vectors are RFC 8032 §7.1–7.5, RFC 7748 §6.2, FIPS 180-4,
/// FIPS 202 and Wycheproof; a computed reference comes from the .NET runtime.
/// </para>
/// <para>
/// Every object is a session object, destroyed by the case. A case that needs a curve, mechanism or parameter the
/// module does not take skips; where a backend answers differently from PKCS#11, its wrapper says so.
/// </para>
/// </remarks>
internal static class AlgorithmConformanceTestCases
{
    private static readonly byte[] Message = "the quick brown fox jumps over the lazy dog"u8.ToArray();
    private static readonly byte[] Iv = [.. Enumerable.Range(1, 16).Select(i => (byte)i)];

    // A module's answers when it does not take a curve, key type or parameter it was given.
    private static readonly CKR[] NotTaken =
    [
        CKR.CKR_CURVE_NOT_SUPPORTED, CKR.CKR_DOMAIN_PARAMS_INVALID, CKR.CKR_ATTRIBUTE_VALUE_INVALID,
        CKR.CKR_TEMPLATE_INCONSISTENT, CKR.CKR_MECHANISM_PARAM_INVALID, CKR.CKR_MECHANISM_INVALID,
        CKR.CKR_KEY_TYPE_INCONSISTENT,
    ];

    private static void WithSession(IPkcs11Backend backend, Action<Pkcs11SessionCore> body)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try { body(session); }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    // Runs create, and skips the case when the module refuses what it was given as something it does not take.
    private static T OrSkip<T>(Func<T> create, string what)
    {
        try { return create(); }
        catch (Pkcs11Exception ex) when (NotTaken.Contains(ex.ReturnValue))
        {
            Assert.Skip($"The backend does not take {what} ({ex.ReturnValue}).");
            throw;
        }
    }

    // Runs create. A refusal as something the module does not take skips with the reason the wrapper declared,
    // and fails when it declared none: see Assert_EdDsa_Rfc8032Variant_SignsTheKnownAnswer.
    private static T Taken<T>(Func<T> create, string what, string? notTakenBecause)
    {
        try { return create(); }
        catch (Pkcs11Exception ex) when (NotTaken.Contains(ex.ReturnValue))
        {
            if (notTakenBecause is null)
                Assert.Fail($"The backend refused {what} ({ex.ReturnValue}); if it does not take it, declare that in its test wrapper.");
            Assert.Skip(notTakenBecause);
            throw;
        }
    }

    // A template that disposes its attributes with it.
    private sealed class Template(List<ObjectAttribute> attributes) : IDisposable
    {
        public List<ObjectAttribute> Attributes => attributes;

        public void Dispose()
        {
            foreach (ObjectAttribute attribute in attributes)
                attribute.Dispose();
        }
    }

    private static ObjectHandle CreateSecret(Pkcs11SessionCore session, CKK keyType, byte[] value, params CKA[] usages)
    {
        using var template = new Template(
        [
            new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, keyType),
            new(CKA.CKA_TOKEN, false), new(CKA.CKA_VALUE, value),
            .. usages.Select(u => new ObjectAttribute(u, true)),
        ]);
        return session.CreateObject(template.Attributes);
    }

    // A generic secret of the length asked, which can only MAC: the case compares it through an HMAC under it.
    private static Template MacSecretTemplate(ulong length) => new(
    [
        new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET),
        new(CKA.CKA_TOKEN, false), new(CKA.CKA_VALUE_LEN, length), new(CKA.CKA_SIGN, true),
    ]);

    private static byte[] HmacOfDerived(Pkcs11SessionCore session, Mechanism mechanism, ObjectHandle baseKey, ulong length)
    {
        ObjectHandle derived;
        using (Template template = MacSecretTemplate(length))
            derived = session.DeriveKey(mechanism, baseKey, template.Attributes);
        try { return session.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), derived, Message); }
        finally { session.DestroyObject(derived); }
    }

    private static byte[] ValueOfDerived(Pkcs11SessionCore session, Mechanism mechanism, ObjectHandle baseKey, ulong length)
    {
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, length);
        using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var extractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        ObjectHandle derived = session.DeriveKey(mechanism, baseKey, [cls, type, token, valueLen, sensitive, extractable]);
        try { return ReadAttribute(session, derived, CKA.CKA_VALUE); }
        finally { session.DestroyObject(derived); }
    }

    private static byte[] ReadAttribute(Pkcs11SessionCore session, ObjectHandle handle, CKA attribute)
    {
        using var read = session.GetAttributeValue(handle, [attribute]);
        return read[0].GetValueAsByteArray();
    }

    // === DSA ===================================================================

    // CKM_DSA signs a digest of 20, 28, 32, 48 or 64 bytes, the lengths PKCS#11 v3.2 gives its input (Table 59), and
    // refuses another with CKR_DATA_LEN_RANGE in C_Sign and in C_Verify rather than cut it to the subprime, which
    // would sign or verify something other than what was asked. A key pair over the 2048/256 parameters of
    // DSAPkcs11TestCases; the 32-byte digest's signature verifies on the token. Through the raw C_Sign and C_Verify,
    // so the answers are the module's. FreeHSM signed a digest of any length before 2.10.0.
    internal static void Assert_Dsa_DigestOfAnotherLength_IsDataLenRange(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_DSA_KEY_PAIR_GEN, CKM.CKM_DSA);
        byte[] digest = SHA256.HashData(Message);
        byte[] odd = [.. digest, 0x5A]; // 33 bytes
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // DSA is not approved
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var prime = new ObjectAttribute(CKA.CKA_PRIME, DSAPkcs11TestCases.P);
            using var subprime = new ObjectAttribute(CKA.CKA_SUBPRIME, DSAPkcs11TestCases.Q);
            using var generator = new ObjectAttribute(CKA.CKA_BASE, DSAPkcs11TestCases.G);
            session.GenerateKeyPair(new Mechanism(CKM.CKM_DSA_KEY_PAIR_GEN), [token, verify, prime, subprime, generator], [token, sign],
                out ObjectHandle publicKey, out ObjectHandle privateKey);
            try
            {
                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                using var scope = new MechanismParameterScope();
                CK_MECHANISM dsa = new Mechanism(CKM.CKM_DSA).Marshal(scope, out _);
                byte[] signature = new byte[64];

                CKR rv = lowLevel.C_SignInit(sid, in dsa, (NativeCULong)privateKey.ObjectId);
                Assert.True(rv == CKR.CKR_OK, $"C_SignInit(CKM_DSA) returned {rv}.");
                rv = lowLevel.C_Sign(sid, digest, signature, lengthOnly: false, out NativeCULong length);
                Assert.True(rv == CKR.CKR_OK && (ulong)length == 64, $"C_Sign(CKM_DSA) of a 32-byte digest returned {rv} ({(ulong)length} bytes).");

                rv = lowLevel.C_VerifyInit(sid, in dsa, (NativeCULong)publicKey.ObjectId);
                Assert.True(rv == CKR.CKR_OK, $"C_VerifyInit(CKM_DSA) returned {rv}.");
                rv = lowLevel.C_Verify(sid, digest, signature);
                Assert.True(rv == CKR.CKR_OK, $"C_Verify(CKM_DSA) of the 32-byte digest's signature returned {rv}.");

                rv = lowLevel.C_SignInit(sid, in dsa, (NativeCULong)privateKey.ObjectId);
                Assert.True(rv == CKR.CKR_OK, $"C_SignInit(CKM_DSA) returned {rv}.");
                rv = lowLevel.C_Sign(sid, odd, signature, lengthOnly: false, out _);
                Assert.True(rv == CKR.CKR_DATA_LEN_RANGE, $"C_Sign(CKM_DSA) of a 33-byte digest returned {rv}.");

                rv = lowLevel.C_VerifyInit(sid, in dsa, (NativeCULong)publicKey.ObjectId);
                Assert.True(rv == CKR.CKR_OK, $"C_VerifyInit(CKM_DSA) returned {rv}.");
                rv = lowLevel.C_Verify(sid, odd, signature);
                Assert.True(rv == CKR.CKR_DATA_LEN_RANGE, $"C_Verify(CKM_DSA) of a 33-byte digest returned {rv}.");
            }
            finally
            {
                session.DestroyObject(privateKey);
                session.DestroyObject(publicKey);
            }
        });
    }

    // === RSA-PSS ================================================================

    private static readonly (int Salt, CKG Mgf)[] PssSaltsAndMasks =
        [(0, CKG.CKG_MGF1_SHA256), (20, CKG.CKG_MGF1_SHA256), (32, CKG.CKG_MGF1_SHA256), (32, CKG.CKG_MGF1_SHA1)];

    // A CKM_SHA256_RSA_PKCS_PSS signature carries the salt length and mask generation function its parameters
    // name (RFC 8017 §9.1): decoding it with the public key gives a salt of that length under that MGF, and the
    // token verifies it under those parameters and no others (a module may refuse the others at C_VerifyInit
    // instead). One key pair for all of them. ignoresPssParameters records a module that ignores ulSaltLen and mgf:
    // it signs with a hash-length salt and MGF1 over the message hash, and verifies under any salt or MGF.
    internal static void Assert_RsaPss_SignatureCarriesTheSaltAndMaskAsked(IPkcs11Backend backend, bool ignoresPssParameters = false)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_SHA256_RSA_PKCS_PSS);
        WithSession(backend, session =>
        {
            // A salt other than the hash length is outside the default policy.
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            var (pub, priv) = TestKeys.GenerateRsa2048SigningKeyPair(session);
            try
            {
                byte[] n = ReadAttribute(session, pub, CKA.CKA_MODULUS);
                byte[] e = ReadAttribute(session, pub, CKA.CKA_PUBLIC_EXPONENT);
                foreach ((int salt, CKG mgf) in PssSaltsAndMasks)
                {
                    byte[] signature;
                    try { signature = session.Sign(Pss(salt, mgf), priv, Message); }
                    catch (Pkcs11Exception ex) when (mgf != CKG.CKG_MGF1_SHA256 && ex.ReturnValue is CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_ARGUMENTS_BAD)
                    {
                        continue; // A module may tie the MGF hash to the message hash.
                    }

                    CKG otherMgf = mgf == CKG.CKG_MGF1_SHA1 ? CKG.CKG_MGF1_SHA256 : CKG.CKG_MGF1_SHA1;
                    Assert.True(Verifies(session, Pss(salt, mgf), pub, signature), $"salt {salt}, {mgf}: the signature should verify under its own parameters");
                    if (ignoresPssParameters)
                    {
                        Assert.Equal(32, RecoverPssSaltLength(signature, n, e, Message, CKG.CKG_MGF1_SHA256));
                        Assert.True(Verifies(session, Pss(salt + 1, mgf), pub, signature));
                        Assert.True(Verifies(session, Pss(salt, otherMgf), pub, signature));
                        continue;
                    }
                    Assert.Equal(salt, RecoverPssSaltLength(signature, n, e, Message, mgf));
                    Assert.False(Verifies(session, Pss(salt + 1, mgf), pub, signature), $"salt {salt}, {mgf}: it should not verify under a {salt + 1}-byte salt");
                    Assert.False(Verifies(session, Pss(salt, otherMgf), pub, signature), $"salt {salt}, {mgf}: it should not verify under {otherMgf}");
                }
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // The salt can be as long as emLen - hLen - 2 and no longer (RFC 8017 §9.1.1 step 3): 222 bytes for a 2048-bit
    // key and SHA-256 signs and decodes to 222, and 223 is refused. ignoresPssParameters records a module that
    // ignores ulSaltLen: both sign, with a 32-byte salt.
    internal static void Assert_RsaPss_SaltLength_IsBoundedByTheModulus(IPkcs11Backend backend, bool ignoresPssParameters = false)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_SHA256_RSA_PKCS_PSS);
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            var (pub, priv) = TestKeys.GenerateRsa2048SigningKeyPair(session);
            try
            {
                byte[] n = ReadAttribute(session, pub, CKA.CKA_MODULUS);
                byte[] e = ReadAttribute(session, pub, CKA.CKA_PUBLIC_EXPONENT);
                byte[] longest = session.Sign(Pss(222, CKG.CKG_MGF1_SHA256), priv, Message);
                if (ignoresPssParameters)
                {
                    Assert.Equal(32, RecoverPssSaltLength(longest, n, e, Message, CKG.CKG_MGF1_SHA256));
                    Assert.Equal(32, RecoverPssSaltLength(session.Sign(Pss(223, CKG.CKG_MGF1_SHA256), priv, Message), n, e, Message, CKG.CKG_MGF1_SHA256));
                    return;
                }
                Assert.Equal(222, RecoverPssSaltLength(longest, n, e, Message, CKG.CKG_MGF1_SHA256));
                Assert.True(session.Verify(Pss(222, CKG.CKG_MGF1_SHA256), pub, Message, longest));

                Assert.ThrowsAny<Pkcs11Exception>(() => session.Sign(Pss(223, CKG.CKG_MGF1_SHA256), priv, Message));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    public static TheoryData<string> PssParameterFaults => ["hashAlg SHA-384", "sLen 2^32 + 32"];

    // CK_RSA_PKCS_PSS_PARAMS for CKM_SHA256_RSA_PKCS_PSS (PKCS#11 v3.2 §6.1.9): hashAlg "must match the hash
    // algorithm indicated by the signature mechanism", and sLen must be at most k* - 2 - hLen (§6.1.15), 222
    // bytes for a 2048-bit key. CKM_SHA384 in hashAlg, or an sLen of 2^32 + 32 where CK_ULONG is 64 bits (a
    // module that narrows it to 32 bits signs with a 32-byte salt), is an invalid parameter. C_SignInit and
    // C_VerifyInit refuse it with CKR_MECHANISM_PARAM_INVALID (§5.1.6), or a module that checks the parameters
    // against the key only when it signs takes the Init and then refuses C_Sign (§5.13.2 names no code for it, so
    // any error is taken) and does not verify a signature under them; nothing is ever signed. Through the raw
    // dispatch, as the library's parameter type takes neither. After each refusal the same session signs, and
    // verifies, with SHA-256 and a 32-byte salt. ignoresPssParameters records a module that ignores hashAlg, sLen
    // and mgf: it takes both Inits and signs and verifies as with SHA-256 and a 32-byte salt.
    internal static void Assert_RsaPss_ParameterOutOfRange_IsMechanismParamInvalid(IPkcs11Backend backend, string fault, bool ignoresPssParameters = false)
    {
        if (fault.Contains("2^32", StringComparison.Ordinal))
            Assert.SkipUnless(UnmanagedMemory.NativeULongSize == 8, "CK_ULONG is 32 bits on this platform.");
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_SHA256_RSA_PKCS_PSS);
        WithSession(backend, session =>
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var sid = (NativeCULong)session.SessionId;
            var (pub, priv) = TestKeys.GenerateRsa2048SigningKeyPair(session);
            try
            {
                Mechanism bad = RawPss(fault == "hashAlg SHA-384" ? CKM.CKM_SHA384 : CKM.CKM_SHA256,
                    fault == "hashAlg SHA-384" ? 32UL : (1UL << 32) + 32);
                Mechanism good = RawPss(CKM.CKM_SHA256, 32);
                byte[] signature = new byte[256];
                CKR rv = RawInit((mech, k) => lowLevel.C_SignInit(sid, in mech, k), bad, priv);
                if (rv == CKR.CKR_OK)
                {
                    rv = lowLevel.C_Sign(sid, Message, signature, lengthOnly: false, out _);
                    if (ignoresPssParameters)
                    {
                        Assert.Equal(CKR.CKR_OK, rv);
                        Assert.Equal(CKR.CKR_OK, RawInit((mech, k) => lowLevel.C_VerifyInit(sid, in mech, k), good, pub));
                        Assert.Equal(CKR.CKR_OK, lowLevel.C_Verify(sid, Message, signature));
                        Assert.Equal(CKR.CKR_OK, RawInit((mech, k) => lowLevel.C_VerifyInit(sid, in mech, k), bad, pub));
                        Assert.Equal(CKR.CKR_OK, lowLevel.C_Verify(sid, Message, signature));
                        return;
                    }
                    Assert.True(rv is not (CKR.CKR_OK or CKR.CKR_BUFFER_TOO_SMALL),
                        $"C_Sign(CKM_SHA256_RSA_PKCS_PSS) with {fault} signed (C_SignInit took it).");
                }
                else
                    Assert.True(rv == CKR.CKR_MECHANISM_PARAM_INVALID, $"C_SignInit(CKM_SHA256_RSA_PKCS_PSS) with {fault} returned {rv}.");
                Assert.Equal(CKR.CKR_OK, RawInit((mech, k) => lowLevel.C_SignInit(sid, in mech, k), good, priv));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_Sign(sid, Message, signature, lengthOnly: false, out NativeCULong length));
                Assert.Equal(256UL, (ulong)length);

                rv = RawInit((mech, k) => lowLevel.C_VerifyInit(sid, in mech, k), bad, pub);
                if (rv == CKR.CKR_OK)
                {
                    rv = lowLevel.C_Verify(sid, Message, signature);
                    Assert.True(rv != CKR.CKR_OK, $"C_Verify(CKM_SHA256_RSA_PKCS_PSS) with {fault} verified a signature under SHA-256 and a 32-byte salt.");
                }
                else
                    Assert.True(rv == CKR.CKR_MECHANISM_PARAM_INVALID, $"C_VerifyInit(CKM_SHA256_RSA_PKCS_PSS) with {fault} returned {rv}.");
                Assert.Equal(CKR.CKR_OK, RawInit((mech, k) => lowLevel.C_VerifyInit(sid, in mech, k), good, pub));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_Verify(sid, Message, signature));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    private static Mechanism RawPss(CKM hashAlg, ulong saltLength)
    {
        var parameter = new CK_RSA_PKCS_PSS_PARAMS
        {
            HashAlg = (NativeCULong)(ulong)hashAlg,
            Mgf = (NativeCULong)(ulong)CKG.CKG_MGF1_SHA256,
            Len = (NativeCULong)saltLength,
        };
        return RawParameter.From(CKM.CKM_SHA256_RSA_PKCS_PSS, in parameter);
    }

    private static CKR RawInit(Func<CK_MECHANISM, NativeCULong, CKR> init, Mechanism mechanism, ObjectHandle key)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = mechanism.Marshal(scope, out _);
        return init(mech, (NativeCULong)key.ObjectId);
    }

    private static Mechanism Pss(int salt, CKG mgf) =>
        new(CKM.CKM_SHA256_RSA_PKCS_PSS, new CkmRsaPkcsPssParams(CKM.CKM_SHA256, mgf, salt));

    // Whether the token verifies the signature under the mechanism; a refusal of the parameters is a no.
    private static bool Verifies(Pkcs11SessionCore session, Mechanism mechanism, ObjectHandle pub, byte[] signature)
    {
        try { return session.Verify(mechanism, pub, Message, signature); }
        catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_ARGUMENTS_BAD) { return false; }
    }

    // EMSA-PSS-VERIFY (RFC 8017 §9.1.2) for SHA-256, with the salt length left open: returns the length of the
    // salt the encoded message carries, after checking that the hash over it matches.
    private static int RecoverPssSaltLength(byte[] signature, byte[] modulus, byte[] exponent, byte[] message, CKG mgf)
    {
        var n = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature, isUnsigned: true, isBigEndian: true);
        long emBits = n.GetBitLength() - 1;
        int emLen = (int)((emBits + 7) / 8);
        byte[] m = BigInteger.ModPow(s, new BigInteger(exponent, isUnsigned: true, isBigEndian: true), n).ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] em = new byte[emLen];
        m.CopyTo(em, emLen - m.Length);
        Assert.Equal(0xBC, em[^1]);

        const int hLen = 32;
        byte[] h = em[(emLen - hLen - 1)..(emLen - 1)];
        byte[] db = em[..(emLen - hLen - 1)];
        byte[] mask = Mgf1(h, db.Length, mgf == CKG.CKG_MGF1_SHA1 ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256);
        for (int i = 0; i < db.Length; i++)
            db[i] ^= mask[i];
        db[0] &= (byte)(0xFF >> (int)(8 * emLen - emBits));

        int separator = Array.FindIndex(db, b => b != 0);
        Assert.True(separator >= 0 && db[separator] == 0x01, "the decoded DB should be zero padding, then 0x01, then the salt");
        byte[] salt = db[(separator + 1)..];
        Assert.Equal(SHA256.HashData([.. new byte[8], .. SHA256.HashData(message), .. salt]), h);
        return salt.Length;
    }

    private static byte[] Mgf1(byte[] seed, int length, HashAlgorithmName hash)
    {
        var output = new List<byte>(length);
        for (uint counter = 0; output.Count < length; counter++)
        {
            byte[] c = [(byte)(counter >> 24), (byte)(counter >> 16), (byte)(counter >> 8), (byte)counter];
            output.AddRange(CryptographicOperations.HashData(hash, [.. seed, .. c]));
        }
        return [.. output.Take(length)];
    }

    // === RSA-OAEP and PKCS#1 v1.5 ===============================================

    private static Mechanism OaepSha256 => new(CKM.CKM_RSA_PKCS_OAEP, new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256));

    // OAEP is randomised (RFC 8017 §7.1.1): the same plaintext encrypts to two different ciphertexts, both of
    // which decrypt to it.
    internal static void Assert_RsaOaep_IsRandomised(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP);
        WithSession(backend, session =>
        {
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            try
            {
                byte[] first = OrSkip(() => session.Encrypt(OaepSha256, pub, Message), "OAEP with SHA-256");
                byte[] second = session.Encrypt(OaepSha256, pub, Message);
                Assert.NotEqual(first, second);
                Assert.Equal(Message, session.Decrypt(OaepSha256, priv, first));
                Assert.Equal(Message, session.Decrypt(OaepSha256, priv, second));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // An AES key wrapped under RSA-OAEP is a k-byte blob that unwraps to a key encrypting as the original does.
    // wrapRefused records a module that does not wrap under OAEP, with the code it gives.
    internal static void Assert_RsaOaep_TransportsAnAesKey(IPkcs11Backend backend, CKR? wrapRefused = null)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP, CKM.CKM_AES_CBC);
        WithSession(backend, session =>
        {
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            ObjectHandle original = TestKeys.ImportExtractableAesKey(session, [.. Enumerable.Range(0, 32).Select(i => (byte)(i * 7))]);
            try
            {
                if (wrapRefused is CKR refusal)
                {
                    var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.WrapKey(OaepSha256, pub, original));
                    Assert.Equal(refusal, ex.ReturnValue);
                    return;
                }
                byte[] wrapped = OrSkip(() => session.WrapKey(OaepSha256, pub, original), "OAEP with SHA-256");
                Assert.Equal(256, wrapped.Length);
                ObjectHandle copy;
                using (Template template = UnwrappedAesTemplate())
                    copy = session.UnwrapKey(OaepSha256, priv, wrapped, template.Attributes);
                try
                {
                    using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
                    var cbc = new Mechanism(CKM.CKM_AES_CBC, Iv);
                    Assert.Equal(session.Encrypt(cbc, original, new byte[16]), session.Encrypt(cbc, copy, new byte[16]));
                }
                finally { session.DestroyObject(copy); }
            }
            finally { session.DestroyObject(original); session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // An RSA-OAEP ciphertext is exactly k bytes (RFC 8017 §7.1.2 step 1b): a blob one byte short of a 2048-bit
    // modulus, or one byte over, is invalid by its length alone, and C_UnwrapKey refuses it with
    // CKR_WRAPPED_KEY_LEN_RANGE (PKCS#11 v3.2 §5.1.6, §5.18.4) and creates no key. The k-byte blob then unwraps.
    internal static void Assert_RsaOaep_UnwrapOfABlobNotKBytes_IsWrappedKeyLenRange(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP);
        backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS_OAEP, f => f.Unwrap, "CKF_UNWRAP");
        WithSession(backend, session =>
        {
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            try
            {
                byte[] wrapped = OrSkip(() => session.Encrypt(OaepSha256, pub, Target), "OAEP with SHA-256");
                Assert.Equal(256, wrapped.Length);
                using Template template = UnwrappedAesTemplate();
                foreach (byte[] bad in (byte[][])[wrapped[..^1], [.. wrapped, 0x00]])
                {
                    var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.UnwrapKey(OaepSha256, priv, bad, template.Attributes));
                    Assert.True(ex.ReturnValue == CKR.CKR_WRAPPED_KEY_LEN_RANGE,
                        $"C_UnwrapKey of a {bad.Length}-byte RSA-OAEP blob under a 2048-bit key returned {ex.ReturnValue}.");
                }
                session.DestroyObject(session.UnwrapKey(OaepSha256, priv, wrapped, template.Attributes));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // CKM_RSA_PKCS encrypts at most k - 11 bytes (RFC 8017 §7.2.1): 245 for a 2048-bit key round-trips, 246 is
    // refused.
    internal static void Assert_RsaPkcs1_Plaintext_IsBoundedByKMinus11(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT | CKF_DECRYPT");
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            try
            {
                var pkcs1 = new Mechanism(CKM.CKM_RSA_PKCS);
                byte[] longest = [.. Enumerable.Range(0, 245).Select(i => (byte)(i + 1))];
                Assert.Equal(longest, session.Decrypt(pkcs1, priv, session.Encrypt(pkcs1, pub, longest)));

                Assert.ThrowsAny<Pkcs11Exception>(() => session.Encrypt(pkcs1, pub, [.. longest, 0x42]));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    public static TheoryData<string> RsaPkcs1BadBlocks => ["leading byte not zero", "no separator", "padding string of 7 bytes"];

    // A 256-byte block that is no PKCS#1 v1.5 encryption block (RFC 8017 §7.2.2 step 3), below every 2048-bit
    // modulus. Random bytes are nonzero where the fault needs them to be, so nothing else ends the padding string.
    private static byte[] RsaPkcs1BadBlock(string fault)
    {
        byte[] s = RandomNumberGenerator.GetBytes(256);
        for (int i = 0; i < s.Length; i++)
            s[i] |= 0x01;
        switch (fault)
        {
            case "leading byte not zero": s[0] = 0x01; s[1] = 0x02; break;
            case "no separator": s[0] = 0x00; s[1] = 0x02; break;
            default: s[0] = 0x00; s[1] = 0x02; s[2 + 7] = 0x00; break;
        }
        return s;
    }

    // A CKM_RSA_PKCS C_Decrypt of a block that is no encryption block gives the caller nothing of that block, however
    // the module answers it: refused (CKR_ENCRYPTED_DATA_INVALID; SoftHSM 2.5 says CKR_GENERAL_ERROR), or, from a
    // module that rejects implicitly (OpenSSL 3.2 and later), answered with a synthetic message. Either way the
    // caller's buffer holds no 16 bytes of it. The ciphertext is s^e mod n for a block s the test chose, so s, the
    // raw RSA decryption, is known without the private key: a module that copied it out on the refusal would make a
    // key allowed only CKM_RSA_PKCS a raw RSA private-key oracle. wolfSSL before 5.9.6 did, up to k bytes, before
    // failing (RsaPrivateDecryptEx, wolfSSL PR 12166), and so wolfPKCS11, which decrypts into the caller's buffer,
    // did too. Through the raw dispatch, so the module writes into the test's buffer.
    internal static void Assert_RsaPkcs1_DecryptOfABadBlock_WritesNothingOfIt(IPkcs11Backend backend, string fault)
    {
        backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS, f => f.Decrypt, "CKF_DECRYPT");
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            try
            {
                BigInteger n, e;
                using (var read = session.GetAttributeValue(pub, [CKA.CKA_MODULUS, CKA.CKA_PUBLIC_EXPONENT]))
                {
                    n = new BigInteger(read[0].GetValueAsByteArray(), isUnsigned: true, isBigEndian: true);
                    e = new BigInteger(read[1].GetValueAsByteArray(), isUnsigned: true, isBigEndian: true);
                }

                byte[] s = RsaPkcs1BadBlock(fault);
                byte[] c = new byte[256];
                byte[] raw = BigInteger.ModPow(new BigInteger(s, isUnsigned: true, isBigEndian: true), e, n).ToByteArray(isUnsigned: true, isBigEndian: true);
                raw.CopyTo(c, c.Length - raw.Length);

                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                using (var scope = new MechanismParameterScope())
                {
                    CK_MECHANISM mech = new Mechanism(CKM.CKM_RSA_PKCS).Marshal(scope, out _);
                    Assert.Equal(CKR.CKR_OK, lowLevel.C_DecryptInit(sid, in mech, (NativeCULong)priv.ObjectId));
                }

                byte[] output = new byte[256];
                output.AsSpan().Fill(0xA5);
                CKR rv = lowLevel.C_Decrypt(sid, c, output, lengthOnly: false, out _);
                for (int i = 0; i + 16 <= s.Length; i++)
                {
                    Assert.True(output.AsSpan().IndexOf(s.AsSpan(i, 16)) < 0,
                        $"C_Decrypt(CKM_RSA_PKCS) of a block with {fault} ({rv}) wrote bytes {i} to {i + 15} of the raw RSA decryption into the caller's buffer.");
                }
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // === Decryption oracles =====================================================

    // Where an EME-OAEP encoding can be wrong once it decrypts below the modulus.
    private static readonly string[] RsaOaepFaults =
        ["leading byte not zero", "lHash mismatch", "another label", "no separator", "nonzero byte in the padding string"];

    // An RFC 8017 §7.1.1 EME-OAEP encoding (SHA-256, MGF1-SHA-256, empty label) of message into k bytes, wrong
    // in the one place fault names, or valid for "none".
    private static byte[] RsaOaepBlock(string fault, byte[] message, int k = 256)
    {
        const int hLen = 32;
        byte[] lHash = SHA256.HashData(fault == "another label" ? "another label"u8 : []);
        byte[] db = new byte[k - hLen - 1];
        lHash.CopyTo(db, 0);
        int separator = db.Length - message.Length - 1;
        db[separator] = 0x01;
        message.CopyTo(db, separator + 1);
        switch (fault)
        {
            case "lHash mismatch": db[7] ^= 0x01; break;
            case "no separator": db.AsSpan(hLen).Clear(); break;
            case "nonzero byte in the padding string": db[hLen + 3] = 0x02; break;
        }
        byte[] seed = RandomNumberGenerator.GetBytes(hLen);
        byte[] maskedDb = Xor(db, Mgf1Sha256(seed, db.Length));
        byte[] maskedSeed = Xor(seed, Mgf1Sha256(maskedDb, hLen));
        return [(byte)(fault == "leading byte not zero" ? 0x01 : 0x00), .. maskedSeed, .. maskedDb];
    }

    private static byte[] Mgf1Sha256(byte[] seed, int length)
    {
        byte[] mask = new byte[(length + 31) / 32 * 32];
        byte[] input = new byte[seed.Length + 4];
        seed.CopyTo(input, 0);
        for (int counter = 0; counter * 32 < length; counter++)
        {
            BinaryPrimitives.WriteInt32BigEndian(input.AsSpan(seed.Length), counter);
            SHA256.HashData(input, mask.AsSpan(counter * 32));
        }
        return mask[..length];
    }

    private static byte[] Xor(byte[] a, byte[] b)
    {
        byte[] r = new byte[a.Length];
        for (int i = 0; i < a.Length; i++)
            r[i] = (byte)(a[i] ^ b[i]);
        return r;
    }

    private static (BigInteger N, BigInteger E) ReadRsaPublic(Pkcs11SessionCore session, ObjectHandle pub)
    {
        using var read = session.GetAttributeValue(pub, [CKA.CKA_MODULUS, CKA.CKA_PUBLIC_EXPONENT]);
        return (new BigInteger(read[0].GetValueAsByteArray(), isUnsigned: true, isBigEndian: true),
            new BigInteger(read[1].GetValueAsByteArray(), isUnsigned: true, isBigEndian: true));
    }

    // s^e mod n, as a k-byte ciphertext: what an RSA public-key operation makes of the block s.
    private static byte[] RawRsaEncrypt(BigInteger n, BigInteger e, byte[] s)
    {
        byte[] c = new byte[s.Length];
        byte[] raw = BigInteger.ModPow(new BigInteger(s, isUnsigned: true, isBigEndian: true), e, n).ToByteArray(isUnsigned: true, isBigEndian: true);
        raw.CopyTo(c, c.Length - raw.Length);
        return c;
    }

    // A CKM_RSA_PKCS_OAEP decryption that fails must fail the same way wherever the encoding is wrong (RFC 8017
    // §7.1.2 note: an opponent who can tell the failures apart, above all a nonzero leading byte from the rest,
    // recovers the plaintext; Manger, CRYPTO 2001). Each block is a ciphertext below the modulus whose EME-OAEP
    // encoding is wrong in one place, built by the test, so the module's raw decryption is known to be that
    // encoding. All of them must be refused with one return code, and through the library with one exception
    // type and one message, so our mapping adds no distinction either; a valid control, from the same encoder,
    // then decrypts on the same key and session. A ciphertext of the wrong length or not below the modulus is
    // refused on public facts alone, so it is not compared here (Decrypt_CiphertextNotBelowTheModulus_Throws).
    internal static void Assert_RsaOaep_DecryptFailures_AreIndistinguishable(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP);
        backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS_OAEP, f => f.Decrypt, "CKF_DECRYPT");
        WithSession(backend, session =>
        {
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            try
            {
                var (n, e) = ReadRsaPublic(session, pub);
                byte[] message = Message.AsSpan(0, 32).ToArray();
                OrSkip(() => session.Decrypt(OaepSha256, priv, RawRsaEncrypt(n, e, RsaOaepBlock("none", message))), "OAEP with SHA-256");

                var answers = new List<(string Fault, CKR ReturnValue, Type Type, string Message)>();
                foreach (string fault in RsaOaepFaults)
                {
                    for (int sample = 0; sample < 3; sample++)
                    {
                        byte[] c = RawRsaEncrypt(n, e, RsaOaepBlock(fault, message));
                        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.Decrypt(OaepSha256, priv, c));
                        answers.Add((fault, ex.ReturnValue, ex.GetType(), ex.Message));
                    }
                }
                string seen = string.Join("; ", answers.GroupBy(a => a.Fault).Select(g => $"{g.Key}: {string.Join(", ", g.Select(a => a.ReturnValue).Distinct())}"));
                Assert.True(answers.Select(a => a.ReturnValue).Distinct().Count() == 1, $"CKM_RSA_PKCS_OAEP C_Decrypt tells its decoding failures apart: {seen}.");
                Assert.True(answers.Select(a => (a.Type, a.Message)).Distinct().Count() == 1,
                    $"The library tells CKM_RSA_PKCS_OAEP decoding failures apart: {string.Join(", ", answers.Select(a => $"{a.Type.Name} \"{a.Message}\"").Distinct())}.");

                Assert.Equal(message, session.Decrypt(OaepSha256, priv, RawRsaEncrypt(n, e, RsaOaepBlock("none", message))));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // The CKM_RSA_PKCS unwrap faults: the decryption ones, a block type other than 02, and a well-formed block
    // around a value no AES key has the length of. The last is what a C_UnwrapKey oracle tells from the others.
    private static readonly string[] RsaPkcs1UnwrapFaults =
        ["leading byte not zero", "no separator", "padding string of 7 bytes", "block type not 02", "a 15-byte key"];

    private static byte[] RsaPkcs1UnwrapBlock(string fault)
    {
        switch (fault)
        {
            case "block type not 02":
                {
                    byte[] s = RsaPkcs1BadBlock("no separator");
                    s[1] = 0x01;
                    s[^17] = 0x00;
                    return s;
                }
            case "a 15-byte key":
                {
                    byte[] s = RsaPkcs1BadBlock("no separator");
                    s[^16] = 0x00;
                    return s;
                }
            default:
                return RsaPkcs1BadBlock(fault);
        }
    }

    // C_UnwrapKey with CKM_RSA_PKCS runs the decryption C_Decrypt does, then checks the value against the
    // template, so a module can tell a block that is no encryption block from one that is but holds no AES key:
    // that difference is a Bleichenbacher oracle (ROBOT, Marvin) that recovers any key wrapped under the RSA key.
    // Every faulty block, three of each kind, must get one answer: one refusal code, one message and no object,
    // or, from a module that rejects implicitly, CKR_OK with a key of the synthetic value (destroyed; it is not
    // compared). A key of 15 bytes is never made, unless makesAnAesKeyOfAnyLength declares that the module does.
    // Unwrapping under CKM_RSA_PKCS needs the AllowInsecure policy.
    internal static void Assert_RsaPkcs1_UnwrapOfABadBlock_AnswersEveryFaultAlike(IPkcs11Backend backend, bool makesAnAesKeyOfAnyLength = false)
    {
        var answers = RsaPkcs1UnwrapAnswers(backend, out bool leftAnObject);
        string seen = string.Join("; ", answers.Select(a => $"{a.Key}: {a.Value}"));
        Assert.False(leftAnObject, $"C_UnwrapKey(CKM_RSA_PKCS) of a faulty block left an object behind ({seen}).");
        Assert.True(makesAnAesKeyOfAnyLength || !answers["a 15-byte key"].Contains("CKR_OK", StringComparison.Ordinal), "C_UnwrapKey(CKM_RSA_PKCS) made an AES key of 15 bytes.");
        var refusals = answers.Values.SelectMany(v => v.Split(", ")).Where(v => v != "CKR_OK").Distinct().ToList();
        Assert.True(refusals.Count <= 1, $"C_UnwrapKey(CKM_RSA_PKCS) tells its faulty blocks apart: {seen}.");
    }

    // What C_UnwrapKey(CKM_RSA_PKCS) answers each fault in RsaPkcs1UnwrapFaults, three blocks of each: the distinct
    // return codes (CKR_OK for a key made, then destroyed), each paired with the library's message for it, which
    // must be one per code. leftAnObject is whether a search for the template's label finds anything after.
    internal static IReadOnlyDictionary<string, string> RsaPkcs1UnwrapAnswers(IPkcs11Backend backend, out bool leftAnObject)
    {
        backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS, f => f.Unwrap, "CKF_UNWRAP");
        var answers = new Dictionary<string, string>();
        bool left = false;
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
            try
            {
                var (n, e) = ReadRsaPublic(session, pub);
                var pkcs1 = new Mechanism(CKM.CKM_RSA_PKCS);
                string label = $"kl-unwrap-oracle-{Guid.NewGuid():N}";
                using Template template = new(
                [
                    new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_AES), new(CKA.CKA_TOKEN, false),
                    new(CKA.CKA_ENCRYPT, true), new(CKA.CKA_SENSITIVE, true), new(CKA.CKA_LABEL, label),
                ]);

                // The control: a well-formed block around a 32-byte value unwraps.
                byte[] good = RsaPkcs1BadBlock("no separator");
                good[^33] = 0x00;
                session.DestroyObject(OrSkip(() => session.UnwrapKey(pkcs1, priv, RawRsaEncrypt(n, e, good), template.Attributes), "an AES key unwrapped with CKM_RSA_PKCS"));

                var messages = new Dictionary<CKR, HashSet<string>>();
                foreach (string fault in RsaPkcs1UnwrapFaults)
                {
                    var codes = new SortedSet<string>(StringComparer.Ordinal);
                    for (int sample = 0; sample < 3; sample++)
                    {
                        byte[] c = RawRsaEncrypt(n, e, RsaPkcs1UnwrapBlock(fault));
                        try
                        {
                            session.DestroyObject(session.UnwrapKey(pkcs1, priv, c, template.Attributes));
                            codes.Add("CKR_OK");
                        }
                        catch (Pkcs11Exception ex)
                        {
                            codes.Add(ex.ReturnValue.ToString());
                            if (!messages.TryGetValue(ex.ReturnValue, out var forCode))
                                messages[ex.ReturnValue] = forCode = [];
                            forCode.Add($"{ex.GetType().Name}: {ex.Message}");
                        }
                    }
                    answers[fault] = string.Join(", ", codes);
                }
                foreach (var (code, forCode) in messages)
                    Assert.True(forCode.Count == 1, $"The library answers {code} from C_UnwrapKey in more than one way: {string.Join(" | ", forCode)}.");
                using var search = new Template([new(CKA.CKA_LABEL, label)]);
                left = session.FindAllObjects(search.Attributes).Count > 0;
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
        leftAnObject = left;
        return answers;
    }

    // === Raw RSA ================================================================

    // A 2048-bit signing key pair for CKM_RSA_X_509, on the token when asked: the lock a module takes on a token
    // key is the one an early return can leave held.
    private static (ObjectHandle Pub, ObjectHandle Priv) GenerateRawRsaPair(Pkcs11SessionCore session, bool onToken)
    {
        using var template = new Template(
        [
            new(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_RSA), new(CKA.CKA_TOKEN, onToken),
            new(CKA.CKA_VERIFY, true), new(CKA.CKA_MODULUS_BITS, 2048UL), new(CKA.CKA_PUBLIC_EXPONENT, (byte[])[0x01, 0x00, 0x01]),
        ]);
        using var privTemplate = new Template(
        [
            new(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_RSA), new(CKA.CKA_TOKEN, onToken),
            new(CKA.CKA_SENSITIVE, true), new(CKA.CKA_SIGN, true),
        ]);
        session.GenerateKeyPair(new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN), template.Attributes, privTemplate.Attributes, out var pub, out var priv);
        return (pub, priv);
    }

    // A full 256-byte block whose top byte is not zero and below every 2048-bit modulus's (0x80 and up).
    private static byte[] RawRsaBlock()
    {
        byte[] m = RandomNumberGenerator.GetBytes(256);
        m[0] = 0x01;
        return m;
    }

    private static CKR RawRsa(Func<NativeCULong, CK_MECHANISM, CKR> call, NativeCULong key)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = new Mechanism(CKM.CKM_RSA_X_509).Marshal(scope, out _);
        return call(key, mech);
    }

    private static byte[] RawRsaSign(LowLevelPkcs11Library lowLevel, NativeCULong sid, ObjectHandle priv, byte[] m)
    {
        Assert.Equal(CKR.CKR_OK, RawRsa((k, mech) => lowLevel.C_SignInit(sid, in mech, k), (NativeCULong)priv.ObjectId));
        byte[] signature = new byte[256];
        Assert.Equal(CKR.CKR_OK, lowLevel.C_Sign(sid, m, signature, lengthOnly: false, out NativeCULong length));
        Assert.Equal(256UL, (ulong)length);
        return signature;
    }

    private static CKR RawRsaVerify(LowLevelPkcs11Library lowLevel, NativeCULong sid, ObjectHandle pub, ReadOnlySpan<byte> data, byte[] signature)
    {
        Assert.Equal(CKR.CKR_OK, RawRsa((k, mech) => lowLevel.C_VerifyInit(sid, in mech, k), (NativeCULong)pub.ObjectId));
        return lowLevel.C_Verify(sid, data, signature);
    }

    private static void WithRawRsa(IPkcs11Backend backend, bool onToken, Action<LowLevelPkcs11Library, NativeCULong, ObjectHandle, ObjectHandle> body)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_X_509);
        backend.RequireMechanismFlags(CKM.CKM_RSA_X_509, f => f.Sign && f.Verify, "CKF_SIGN and CKF_VERIFY");
        WithSession(backend, session =>
        {
            var (pub, priv) = GenerateRawRsaPair(session, onToken);
            try { body(backend.Library.LowLevelLibrary!, (NativeCULong)session.SessionId, pub, priv); }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // Raw RSA compares the zero-padded data with the whole k-byte block the signature recovers (§6.1.12: the
    // input is converted to an integer, so its leading zero bytes are the only ones it may leave out). A
    // signature over a block m whose top byte is not zero therefore verifies m, and does not verify m[1..]: a
    // module that compares only the trailing bytes accepts it for data it does not sign (CKR_SIGNATURE_INVALID,
    // §5.15.2). Through the raw dispatch: raw RSA is outside the library's policy.
    internal static void Assert_RsaX509_Verify_RequiresTheLeadingBytes(IPkcs11Backend backend) =>
        WithRawRsa(backend, onToken: false, (lowLevel, sid, pub, priv) =>
        {
            byte[] m = RawRsaBlock();
            byte[] signature = RawRsaSign(lowLevel, sid, priv, m);
            Assert.Equal(CKR.CKR_OK, RawRsaVerify(lowLevel, sid, pub, m, signature));
            CKR rv = RawRsaVerify(lowLevel, sid, pub, m.AsSpan(1), signature);
            Assert.True(rv == CKR.CKR_SIGNATURE_INVALID, $"C_Verify(CKM_RSA_X_509) of m[1..] under a signature over m returned {rv}.");
        });

    // C_Verify with CKM_RSA_X_509 takes at most k bytes of data (§6.1.12, Table 45): 257 bytes under a 2048-bit
    // token key are refused, with CKR_DATA_LEN_RANGE, or CKR_SIGNATURE_INVALID from a module that checks the
    // signature against the data as given, and the refusal ends the operation (§5.15.2). The token key then
    // verifies the right data at once: a module that kept the key locked on the error would hang or refuse it.
    // A backend without token objects runs it with a session key pair.
    internal static void Assert_RsaX509_Verify_OfDataLongerThanTheModulus_IsRefused(IPkcs11Backend backend) =>
        WithRawRsa(backend, onToken: backend.SupportsTokenObjects, (lowLevel, sid, pub, priv) =>
        {
            byte[] m = RawRsaBlock();
            byte[] signature = RawRsaSign(lowLevel, sid, priv, m);
            CKR rv = RawRsaVerify(lowLevel, sid, pub, [.. m, 0x00], signature);
            Assert.True(rv is CKR.CKR_DATA_LEN_RANGE or CKR.CKR_SIGNATURE_INVALID,
                $"C_Verify(CKM_RSA_X_509) of 257 bytes under a 2048-bit key returned {rv}.");
            Assert.Equal(CKR.CKR_OK, RawRsaVerify(lowLevel, sid, pub, m, signature));
            Assert.Equal(signature, RawRsaSign(lowLevel, sid, priv, m));
        });

    // C_Sign with CKM_RSA_X_509 takes at most k bytes too (§6.1.12, Table 45): 257 bytes under a 2048-bit key are
    // CKR_DATA_LEN_RANGE (§5.1.6), and the refusal ends the operation (C_Sign), so the key then signs the right
    // data, the same signature as before. SoftHSM2 computed k - ulDataLen unchecked and exit()ed the host until
    // upstream #926.
    internal static void Assert_RsaX509_Sign_OfDataLongerThanTheModulus_IsDataLenRange(IPkcs11Backend backend) =>
        WithRawRsa(backend, onToken: false, (lowLevel, sid, pub, priv) =>
        {
            byte[] m = RawRsaBlock();
            byte[] signature = RawRsaSign(lowLevel, sid, priv, m);
            Assert.Equal(CKR.CKR_OK, RawRsa((k, mech) => lowLevel.C_SignInit(sid, in mech, k), (NativeCULong)priv.ObjectId));
            CKR rv = lowLevel.C_Sign(sid, [.. m, 0x00], new byte[256], lengthOnly: false, out _);
            Assert.True(rv == CKR.CKR_DATA_LEN_RANGE, $"C_Sign(CKM_RSA_X_509) of 257 bytes under a 2048-bit key returned {rv}.");
            Assert.Equal(signature, RawRsaSign(lowLevel, sid, priv, m));
            Assert.Equal(CKR.CKR_OK, RawRsaVerify(lowLevel, sid, pub, m, signature));
        });

    // === EdDSA ==================================================================

    public static TheoryData<string> EdDsaVariants => ["Ed25519ctx", "Ed25519ph", "Ed448", "Ed448ctx", "Ed448ph"];

    private sealed record EdDsaVector(byte[] Oid, string Secret, string Public, string Message, string Signature, CkmEddsaParams Parameters);

    // RFC 8032 §7.2 (Ed25519ctx, context "foo"), §7.3 (Ed25519ph, "abc"), §7.4 (Ed448, the 1-octet message, without
    // and with context "foo") and §7.5 (Ed448ph, "abc").
    private static EdDsaVector EdDsaVectorFor(string variant) => variant switch
    {
        "Ed25519ctx" => new([0x06, 0x03, 0x2B, 0x65, 0x70],
            "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
            "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
            "f726936d19c800494e3fdaff20b276a8",
            "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d",
            new CkmEddsaParams(phFlag: false, "foo"u8)),
        "Ed25519ph" => new([0x06, 0x03, 0x2B, 0x65, 0x70],
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "616263",
            "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
            new CkmEddsaParams(phFlag: true)),
        "Ed448" => new([0x06, 0x03, 0x2B, 0x65, 0x71],
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
            // Ed448 has no parameter-less form (PKCS#11 v3.2 §6.3.15): pure Ed448 is phFlag false, no context.
            new CkmEddsaParams(phFlag: false)),
        "Ed448ctx" => new([0x06, 0x03, 0x2B, 0x65, 0x71],
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d5428407e85dcbc98a49155c13764e66c3c00",
            new CkmEddsaParams(phFlag: false, "foo"u8)),
        "Ed448ph" => new([0x06, 0x03, 0x2B, 0x65, 0x71],
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49",
            "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
            "616263",
            "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00",
            new CkmEddsaParams(phFlag: true)),
        _ => throw new ArgumentOutOfRangeException(nameof(variant), variant, null),
    };

    // EdDSA is deterministic, so the token signs RFC 8032's message to RFC 8032's signature, under the variant's
    // CK_EDDSA_PARAMS, and verifies it; a signature with one byte changed does not verify. signsPureEdDsa records a
    // module that ignores the parameters: its signature is then the pure EdDSA one, the one it makes without them.
    // notTakenBecause declares that the backend refuses this variant (its key or its signing) as something it does
    // not take, and why. The case then skips with that reason. A refusal not declared fails, so a backend cannot
    // drop a variant silently, and a declared refusal that no longer happens fails too, so the declaration goes.
    internal static void Assert_EdDsa_Rfc8032Variant_SignsTheKnownAnswer(
        IPkcs11Backend backend, string variant, bool signsPureEdDsa = false, string? notTakenBecause = null)
    {
        backend.RequireMechanism(CKM.CKM_EDDSA);
        EdDsaVector v = EdDsaVectorFor(variant);
        byte[] message = Convert.FromHexString(v.Message);
        byte[] expected = Convert.FromHexString(v.Signature);
        byte[] point = Convert.FromHexString(v.Public);
        WithSession(backend, session =>
        {
            using var privateTemplate = new Template(
            [
                new(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS),
                new(CKA.CKA_TOKEN, false), new(CKA.CKA_SIGN, true), new(CKA.CKA_EC_PARAMS, v.Oid),
                new(CKA.CKA_VALUE, Convert.FromHexString(v.Secret)),
            ]);
            using var publicTemplate = new Template(
            [
                new(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS),
                new(CKA.CKA_TOKEN, false), new(CKA.CKA_VERIFY, true), new(CKA.CKA_EC_PARAMS, v.Oid),
                new(CKA.CKA_EC_POINT, backend.EcxPointIsDerEncoded ? [0x04, (byte)point.Length, .. point] : point),
            ]);
            ObjectHandle priv = Taken(() => session.CreateObject(privateTemplate.Attributes), $"an {variant} key", notTakenBecause);
            ObjectHandle pub = session.CreateObject(publicTemplate.Attributes);
            try
            {
                var eddsa = new Mechanism(CKM.CKM_EDDSA, v.Parameters);
                byte[] signature = Taken(() => session.Sign(eddsa, priv, message), $"{variant} signing", notTakenBecause);
                if (notTakenBecause is not null)
                    Assert.Fail($"The backend now takes {variant}; drop its notTakenBecause (\"{notTakenBecause}\").");
                if (signsPureEdDsa)
                {
                    Assert.NotEqual(expected, signature);
                    Assert.Equal(session.Sign(new Mechanism(CKM.CKM_EDDSA), priv, message), signature);
                    return;
                }
                Assert.Equal(expected, signature);
                Assert.True(session.Verify(eddsa, pub, message, expected));
                byte[] tampered = [.. expected];
                tampered[^1] ^= 0x01;
                Assert.False(session.Verify(eddsa, pub, message, tampered));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // Wycheproof ed25519_test.json, tcId 210 ("sodium_compat v2.5.1 mixed-order subgroup regression"), added upstream
    // after pkcs11-check 0.3.0 refreshed its Wycheproof pin (https://github.com/mingulov/pkcs11-check, sources.toml).
    // The public key is a prime-order point plus a torsion point, and the signature fails both RFC 8032 checks, the
    // cofactorless [S]B = R + [k]A and the cofactored [8][S]B = [8]R + [8][k]A: unlike the vectors around it, which
    // Wycheproof marks acceptable either way, a verifier must reject it. sodium_compat 2.5.1 accepted it.
    private const string MixedOrderPublicKey = "d1e06adf4e05e248e1e52beca14b6be4da0af01b41645d2849b407ec22f41d47";
    private const string MixedOrderMessage = "af82";
    private const string MixedOrderSignature =
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

    // RFC 8032 §7.1, TEST 2: pure Ed25519 over the one-octet message 0x72.
    private const string Rfc8032Test2PublicKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    private const string Rfc8032Test2Message = "72";
    private const string Rfc8032Test2Signature =
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    // The token verifies RFC 8032's TEST 2 under its imported public key, so it takes an Ed25519 key it is given,
    // then refuses Wycheproof's mixed-order signature: C_Verify answers CKR_SIGNATURE_INVALID. A module may instead
    // refuse to import a public key with a torsion component (CKR_ATTRIBUTE_VALUE_INVALID); that rejects it too.
    internal static void Assert_Ed25519_MixedOrderPublicKey_SignatureDoesNotVerify(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_EDDSA);
        byte[] ed25519 = [0x06, 0x03, 0x2B, 0x65, 0x70];
        var eddsa = new Mechanism(CKM.CKM_EDDSA);
        WithSession(backend, session =>
        {
            ObjectHandle ImportPublicKey(string hex)
            {
                byte[] point = Convert.FromHexString(hex);
                using var template = new Template(
                [
                    new(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS),
                    new(CKA.CKA_TOKEN, false), new(CKA.CKA_VERIFY, true), new(CKA.CKA_EC_PARAMS, ed25519),
                    new(CKA.CKA_EC_POINT, backend.EcxPointIsDerEncoded ? [0x04, (byte)point.Length, .. point] : point),
                ]);
                return session.CreateObject(template.Attributes);
            }

            ObjectHandle control = ImportPublicKey(Rfc8032Test2PublicKey);
            try
            {
                Assert.True(
                    session.Verify(eddsa, control, Convert.FromHexString(Rfc8032Test2Message), Convert.FromHexString(Rfc8032Test2Signature)),
                    "The token refuses RFC 8032's TEST 2.");
            }
            finally { session.DestroyObject(control); }

            ObjectHandle mixedOrder;
            try
            {
                mixedOrder = ImportPublicKey(MixedOrderPublicKey);
            }
            catch (Pkcs11Exception ex) when (ex.ReturnValue == CKR.CKR_ATTRIBUTE_VALUE_INVALID)
            {
                return;
            }
            try
            {
                Assert.False(
                    session.Verify(eddsa, mixedOrder, Convert.FromHexString(MixedOrderMessage), Convert.FromHexString(MixedOrderSignature)),
                    "The token accepts Wycheproof's mixed-order Ed25519 signature (tcId 210).");
            }
            finally { session.DestroyObject(mixedOrder); }
        });
    }

    // === ECDSA on further curves ================================================

    public static TheoryData<string> EcdsaCurves => ["secp224r1", "secp256k1", "brainpoolP256r1"];

    private static (byte[] Params, string Oid, int FieldBytes) EcCurve(string curve) => curve switch
    {
        "secp224r1" => ([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x21], "1.3.132.0.33", 28),
        "secp256k1" => ([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A], "1.3.132.0.10", 32),
        "brainpoolP256r1" => ([0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07], "1.3.36.3.3.2.8.1.1.7", 32),
        _ => throw new ArgumentOutOfRangeException(nameof(curve), curve, null),
    };

    // On a curve the rest of the suite does not reach, a token-generated key signs a SHA-256 digest with CKM_ECDSA
    // to r || s of exactly twice the field size (PKCS#11 v3.2 §6.3.1), which .NET verifies under the key's public
    // point; and ECDSA's nonce makes two signatures of the same digest differ. keyGenRefused records a module that
    // refuses the curve with a code other than the ones for a curve it does not take.
    internal static void Assert_Ecdsa_OnTheCurve_VerifiesUnderBcl(IPkcs11Backend backend, string curve, CKR? keyGenRefused = null)
    {
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA);
        var (ecParams, oid, fieldBytes) = EcCurve(curve);
        WithSession(backend, session =>
        {
            // P-224 and secp256k1 are outside the default policy.
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            if (keyGenRefused is CKR refusal)
            {
                var ex = Assert.ThrowsAny<Pkcs11Exception>(() => TestKeys.GenerateEcKeyPair(session, ecParams));
                Assert.Equal(refusal, ex.ReturnValue);
                return;
            }
            var (pub, priv) = OrSkip(() => TestKeys.GenerateEcKeyPair(session, ecParams), curve);
            try
            {
                byte[] digest = SHA256.HashData(Message);
                byte[] first = session.Sign(new Mechanism(CKM.CKM_ECDSA), priv, digest);
                byte[] second = session.Sign(new Mechanism(CKM.CKM_ECDSA), priv, digest);
                Assert.Equal(2 * fieldBytes, first.Length);
                Assert.Equal(2 * fieldBytes, second.Length);
                Assert.NotEqual(first, second);

                Assert.True(session.Verify(new Mechanism(CKM.CKM_ECDSA), pub, digest, first));

                byte[] point = ReadAttribute(session, pub, CKA.CKA_EC_POINT);
                if (point.Length == 2 * fieldBytes + 3)
                    point = point[2..];
                Assert.Equal(2 * fieldBytes + 1, point.Length);
                ECDsa verifier;
                try
                {
                    verifier = ECDsa.Create(new ECParameters
                    {
                        Curve = ECCurve.CreateFromValue(oid),
                        Q = new ECPoint { X = point[1..(1 + fieldBytes)], Y = point[(1 + fieldBytes)..] },
                    });
                }
                catch (PlatformNotSupportedException)
                {
                    // .NET on macOS uses Apple's cryptography, which has none of these curves.
                    Assert.Skip($"This platform's .NET cannot verify ECDSA on {curve}; the token's side of the case passed.");
                    throw;
                }
                using (verifier)
                {
                    Assert.True(verifier.VerifyHash(digest, first), $"{curve}: .NET should verify the token's signature");
                    Assert.True(verifier.VerifyHash(digest, second));
                }
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // === Digests ================================================================

    // FIPS 180-4 (via NIST's examples) and FIPS 202: "abc" and the 448-bit message, then the empty string.
    public static TheoryData<CKM, string, string> DigestVectors => new()
    {
        { CKM.CKM_SHA224, "abc", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7" },
        { CKM.CKM_SHA224, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525" },
        { CKM.CKM_SHA3_224, "abc", "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf" },
        { CKM.CKM_SHA3_224, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "8a24108b154ada21c9fd5574494479ba5c7e7ab76ef264ead0fcce33" },
    };

    public static TheoryData<CKM, string, string> EmptyDigestVectors => new()
    {
        { CKM.CKM_SHA224, "", "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f" },
        { CKM.CKM_SHA3_224, "", "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7" },
    };

    // The 224-bit digests, which .NET does not implement, give the published answers.
    internal static void Assert_Digest_KnownAnswer(IPkcs11Backend backend, CKM mechanism, string message, string expected)
    {
        backend.RequireMechanism(mechanism);
        WithSession(backend, session =>
        {
            // SHA-224 is outside the default policy.
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            Assert.Equal(Convert.FromHexString(expected), session.Digest(new Mechanism(mechanism), System.Text.Encoding.ASCII.GetBytes(message)));
        });
    }

    // C_DigestKey digests a secret key's value (PKCS#11 v3.2 §5.12): the digest of a key imported with a known
    // value is the SHA-256 of that value. refused records a module that will not digest the key, with its code.
    // The key is imported sensitive, the library's default; readable imports it CKA_SENSITIVE = FALSE instead,
    // through the explicit opt-out, for a module that digests only a key whose value it could reveal anyway.
    internal static void Assert_DigestKey_IsTheDigestOfTheKeysValue(IPkcs11Backend backend, CKR? refused = null, bool readable = false)
    {
        backend.RequireMechanism(CKM.CKM_SHA256);
        byte[] value = [.. Enumerable.Range(0, 32).Select(i => (byte)(0xA0 ^ i))];
        WithSession(backend, session =>
        {
            ObjectHandle key = readable ? CreateReadableGenericSecretKey(session, value) : TestKeys.CreateGenericSecretKey(session, value);
            try
            {
                if (refused is CKR refusal)
                    Assert.Equal(refusal, Assert.ThrowsAny<Pkcs11Exception>(() => session.DigestKey(new Mechanism(CKM.CKM_SHA256), key)).ReturnValue);
                else
                    Assert.Equal(SHA256.HashData(value), session.DigestKey(new Mechanism(CKM.CKM_SHA256), key));
            }
            finally { session.DestroyObject(key); }
        });
    }

    private static ObjectHandle CreateReadableGenericSecretKey(Pkcs11SessionCore session, byte[] value)
    {
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
        return session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrValue]);
    }

    // C_DigestKey digests a secret key's value only: an EC private key "cannot be digested" (CKR_KEY_INDIGESTIBLE,
    // PKCS#11 v3.2 §5.1.6: "perhaps the key isn't a secret key"; §5.12.4). After that refusal the digest either
    // goes on, so that C_DigestFinal gives the digest of the data fed before it, or was ended, so that
    // C_DigestFinal answers CKR_OPERATION_NOT_INITIALIZED; either way the next C_DigestInit succeeds.
    internal static void Assert_DigestKey_OfAPrivateKey_IsKeyIndigestible(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_SHA256, CKM.CKM_EC_KEY_PAIR_GEN);
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        WithSession(backend, session =>
        {
            var sid = (NativeCULong)session.SessionId;
            var (pub, priv) = TestKeys.GenerateEcP256KeyPair(session);
            try
            {
                CKR DigestInit()
                {
                    using var scope = new MechanismParameterScope();
                    CK_MECHANISM mech = new Mechanism(CKM.CKM_SHA256).Marshal(scope, out _);
                    return lowLevel.C_DigestInit(sid, in mech);
                }
                Assert.Equal(CKR.CKR_OK, DigestInit());
                Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestUpdate(sid, Message));
                CKR rv = lowLevel.C_DigestKey(sid, (NativeCULong)priv.ObjectId);
                Assert.True(rv == CKR.CKR_KEY_INDIGESTIBLE, $"C_DigestKey of an EC private key returned {rv}.");

                byte[] digest = new byte[32];
                CKR final = lowLevel.C_DigestFinal(sid, digest, lengthOnly: false, out _);
                Assert.True(final is CKR.CKR_OK or CKR.CKR_OPERATION_NOT_INITIALIZED,
                    $"C_DigestFinal after the refused C_DigestKey returned {final}.");
                if (final == CKR.CKR_OK)
                    Assert.Equal(SHA256.HashData(Message), digest);
                Assert.Equal(CKR.CKR_OK, DigestInit());
                Assert.Equal(CKR.CKR_OK, lowLevel.C_Digest(sid, Message, digest, lengthOnly: false, out _));
                Assert.Equal(SHA256.HashData(Message), digest);
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // === Key agreement ==========================================================

    // The suite's ECDH known answer: NIST CAVP KAS ECC CDH primitive test (SP 800-56A §5.7.1.2),
    // KAS_ECC_CDH_PrimitiveTest.txt (CAVS 14.1), [P-256] COUNT = 0: dIUT (our scalar), QCAVS (the peer's point)
    // and ZIUT. The same vector as KnownAnswerTestCases.Assert_EcdhP256_Kat.
    private static readonly byte[] EcdhScalar = Convert.FromHexString("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
    private static readonly byte[] EcdhPeer = TestKeys.DerEcPoint(
        Convert.FromHexString("700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287"),
        Convert.FromHexString("db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac"));
    private static readonly byte[] EcdhZ = Convert.FromHexString("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b");

    // With CKD_SHA256_KDF, ECDH's output is the ANSI X9.63 KDF over Z and the shared data
    // (SHA-256(Z || 00000001 || sharedData) for 32 bytes), with and without shared data. counterStartsAtZero
    // records a module whose KDF counts from 0.
    internal static void Assert_Ecdh_Sha256Kdf_IsX963OverZAndTheSharedData(IPkcs11Backend backend, bool counterStartsAtZero = false)
    {
        backend.RequireMechanisms(CKM.CKM_ECDH1_DERIVE, CKM.CKM_SHA256_HMAC);
        WithSession(backend, session =>
        {
            ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
            try
            {
                foreach (byte[] shared in new[] { Array.Empty<byte>(), "kl-ecdh-shared-info"u8.ToArray() })
                {
                    var ecdh = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_SHA256_KDF, EcdhPeer, shared));
                    byte[] expected = SHA256.HashData([.. EcdhZ, 0, 0, 0, counterStartsAtZero ? (byte)0 : (byte)1, .. shared]);
                    Assert.Equal(HMACSHA256.HashData(expected, Message), OrSkip(() => HmacOfDerived(session, ecdh, priv, 32), "CKD_SHA256_KDF"));
                }
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // The X9.63 KDFs .NET can check: SHA-224 and SHA3-224 have no .NET hash, so they are left out.
    public static TheoryData<CKD> X963Kdfs =>
    [
        CKD.CKD_SHA1_KDF, CKD.CKD_SHA256_KDF, CKD.CKD_SHA384_KDF, CKD.CKD_SHA512_KDF,
        CKD.CKD_SHA3_256_KDF, CKD.CKD_SHA3_384_KDF, CKD.CKD_SHA3_512_KDF,
    ];

    // With an X9.63 KDF (PKCS#11 v3.2 §6.3.16, CKD_SHA*_KDF), ECDH's output is ANSI X9.63's KDF over Z and the shared
    // data, as long as the template asks: Hash(Z || counter || sharedData) for counter 1, 2, ..., concatenated and cut
    // to CKA_VALUE_LEN. 80 bytes take two blocks of SHA-512 and four of SHA-1, so a module that stops after the first
    // block, or counts from 0, gives another key. A KDF the module does not take skips. The library's default policy
    // refuses CKD_SHA1_KDF before the module sees it, so that row asks under an AllowInsecure lease.
    internal static void Assert_Ecdh_X963Kdf_IsTheKdfOutputAsLongAsAsked(IPkcs11Backend backend, CKD kdf)
    {
        backend.RequireMechanisms(CKM.CKM_ECDH1_DERIVE, CKM.CKM_SHA256_HMAC);
        HashAlgorithmName hash = X963KdfHash(kdf);
        const int Length = 80;
        byte[] shared = "kl-ecdh-shared-info"u8.ToArray();
        byte[] expected = X963Kdf(hash, EcdhZ, shared, Length);
        WithSession(backend, session =>
        {
            ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
            try
            {
                var ecdh = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(kdf, EcdhPeer, shared));
                if (kdf == CKD.CKD_SHA1_KDF)
                    Assert.Throws<CryptoPolicyViolationException>(() => HmacOfDerived(session, ecdh, priv, Length));
                using IDisposable? insecure = kdf == CKD.CKD_SHA1_KDF ? session.UsePolicy(CryptoPolicy.AllowInsecure) : null;
                Assert.Equal(HMACSHA256.HashData(expected, Message), OrSkip(() => HmacOfDerived(session, ecdh, priv, Length), kdf.ToString()));
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // The .NET hash of an X9.63 KDF; skips when this platform's .NET lacks it.
    private static HashAlgorithmName X963KdfHash(CKD kdf)
    {
        (HashAlgorithmName hash, bool available) = kdf switch
        {
            CKD.CKD_SHA1_KDF => (HashAlgorithmName.SHA1, true),
            CKD.CKD_SHA256_KDF => (HashAlgorithmName.SHA256, true),
            CKD.CKD_SHA384_KDF => (HashAlgorithmName.SHA384, true),
            CKD.CKD_SHA512_KDF => (HashAlgorithmName.SHA512, true),
            CKD.CKD_SHA3_256_KDF => (HashAlgorithmName.SHA3_256, SHA3_256.IsSupported),
            CKD.CKD_SHA3_384_KDF => (HashAlgorithmName.SHA3_384, SHA3_384.IsSupported),
            CKD.CKD_SHA3_512_KDF => (HashAlgorithmName.SHA3_512, SHA3_512.IsSupported),
            _ => throw new ArgumentOutOfRangeException(nameof(kdf), kdf, null),
        };
        if (!available)
            Assert.Skip($"This platform's .NET has no {hash.Name} to check {kdf} against.");
        return hash;
    }

    // ANSI X9.63's KDF: Hash(Z || counter || sharedData) for counter 1, 2, ..., concatenated and cut to length.
    private static byte[] X963Kdf(HashAlgorithmName hash, ReadOnlySpan<byte> z, byte[] shared, int length)
    {
        byte[] output = new byte[length];
        using IncrementalHash h = IncrementalHash.CreateHash(hash);
        byte[] counter = new byte[4];
        for (int written = 0, i = 1; written < length; i++)
        {
            BinaryPrimitives.WriteInt32BigEndian(counter, i);
            h.AppendData(z);
            h.AppendData(counter);
            h.AppendData(shared);
            byte[] block = h.GetHashAndReset();
            int take = Math.Min(block.Length, length - written);
            block.AsSpan(0, take).CopyTo(output.AsSpan(written));
            written += take;
        }
        return output;
    }

    // The same X9.63 KDFs from a key pair the token generates, for a token that imports no EC private key
    // (tpm2-pkcs11): the BCL's ECDH with the token's public point gives Z, and the token's ECDH with the BCL's
    // point, through the KDF, gives the KDF over that Z. 80 bytes, as above. CKD_SHA1_KDF asks under an
    // AllowInsecure lease (tpm2-pkcs11 takes it since 0520ce7). byItsValue derives a readable generic secret, under
    // the same lease, and compares its CKA_VALUE, for a backend whose derived key does not sign (tpm2-pkcs11's, see Tpm2Pkcs11BackendFixture.Tpm2Pkcs11SignsWithADerivedKey); otherwise the
    // derived key is sensitive and its HMAC of a message is compared.
    internal static void Assert_Ecdh_X963Kdf_OnAGeneratedKey_MatchesTheBcl(IPkcs11Backend backend, CKD kdf, bool byItsValue = false)
    {
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDH1_DERIVE, CKM.CKM_SHA256_HMAC);
        HashAlgorithmName hash = X963KdfHash(kdf);
        const int Length = 80;
        byte[] shared = "kl-ecdh-generated-shared-info"u8.ToArray();
        WithSession(backend, session =>
        {
            using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
            using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
            using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var ecParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
            using var derive = new ObjectAttribute(CKA.CKA_DERIVE, true);
            using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN),
                [pubClass, keyType, token, ecParams, derive], [privClass, keyType, token, sensitive, derive],
                out ObjectHandle pub, out ObjectHandle priv);
            try
            {
                byte[] point = ReadAttribute(session, pub, CKA.CKA_EC_POINT);
                ReadOnlySpan<byte> raw = point.AsSpan(point.Length - 65);
                Assert.Equal(0x04, raw[0]);
                using ECDiffieHellman peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                using ECDiffieHellman tokens = ECDiffieHellman.Create(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = raw.Slice(1, 32).ToArray(), Y = raw.Slice(33, 32).ToArray() },
                });
                byte[] z = peer.DeriveRawSecretAgreement(tokens.PublicKey);
                ECParameters peerPublic = peer.ExportParameters(includePrivateParameters: false);
                byte[] expected = X963Kdf(hash, z, shared, Length);

                var ecdh = new Mechanism(CKM.CKM_ECDH1_DERIVE,
                    new CkmEcdh1DeriveParams(kdf, TestKeys.DerEcPoint(peerPublic.Q.X!, peerPublic.Q.Y!), shared));
                // A readable derived key is refused by the default policy too.
                using IDisposable? insecure = kdf == CKD.CKD_SHA1_KDF || byItsValue ? session.UsePolicy(CryptoPolicy.AllowInsecure) : null;
                if (byItsValue)
                    Assert.Equal(expected, OrSkip(() => ValueOfDerived(session, ecdh, priv, Length), kdf.ToString()));
                else
                    Assert.Equal(HMACSHA256.HashData(expected, Message), OrSkip(() => HmacOfDerived(session, ecdh, priv, Length), kdf.ToString()));
            }
            finally
            {
                session.DestroyObject(priv);
                session.DestroyObject(pub);
            }
        });
    }

    public static TheoryData<string> EcdhParameterFaults =>
        ["CKD_NULL with shared data", "a 1 KiB peer value", "a DER length that lies", "CKA_VALUE_LEN 33"];

    // CK_ECDH1_DERIVE_PARAMS for CKM_ECDH1_DERIVE on P-256 (PKCS#11 v3.2 §6.3.16): with CKD_NULL, "pSharedData must
    // be NULL and ulSharedDataLen must be zero"; pPublicData is the peer's point, raw or DER-encoded, so 1 KiB (a raw
    // point padded with zeros) is none, and neither is a DER OCTET STRING whose length byte promises 65 bytes and
    // has 40 (04 41 and 40 bytes). C_DeriveKey refuses each with CKR_MECHANISM_PARAM_INVALID (§5.1.6), or, for the
    // two peer values, with CKR_PUBLIC_KEY_INVALID, which §5.1.6 lets C_DeriveKey return "in preference to
    // CKR_MECHANISM_PARAM_INVALID" when the other party's public key is invalid (Kryoptic since v1.5.5). A raw secret
    // is 32 bytes on P-256 and the mechanism can only truncate it (§6.3.17), so CKA_VALUE_LEN 33 for a generic
    // secret is an attribute it cannot meet: CKR_ATTRIBUTE_VALUE_INVALID or CKR_TEMPLATE_INCONSISTENT (§4.1,
    // §5.1.6), or CKR_KEY_SIZE_RANGE, which C_DeriveKey lists (§5.18.5). None makes a key, and the same session then
    // derives Z from the SP 800-56A vector (checked through an HMAC under it where the module has HMAC-SHA256).
    // Through the raw dispatch, as the library's parameter type refuses the first three.
    internal static void Assert_Ecdh_ParameterOutOfRange_IsRefused(IPkcs11Backend backend, string fault)
    {
        backend.RequireMechanisms(CKM.CKM_ECDH1_DERIVE);
        WithSession(backend, session =>
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
            try
            {
                using var buffers = new NativeBuffers();
                string label = $"kl-ecdh-param-{Guid.NewGuid():N}";
                CKR rv = RawDerive(lowLevel, session, EcdhWithFault(buffers, fault, out ulong valueLen), priv, valueLen, label, out _);
                CKR[] allowed = fault == "CKA_VALUE_LEN 33"
                    ? [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_TEMPLATE_INCONSISTENT, CKR.CKR_KEY_SIZE_RANGE]
                    : fault is "a 1 KiB peer value" or "a DER length that lies"
                        ? [CKR.CKR_MECHANISM_PARAM_INVALID, CKR.CKR_PUBLIC_KEY_INVALID]
                        : [CKR.CKR_MECHANISM_PARAM_INVALID];
                Assert.True(allowed.Contains(rv), $"C_DeriveKey(CKM_ECDH1_DERIVE) with {fault} returned {rv}.");
                using (var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label))
                    Assert.Empty(session.FindAllObjects([labelAttribute]));

                AssertDerivedOk(RawDerive(lowLevel, session, RawEcdh(buffers, EcdhPeer, []), priv, 32, label, out ObjectHandle derived));
                try
                {
                    if (backend.Supports(CKM.CKM_SHA256_HMAC))
                        Assert.Equal(HMACSHA256.HashData(EcdhZ, Message), session.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), derived, Message));
                }
                finally { session.DestroyObject(derived); }
            }
            finally { session.DestroyObject(priv); }
        });

        static void AssertDerivedOk(CKR rv) =>
            Assert.True(rv == CKR.CKR_OK, $"C_DeriveKey(CKM_ECDH1_DERIVE) with good parameters after the refusal returned {rv}.");
    }

    // An AES key is 16, 24 or 32 bytes (PKCS#11 v3.2 §6.10.2), so C_DeriveKey asking ECDH (CKD_NULL, P-256) for a
    // CKK_AES key with CKA_VALUE_LEN 13 is refused with CKR_ATTRIBUTE_VALUE_INVALID or CKR_TEMPLATE_INCONSISTENT
    // (§4.1, §5.1.6) or CKR_KEY_SIZE_RANGE (§5.18.5), and makes no key; the same derivation for 16 bytes then
    // makes a 16-byte AES key.
    // For the tripwires: the ECDH derivation of Assert_Derive_AesKeyOfAnInvalidLength_IsRefused for a CKK_AES key of
    // the length; a key made is destroyed.
    internal static CKR DeriveEcdhAesKey(IPkcs11Backend backend, ulong length)
    {
        CKR rv = default;
        WithSession(backend, session =>
        {
            ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
            try
            {
                using var buffers = new NativeBuffers();
                rv = RawDerive(backend.Library.LowLevelLibrary!, session, RawEcdh(buffers, EcdhPeer, []), priv, length,
                    $"kl-derive-aes-{Guid.NewGuid():N}", out ObjectHandle derived, CKK.CKK_AES);
                if (rv == CKR.CKR_OK)
                    session.DestroyObject(derived);
            }
            finally { session.DestroyObject(priv); }
        });
        return rv;
    }

    internal static void Assert_Derive_AesKeyOfAnInvalidLength_IsRefused(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_ECDH1_DERIVE);
        WithSession(backend, session =>
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
            try
            {
                using var buffers = new NativeBuffers();
                string label = $"kl-derive-aes13-{Guid.NewGuid():N}";
                CKR rv = RawDerive(lowLevel, session, RawEcdh(buffers, EcdhPeer, []), priv, 13, label, out _, CKK.CKK_AES);
                Assert.True(rv is CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT or CKR.CKR_KEY_SIZE_RANGE,
                    $"C_DeriveKey(CKM_ECDH1_DERIVE) of a 13-byte AES key returned {rv}.");
                using (var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label))
                    Assert.Empty(session.FindAllObjects([labelAttribute]));

                rv = RawDerive(lowLevel, session, RawEcdh(buffers, EcdhPeer, []), priv, 16, label, out ObjectHandle derived, CKK.CKK_AES);
                Assert.True(rv == CKR.CKR_OK, $"C_DeriveKey(CKM_ECDH1_DERIVE) of a 16-byte AES key returned {rv}.");
                try
                {
                    using var read = session.GetAttributeValue(derived, [CKA.CKA_VALUE_LEN]);
                    Assert.Equal(16UL, read[0].GetValueAsUlong());
                }
                finally { session.DestroyObject(derived); }
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // The CKD_NULL derivation from the SP 800-56A vector with the fault in its parameters, and the CKA_VALUE_LEN
    // to ask for.
    private static Mechanism EcdhWithFault(NativeBuffers buffers, string fault, out ulong valueLen)
    {
        byte[] peer = fault switch
        {
            "a 1 KiB peer value" => [.. EcdhPeer[2..], .. new byte[1024 - 65]],
            "a DER length that lies" => [.. EcdhPeer[..2], .. EcdhPeer[2..42]],
            _ => EcdhPeer,
        };
        byte[] shared = fault == "CKD_NULL with shared data" ? "kl-ecdh-shared-info"u8.ToArray() : [];
        valueLen = fault == "CKA_VALUE_LEN 33" ? 33UL : 32UL;
        return RawEcdh(buffers, peer, shared);
    }

    // For the tripwires: the derivation of Assert_Ecdh_ParameterOutOfRange_IsRefused with one fault, into an
    // extractable, non-sensitive generic secret whose value is read back when the module makes one. Z is the secret
    // a module that ignores the fault derives.
    internal static (CKR Rv, byte[]? Value) DeriveEcdhWithFault(IPkcs11Backend backend, string fault)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
        try
        {
            using var buffers = new NativeBuffers();
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
            using var extractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
            using var scope = new MechanismParameterScope();
            CK_MECHANISM mech = EcdhWithFault(buffers, fault, out ulong valueLen).Marshal(scope, out _);
            using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, valueLen);
            CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, length, sensitive, extractable }.Select(a => a.DangerousCkAttribute)];
            CKR rv = lowLevel.C_DeriveKey((NativeCULong)session.SessionId, in mech, (NativeCULong)priv.ObjectId, template, out NativeCULong handle);
            if (rv != CKR.CKR_OK)
                return (rv, null);
            var derived = new ObjectHandle((ulong)handle);
            try { return (rv, ReadAttribute(session, derived, CKA.CKA_VALUE)); }
            finally { session.DestroyObject(derived); }
        }
        finally
        {
            session.DestroyObject(priv);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    /// <summary>The SP 800-56A vector's Z, which <see cref="DeriveEcdhWithFault"/> gives a module that ignores the fault.</summary>
    internal static ReadOnlySpan<byte> EcdhSecret => EcdhZ;

    private static Mechanism RawEcdh(NativeBuffers buffers, byte[] peer, byte[] shared)
    {
        var parameter = new CK_ECDH1_DERIVE_PARAMS
        {
            Kdf = (NativeCULong)(ulong)CKD.CKD_NULL,
            SharedDataLen = (NativeCULong)(ulong)shared.Length,
            SharedData = shared.Length == 0 ? IntPtr.Zero : buffers.Of(shared),
            PublicDataLen = (NativeCULong)(ulong)peer.Length,
            PublicData = buffers.Of(peer),
        };
        return RawParameter.From(CKM.CKM_ECDH1_DERIVE, in parameter);
    }

    // C_DeriveKey of a session generic secret of valueLen bytes, with the label and CKA_SIGN (an AES key with
    // CKA_ENCRYPT), through the raw dispatch.
    private static CKR RawDerive(LowLevelPkcs11Library lowLevel, Pkcs11SessionCore session, Mechanism mechanism, ObjectHandle baseKey,
        ulong valueLen, string label, out ObjectHandle derived, CKK type = CKK.CKK_GENERIC_SECRET)
    {
        using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, type);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, valueLen);
        using var sign = new ObjectAttribute(type == CKK.CKK_AES ? CKA.CKA_ENCRYPT : CKA.CKA_SIGN, true);
        using var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = mechanism.Marshal(scope, out _);
        CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, length, sign, labelAttribute }.Select(a => a.DangerousCkAttribute)];
        CKR rv = lowLevel.C_DeriveKey((NativeCULong)session.SessionId, in mech, (NativeCULong)baseKey.ObjectId, template, out NativeCULong handle);
        derived = new ObjectHandle((ulong)handle);
        return rv;
    }

    // On a curve whose cofactor is 1, cofactor ECDH (CKM_ECDH1_COFACTOR_DERIVE) agrees the same Z as plain ECDH.
    internal static void Assert_EcdhCofactor_OnP256_AgreesThePlainSecret(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_ECDH1_COFACTOR_DERIVE, CKM.CKM_SHA256_HMAC);
        WithSession(backend, session =>
        {
            // The raw secret (CKD_NULL) is outside the default policy.
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            ObjectHandle priv = TestKeys.ImportEcP256PrivateKey(session, EcdhScalar);
            try
            {
                var cofactor = new Mechanism(CKM.CKM_ECDH1_COFACTOR_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, EcdhPeer));
                Assert.Equal(HMACSHA256.HashData(EcdhZ, Message), HmacOfDerived(session, cofactor, priv, 32));
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // A Montgomery peer key of small order agrees the all-zero secret, which RFC 7748 §6.1 (X25519) and §6.2
    // (X448) tell an implementation to check for and refuse. acceptsLowOrderPeer records a module that derives it
    // anyway; the case then pins that the secret it derived is the zero one.
    internal static void Assert_X25519_LowOrderPeer_IsRefused(IPkcs11Backend backend, bool acceptsLowOrderPeer = false) =>
        AssertMontgomeryLowOrderPeerIsRefused(backend, 0x6E, 32, acceptsLowOrderPeer, notTakenBecause: null);

    // notTakenBecause: as for Assert_EdDsa_Rfc8032Variant_SignsTheKnownAnswer, for a backend that takes no X448 key.
    internal static void Assert_X448_LowOrderPeer_IsRefused(IPkcs11Backend backend, bool acceptsLowOrderPeer = false, string? notTakenBecause = null) =>
        AssertMontgomeryLowOrderPeerIsRefused(backend, 0x6F, 56, acceptsLowOrderPeer, notTakenBecause);

    private static void AssertMontgomeryLowOrderPeerIsRefused(
        IPkcs11Backend backend, byte oid, int length, bool acceptsLowOrderPeer, string? notTakenBecause)
    {
        backend.RequireMechanisms(CKM.CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKM.CKM_ECDH1_DERIVE, CKM.CKM_SHA256_HMAC);
        byte[] ecParams = [0x06, 0x03, 0x2B, 0x65, oid];
        string curve = oid == 0x6E ? "X25519" : "X448";
        WithSession(backend, session =>
        {
            using var pubTemplate = new Template(
            [
                new(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_EC_MONTGOMERY),
                new(CKA.CKA_TOKEN, false), new(CKA.CKA_EC_PARAMS, ecParams),
            ]);
            using var privTemplate = new Template(
            [
                new(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_EC_MONTGOMERY),
                new(CKA.CKA_TOKEN, false), new(CKA.CKA_SENSITIVE, true), new(CKA.CKA_DERIVE, true),
            ]);
            var (pub, priv) = Taken(() =>
            {
                session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_MONTGOMERY_KEY_PAIR_GEN), pubTemplate.Attributes, privTemplate.Attributes, out ObjectHandle p, out ObjectHandle k);
                return (p, k);
            }, $"an {curve} key pair", notTakenBecause);
            try
            {
                if (notTakenBecause is not null)
                    Assert.Fail($"The backend now takes {curve} keys; drop its notTakenBecause (\"{notTakenBecause}\").");
                using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
                // u = 0, a point of order 1 (RFC 7748 §6.1 / §6.2; the first of the small-order points).
                var ecdh = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, new byte[length]));
                if (acceptsLowOrderPeer)
                    Assert.Equal(HMACSHA256.HashData(new byte[length], Message), HmacOfDerived(session, ecdh, priv, (ulong)length));
                else
                    Assert.ThrowsAny<Pkcs11Exception>(() => HmacOfDerived(session, ecdh, priv, (ulong)length));
            }
            finally { session.DestroyObject(priv); session.DestroyObject(pub); }
        });
    }

    // X448, RFC 7748 §6.2: Alice's private key and Bob's public key agree the published secret. notTakenBecause:
    // as for Assert_EdDsa_Rfc8032Variant_SignsTheKnownAnswer, for a backend that takes no X448 key.
    internal static void Assert_X448_Rfc7748_AgreesTheKnownSecret(IPkcs11Backend backend, string? notTakenBecause = null)
    {
        backend.RequireMechanisms(CKM.CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKM.CKM_ECDH1_DERIVE, CKM.CKM_SHA256_HMAC);
        byte[] alicePrivate = Convert.FromHexString("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
        byte[] bobPublic = Convert.FromHexString("3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
        byte[] secret = Convert.FromHexString("07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");
        WithSession(backend, session =>
        {
            using var template = new Template(
            [
                new(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_EC_MONTGOMERY),
                new(CKA.CKA_TOKEN, false), new(CKA.CKA_DERIVE, true),
                new(CKA.CKA_EC_PARAMS, (byte[])[0x06, 0x03, 0x2B, 0x65, 0x6F]), new(CKA.CKA_VALUE, alicePrivate),
            ]);
            ObjectHandle priv = Taken(() => session.CreateObject(template.Attributes), "an X448 key", notTakenBecause);
            try
            {
                if (notTakenBecause is not null)
                    Assert.Fail($"The backend now takes X448 keys; drop its notTakenBecause (\"{notTakenBecause}\").");
                using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
                var ecdh = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, bobPublic));
                Assert.Equal(HMACSHA256.HashData(secret, Message), HmacOfDerived(session, ecdh, priv, 56));
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // === Key derivation =========================================================

    private static readonly byte[] Ikm = [.. Enumerable.Range(0, 22).Select(i => (byte)0x0B)];
    private static readonly byte[] HkdfSalt = [.. Enumerable.Range(0, 13).Select(i => (byte)i)];
    private static readonly byte[] HkdfInfo = [.. Enumerable.Range(0xF0, 10).Select(i => (byte)i)];

    private static byte[] HmacOfDerived(Pkcs11Key baseKey, Mechanism mechanism)
    {
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET).ValueLen(32).Sign().Build();
        using var derived = baseKey.Derive(mechanism, template);
        try { return derived.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), Message); }
        finally { derived.Destroy(); }
    }

    // HKDF with SHA-512 gives what .NET's HKDF gives for the same key, salt and info (RFC 5869).
    internal static void Assert_Hkdf_Sha512_MatchesBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_HKDF_DERIVE, CKM.CKM_SHA256_HMAC);
        using var session = backend.OpenSession();
        PropertyTestSupport.WithSecretKey(backend, session, CKK.CKK_GENERIC_SECRET, Ikm, t => t.Derive(), ikm =>
        {
            var hkdf = new Mechanism(CKM.CKM_HKDF_DERIVE, CkmHkdfParams.WithSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA512, HkdfSalt, HkdfInfo));
            byte[] expected = HKDF.DeriveKey(HashAlgorithmName.SHA512, Ikm, 32, HkdfSalt, HkdfInfo);
            Assert.Equal(HMACSHA256.HashData(expected, Message), OrSkip(() => HmacOfDerived(ikm, hkdf), "HKDF with SHA-512"));
        });
    }

    // HKDF can take its salt from a key (CKF_HKDF_SALT_KEY): the output is the HKDF with that key's value as salt.
    internal static void Assert_Hkdf_SaltFromAKey_MatchesBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_HKDF_DERIVE, CKM.CKM_SHA256_HMAC);
        using var session = backend.OpenSession();
        PropertyTestSupport.WithSecretKey(backend, session, CKK.CKK_GENERIC_SECRET, Ikm, t => t.Derive(), ikm =>
            PropertyTestSupport.WithSecretKey(backend, session, CKK.CKK_GENERIC_SECRET, HkdfSalt, t => t.Derive(), salt =>
            {
                var hkdf = new Mechanism(CKM.CKM_HKDF_DERIVE, CkmHkdfParams.WithSaltKey(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, salt, HkdfInfo));
                byte[] expected = HKDF.DeriveKey(HashAlgorithmName.SHA256, Ikm, 32, HkdfSalt, HkdfInfo);
                Assert.Equal(HMACSHA256.HashData(expected, Message), OrSkip(() => HmacOfDerived(ikm, hkdf), "an HKDF salt key"));
            }));
    }

    // CKM_SHA256_KEY_DERIVATION derives a key whose value is the SHA-256 of the base key's value (PKCS#11 v3.2
    // §6.20.6).
    internal static void Assert_Sha256KeyDerivation_IsTheDigestOfTheBaseKey(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_SHA256_KEY_DERIVATION, CKM.CKM_SHA256_HMAC);
        WithSession(backend, session =>
        {
            ObjectHandle baseKey = CreateSecret(session, CKK.CKK_GENERIC_SECRET, Ikm, CKA.CKA_DERIVE);
            try
            {
                // A bare hash as a KDF is outside the default policy.
                using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
                Assert.Equal(HMACSHA256.HashData(SHA256.HashData(Ikm), Message),
                    HmacOfDerived(session, new Mechanism(CKM.CKM_SHA256_KEY_DERIVATION), baseKey, 32));
            }
            finally { session.DestroyObject(baseKey); }
        });
    }

    // === AES key wrap ===========================================================

    private static readonly byte[] Kek = [.. Enumerable.Range(0, 32).Select(i => (byte)(0x40 + i))];
    private static readonly byte[] Target = [.. Enumerable.Range(0, 32).Select(i => (byte)(0x80 + i))];

    // An AES key that can only encrypt, as an unwrapped key's template.
    private static Template UnwrappedAesTemplate() => new(
    [
        new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_AES),
        new(CKA.CKA_TOKEN, false), new(CKA.CKA_ENCRYPT, true), new(CKA.CKA_SENSITIVE, true),
    ]);

    private static void WithKekAndTarget(IPkcs11Backend backend, Action<Pkcs11SessionCore, ObjectHandle, ObjectHandle> body)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_WRAP);
        backend.RequireMechanismFlags(CKM.CKM_AES_KEY_WRAP, f => f.Wrap && f.Unwrap, "wrap and unwrap");
        WithSession(backend, session =>
        {
            ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, Kek);
            ObjectHandle target = TestKeys.ImportExtractableAesKey(session, Target);
            try { body(session, kek, target); }
            finally { session.DestroyObject(target); session.DestroyObject(kek); }
        });
    }

    // RFC 3394's IV is A6A6A6A6A6A6A6A6 (§2.2.3.1). Passed explicitly, as an 8-byte CKM_AES_KEY_WRAP parameter, it
    // wraps the key to the same blob as no parameter does. refused records a module that takes no parameter.
    internal static void Assert_AesKeyWrap_ExplicitDefaultIv_GivesTheSameBlob(IPkcs11Backend backend, CKR? refused = null)
    {
        WithKekAndTarget(backend, (session, kek, target) =>
        {
            byte[] implicitIv = session.WrapKey(new Mechanism(CKM.CKM_AES_KEY_WRAP), kek, target);
            var withIv = new Mechanism(CKM.CKM_AES_KEY_WRAP, (byte[])[0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6]);
            if (refused is CKR refusal)
            {
                Assert.Equal(refusal, Assert.ThrowsAny<Pkcs11Exception>(() => session.WrapKey(withIv, kek, target)).ReturnValue);
                return;
            }
            Assert.Equal(implicitIv, OrSkip(() => session.WrapKey(withIv, kek, target), "an explicit AES key wrap IV"));
        });
    }

    public static TheoryData<string> AesKeyWrapTampering => ["first byte", "byte 8", "last byte", "truncated", "all 0xFF", "8 bytes", "20 bytes"];

    // RFC 3394's integrity check catches any change to the 40-byte blob of a wrapped 256-bit key: unwrap refuses it
    // with CKR_WRAPPED_KEY_INVALID (PKCS#11 v3.2 §5.1.6: "the provided wrapped key is not valid"), creates no key,
    // and the session unwraps the untouched blob afterwards. Cut by a semiblock it is still a well-formed blob of a
    // 192-bit key that fails the check, so CKR_WRAPPED_KEY_INVALID too. A blob under two semiblocks (8 bytes), or
    // not a whole number of them (20 bytes), is invalid by its length alone: CKR_WRAPPED_KEY_LEN_RANGE, which
    // outranks CKR_WRAPPED_KEY_INVALID (§5.1.6). Both are in C_UnwrapKey's return values (§5.18.4).
    internal static void Assert_AesKeyWrap_TamperedBlob_IsRefused(IPkcs11Backend backend, string tampering)
    {
        WithKekAndTarget(backend, (session, kek, target) =>
        {
            var kw = new Mechanism(CKM.CKM_AES_KEY_WRAP);
            byte[] blob = session.WrapKey(kw, kek, target);
            Assert.Equal(40, blob.Length);
            byte[] bad = tampering switch
            {
                "first byte" => Flip(blob, 0),
                "byte 8" => Flip(blob, 8),
                "last byte" => Flip(blob, blob.Length - 1),
                "truncated" => blob[..^8],
                "all 0xFF" => [.. Enumerable.Repeat((byte)0xFF, blob.Length)],
                "8 bytes" => blob[..8],
                "20 bytes" => blob[..20],
                _ => throw new ArgumentOutOfRangeException(nameof(tampering), tampering, null),
            };
            CKR expected = bad.Length < 16 || bad.Length % 8 != 0 ? CKR.CKR_WRAPPED_KEY_LEN_RANGE : CKR.CKR_WRAPPED_KEY_INVALID;

            using Template template = UnwrappedAesTemplate();
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.UnwrapKey(kw, kek, bad, template.Attributes));
            Assert.Equal(expected, ex.ReturnValue);
            session.DestroyObject(session.UnwrapKey(kw, kek, blob, template.Attributes));
        });
    }

    private static byte[] Flip(byte[] data, int index)
    {
        byte[] copy = [.. data];
        copy[index] ^= 0x01;
        return copy;
    }

    // Only an AES key unwraps under CKM_AES_KEY_WRAP: a generic secret with CKA_UNWRAP set is refused
    // (CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, or CKR_KEY_TYPE_INCONSISTENT as some modules answer).
    // acceptsAGenericSecret records a module that unwraps with it as if it were the AES key of that value.
    internal static void Assert_AesKeyWrap_UnwrapWithAGenericSecret_IsRefused(IPkcs11Backend backend, bool acceptsAGenericSecret = false)
    {
        WithKekAndTarget(backend, (session, kek, target) =>
        {
            var kw = new Mechanism(CKM.CKM_AES_KEY_WRAP);
            byte[] blob = session.WrapKey(kw, kek, target);
            ObjectHandle generic = OrSkip(() => CreateSecret(session, CKK.CKK_GENERIC_SECRET, Kek, CKA.CKA_UNWRAP), "a generic secret that can unwrap");
            using Template template = UnwrappedAesTemplate();
            try
            {
                if (acceptsAGenericSecret)
                    session.DestroyObject(session.UnwrapKey(kw, generic, blob, template.Attributes));
                else
                    Assert.ThrowsAny<Pkcs11Exception>(() => session.UnwrapKey(kw, generic, blob, template.Attributes));
            }
            finally { session.DestroyObject(generic); }
        });
    }

    public static TheoryData<string> AesKeyWrapTargetsOfAnotherShape => ["CKK_DES3", "CKK_DES", "CKK_AES with CKA_VALUE_LEN 32"];

    // An AES-KW blob of a 16-byte AES key does not unwrap as a key of another type or length (Tookan §3.2: the
    // same bytes under another primitive): a DES3 key takes 24 bytes, a DES key 8, and an AES key whose template
    // names CKA_VALUE_LEN 32 needs 32. C_UnwrapKey refuses each and makes nothing (found by label): with
    // CKR_WRAPPED_KEY_LEN_RANGE or CKR_WRAPPED_KEY_INVALID (§5.18.4), a template code (CKR_TEMPLATE_INCONSISTENT,
    // CKR_ATTRIBUTE_VALUE_INVALID, CKR_ATTRIBUTE_READ_ONLY for the CKA_VALUE_LEN, §4.1), CKR_KEY_SIZE_RANGE, or
    // CKR_KEY_TYPE_INCONSISTENT from a token that takes no key of the type. A key made is the finding. Through the raw call, as the policy refuses a DES key. After pkcs11-check's
    // unwrap-type-confusion row (7a84cd66; 8df40df3 found SoftHSM2 unwrapping an AES-128 blob as CKK_DES3).
    internal static void Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(IPkcs11Backend backend, string target)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_KEY_WRAP, f => f.Wrap && f.Unwrap, "wrap and unwrap");
        WithSession(backend, session =>
        {
            ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, Kek);
            ObjectHandle aes128 = TestKeys.ImportExtractableAesKey(session, Target[..16]);
            try
            {
                byte[] blob = session.WrapKey(new Mechanism(CKM.CKM_AES_KEY_WRAP), kek, aes128);
                Assert.Equal(24, blob.Length);

                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                string label = $"kl-unwrap-shape-{Guid.NewGuid():N}";
                CKK keyType = target switch { "CKK_DES3" => CKK.CKK_DES3, "CKK_DES" => CKK.CKK_DES, _ => CKK.CKK_AES };
                using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var keyTypeAttr = new ObjectAttribute(CKA.CKA_KEY_TYPE, keyType);
                using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var encrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
                using var labelAttr = new ObjectAttribute(CKA.CKA_LABEL, label);
                using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
                ObjectAttribute[] attributes = keyType == CKK.CKK_AES
                    ? [keyClass, keyTypeAttr, token, encrypt, labelAttr, valueLen]
                    : [keyClass, keyTypeAttr, token, encrypt, labelAttr];
                CK_ATTRIBUTE[] template = [.. attributes.Select(a => a.DangerousCkAttribute)];
                using var scope = new MechanismParameterScope();
                CK_MECHANISM mech = new Mechanism(CKM.CKM_AES_KEY_WRAP).Marshal(scope, out _);
                CKR rv = lowLevel.C_UnwrapKey(sid, in mech, (NativeCULong)kek.ObjectId, blob, template, out NativeCULong made);
                string what = "";
                if (rv == CKR.CKR_OK)
                {
                    var key = new ObjectHandle((ulong)made);
                    try
                    {
                        using var read = session.GetAttributeValue(key, [CKA.CKA_KEY_TYPE]);
                        what = $", a {(CKK)read[0].GetValueAsUlong()} key";
                        try
                        {
                            using var length = session.GetAttributeValue(key, [CKA.CKA_VALUE_LEN]);
                            what += $" of CKA_VALUE_LEN {length[0].GetValueAsUlong()}";
                        }
                        catch (Exception e) when (e is Pkcs11Exception or Pkcs11AttributeException) { /* a DES key has no CKA_VALUE_LEN */ }
                    }
                    finally { session.DestroyObject(key); }
                }
                Assert.True(rv is CKR.CKR_WRAPPED_KEY_LEN_RANGE or CKR.CKR_WRAPPED_KEY_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT or CKR.CKR_ATTRIBUTE_VALUE_INVALID
                        or CKR.CKR_ATTRIBUTE_READ_ONLY or CKR.CKR_KEY_SIZE_RANGE or CKR.CKR_KEY_TYPE_INCONSISTENT,
                    $"C_UnwrapKey(CKM_AES_KEY_WRAP) of a 16-byte AES key as {target} returned {rv}{what}.");
                Assert.Empty(session.FindAllObjects([labelAttr]));
            }
            finally { session.DestroyObject(aes128); session.DestroyObject(kek); }
        });
    }

    // CKM_AES_KEY_WRAP wraps a key whose encoding is not a whole number of 8-byte semiblocks by padding it with zeros to
    // one, and unwrapping ignores those zeros (PKCS#11 v3.2 §6.16, CKM_AES_KEY_WRAP: "a key whose length is not a
    // multiple of the AES Key Wrap semiblock size (8 bytes) will be zero padded to fit"). The blob here is RFC 3394's
    // wrap, made by the BCL, of a P-256 private key's PKCS#8 encoding and the zeros that pad it. C_UnwrapKey makes the
    // private key, which signs a digest that the BCL verifies under its public key. Through the raw call, as the policy
    // takes no private key under an unpadded wrap. After FreeHSM 2.12.0, which refused such a blob.
    internal static void Assert_AesKeyWrap_ZeroPaddedPrivateKey_Unwraps(IPkcs11Backend backend)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_KEY_WRAP, f => f.Unwrap, "unwrap");
        backend.RequireMechanismFlags(CKM.CKM_ECDSA, f => f.Sign, "sign");
        WithSession(backend, session =>
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] pkcs8 = ec.ExportPkcs8PrivateKey();
            Assert.True(pkcs8.Length % 8 != 0, $"The BCL's PKCS#8 P-256 key is {pkcs8.Length} bytes, a whole number of semiblocks.");
            byte[] padded = new byte[(pkcs8.Length + 7) / 8 * 8];
            pkcs8.CopyTo(padded, 0);
            byte[] blob = Rfc3394Wrap(Kek, padded);
            CryptographicOperations.ZeroMemory(pkcs8);
            CryptographicOperations.ZeroMemory(padded);

            ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, Kek);
            try
            {
                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
                using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
                using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
                using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
                CK_ATTRIBUTE[] template = [keyClass.DangerousCkAttribute, keyType.DangerousCkAttribute, token.DangerousCkAttribute, sign.DangerousCkAttribute, sensitive.DangerousCkAttribute];
                using var scope = new MechanismParameterScope();
                CK_MECHANISM mech = new Mechanism(CKM.CKM_AES_KEY_WRAP).Marshal(scope, out _);
                CKR rv = lowLevel.C_UnwrapKey((NativeCULong)session.SessionId, in mech, (NativeCULong)kek.ObjectId, blob, template, out NativeCULong made);
                Assert.True(rv == CKR.CKR_OK,
                    $"C_UnwrapKey(CKM_AES_KEY_WRAP) of a {blob.Length}-byte blob of a P-256 private key zero padded to whole semiblocks returned {rv}.");

                var key = new ObjectHandle((ulong)made);
                try
                {
                    byte[] digest = SHA256.HashData("a zero-padded private key"u8);
                    byte[] signature = session.Sign(new Mechanism(CKM.CKM_ECDSA), key, digest);
                    Assert.True(ec.VerifyHash(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
                        "The unwrapped key's ECDSA signature does not verify under the wrapped key's public key.");
                }
                finally { session.DestroyObject(key); }
            }
            finally { session.DestroyObject(kek); }
        });
    }

    // RFC 3394 §2.2.1 key wrap, with the default IV (§2.2.3.1), of a whole number of 64-bit semiblocks.
    private static byte[] Rfc3394Wrap(byte[] kek, byte[] plaintext)
    {
        int n = plaintext.Length / 8;
        using var aes = Aes.Create();
        aes.Key = kek;
        byte[] a = [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6];
        byte[] r = [.. plaintext];
        byte[] b = new byte[16];
        for (int j = 0; j <= 5; j++)
        {
            for (int i = 1; i <= n; i++)
            {
                a.CopyTo(b, 0);
                r.AsSpan((i - 1) * 8, 8).CopyTo(b.AsSpan(8));
                byte[] e = aes.EncryptEcb(b, PaddingMode.None);
                ulong t = (ulong)((n * j) + i);
                BinaryPrimitives.WriteUInt64BigEndian(a, BinaryPrimitives.ReadUInt64BigEndian(e) ^ t);
                e.AsSpan(8, 8).CopyTo(r.AsSpan((i - 1) * 8));
                CryptographicOperations.ZeroMemory(e);
            }
        }
        CryptographicOperations.ZeroMemory(b);
        return [.. a, .. r];
    }

    // === Post-quantum ===========================================================

    private static Pkcs11Key GeneratePqcPair(Pkcs11Session session, CKK keyType, CKM generation, ulong parameterSet)
    {
        string label = $"kl-alg-{Guid.NewGuid():N}";
        var pub = ObjectTemplate.ForPublicKey(keyType).Label(label).Attribute(CKA.CKA_PARAMETER_SET, parameterSet);
        var priv = ObjectTemplate.ForPrivateKey(keyType).Label(label);
        bool kem = keyType == CKK.CKK_ML_KEM;
        using var pubTemplate = (kem ? pub.Attribute(CKA.CKA_ENCAPSULATE, true) : pub.Verify()).Build();
        using var privTemplate = (kem ? priv.Attribute(CKA.CKA_DECAPSULATE, true) : priv.Sign()).Build();
        return session.GenerateKeyPair(new Mechanism(generation), pubTemplate, privTemplate);
    }

    // A ciphertext encapsulated to one ML-KEM-768 key decapsulates under another without an error, to a secret
    // other than the one encapsulated (FIPS 203 implicit rejection).
    internal static void Assert_MlKem_DecapsulationUnderAnotherKey_GivesAnotherSecret(IPkcs11Backend backend)
    {
        backend.RequireMlKemParameterSet(MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes);
        using var session = backend.OpenSession();
        // Encapsulate and Decapsulate return the shared secret as bytes, which the default policy refuses.
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var recipient = GeneratePqcPair(session, CKK.CKK_ML_KEM, CKM.CKM_ML_KEM_KEY_PAIR_GEN, (ulong)CkpMlKem.CKP_ML_KEM_768);
        using var other = GeneratePqcPair(session, CKK.CKK_ML_KEM, CKM.CKM_ML_KEM_KEY_PAIR_GEN, (ulong)CkpMlKem.CKP_ML_KEM_768);
        try
        {
            using var toRecipient = new MLKemPkcs11(recipient);
            using var underOther = new MLKemPkcs11(other);
            toRecipient.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);

            Assert.Equal(sharedSecret, toRecipient.Decapsulate(ciphertext));
            byte[] rejected = underOther.Decapsulate(ciphertext);
            Assert.Equal(sharedSecret.Length, rejected.Length);
            Assert.NotEqual(sharedSecret, rejected);
        }
        finally { recipient.Destroy(); other.Destroy(); }
    }

    // A HashML-DSA signature names the hash it was made over (FIPS 204 §5.4): one over SHA-256(m) does not verify
    // as one over SHA-384(m). strongPrehashOnly records a module that takes only a pre-hash of at least the
    // parameter set's collision strength (FIPS 204 §5.4, 192 bits for ML-DSA-65), so SHA-384 and SHA-512 instead.
    internal static void Assert_HashMlDsa_UnderAnotherHash_DoesNotVerify(IPkcs11Backend backend, bool strongPrehashOnly = false)
    {
        backend.RequireMechanisms(CKM.CKM_ML_DSA_KEY_PAIR_GEN, CKM.CKM_HASH_ML_DSA);
        using var session = backend.OpenSession();
        using var key = GeneratePqcPair(session, CKK.CKK_ML_DSA, CKM.CKM_ML_DSA_KEY_PAIR_GEN, (ulong)CkpMlDsa.CKP_ML_DSA_65);
        try
        {
            var (signedHash, signedDigest, otherHash, otherDigest) = strongPrehashOnly
                ? (CKM.CKM_SHA384, SHA384.HashData(Message), CKM.CKM_SHA512, SHA512.HashData(Message))
                : (CKM.CKM_SHA256, SHA256.HashData(Message), CKM.CKM_SHA384, SHA384.HashData(Message));
            var signedWith = new Mechanism(CKM.CKM_HASH_ML_DSA, new CkmHashPqcSignParams(signedHash));
            var other = new Mechanism(CKM.CKM_HASH_ML_DSA, new CkmHashPqcSignParams(otherHash));
            byte[] signature = key.Sign(signedWith, signedDigest);

            Assert.True(key.Verify(signedWith, signedDigest, signature));
            Assert.False(key.Verify(other, otherDigest, signature));
        }
        finally { key.Destroy(); }
    }

    // A HashML-DSA pre-hash of less collision strength than the parameter set's (SHA-256, 128 bits, under ML-DSA-65,
    // 192: FIPS 204 §5.4) is a mechanism parameter the module may decline. It signs, and the signature verifies; or the
    // parameter is refused with CKR_MECHANISM_PARAM_INVALID (PKCS#11 v3.2 §5.1.6), from C_SignInit or C_Sign. Any
    // other code tells the caller its token failed, not that it declined the hash.
    internal static void Assert_HashMlDsa_WeakerPrehash_IsTakenOrRefusedAsAParameter(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_ML_DSA_KEY_PAIR_GEN, CKM.CKM_HASH_ML_DSA);
        using var session = backend.OpenSession();
        using var key = GeneratePqcPair(session, CKK.CKK_ML_DSA, CKM.CKM_ML_DSA_KEY_PAIR_GEN, (ulong)CkpMlDsa.CKP_ML_DSA_65);
        try
        {
            var sha256 = new Mechanism(CKM.CKM_HASH_ML_DSA, new CkmHashPqcSignParams(CKM.CKM_SHA256));
            byte[] digest = SHA256.HashData(Message);
            byte[]? signature = null;
            Exception? refusal = Record.Exception(() => signature = key.Sign(sha256, digest));
            if (refusal is null)
                Assert.True(key.Verify(sha256, digest, signature!), "A HashML-DSA signature over SHA-256 under ML-DSA-65 did not verify.");
            else
                Assert.True(refusal is Pkcs11Exception { ReturnValue: CKR.CKR_MECHANISM_PARAM_INVALID },
                    "HashML-DSA over SHA-256 under ML-DSA-65 was refused with " +
                    $"{(refusal as Pkcs11Exception)?.ReturnValue.ToString() ?? refusal.GetType().Name}.");
        }
        finally { key.Destroy(); }
    }

    // === Saved operation state ==================================================

    // Where the caller's state buffer starts, relative to a 16-byte boundary: a CK_BYTE_PTR promises no alignment.
    public static TheoryData<int> StateBufferOffsets => [0, 1, 8];

    // A digest's state saved with C_GetOperationState after the first part, and restored with C_SetOperationState
    // in another session, finishes there to the digest of both parts (PKCS#11 v3.2 §5.6). unsaveable records a
    // module that refuses to save it, and restoreRefused one that refuses to restore it in another session, each
    // with the code it gives. stateOffset saves the state into native memory that many bytes past a 16-byte boundary,
    // where a managed array lands wherever the GC put it: a module that needs its buffer aligned fails at every run
    // rather than at some.
    internal static unsafe void Assert_DigestState_SavedAndRestored_FinishesTheDigest(IPkcs11Backend backend, CKR? unsaveable = null, CKR? restoreRefused = null, int? stateOffset = null)
    {
        backend.RequireMechanism(CKM.CKM_SHA256);
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        byte[] part1 = "the quick brown fox "u8.ToArray();
        byte[] part2 = "jumps over the lazy dog"u8.ToArray();
        WithSession(backend, session =>
        {
            var sid = (NativeCULong)session.SessionId;
            using (var scope = new MechanismParameterScope())
            {
                CK_MECHANISM mech = new Mechanism(CKM.CKM_SHA256).Marshal(scope, out _);
                Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestInit(sid, in mech));
            }
            Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestUpdate(sid, part1));

            CKR rv = lowLevel.C_GetOperationState(sid, default, lengthOnly: true, out NativeCULong length);
            if (unsaveable is CKR refusal)
            {
                Assert.Equal(refusal, rv);
                return;
            }
            Assert.Equal(CKR.CKR_OK, rv);
            int stateLength = (int)(ulong)length;
            byte* block = stateOffset is int offset ? (byte*)NativeMemory.AlignedAlloc((nuint)(stateLength + 16), 16) + offset : null;
            try
            {
                // Zeroed, as a new managed array is: a module that leaves it unwritten restores the same state every run.
                Span<byte> state = block is null ? new byte[stateLength] : new Span<byte>(block, stateLength);
                state.Clear();
                Assert.Equal(CKR.CKR_OK, lowLevel.C_GetOperationState(sid, state, lengthOnly: false, out length));
                state = state[..(int)(ulong)length];

                Assert.Equal(CKR.CKR_OK, lowLevel.C_OpenSession(backend.SlotId, (NativeCULong)(CKF.CKF_SERIAL_SESSION | CKF.CKF_RW_SESSION), out NativeCULong other));
                try
                {
                    CKR restored = lowLevel.C_SetOperationState(other, state, default, default);
                    if (restoreRefused is CKR restoreRefusal)
                    {
                        Assert.Equal(restoreRefusal, restored);
                        return;
                    }
                    Assert.Equal(CKR.CKR_OK, restored);
                    Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestUpdate(other, part2));
                    byte[] digest = new byte[32];
                    Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestFinal(other, digest, lengthOnly: false, out _));
                    Assert.Equal(SHA256.HashData([.. part1, .. part2]), digest);
                }
                finally { lowLevel.C_CloseSession(other); }
            }
            finally
            {
                if (block is not null)
                    NativeMemory.AlignedFree(block - stateOffset!.Value);
            }

            // The saving session still holds its own operation, and finishes it to the digest of the first part.
            byte[] own = new byte[32];
            Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestFinal(sid, own, lengthOnly: false, out _));
            Assert.Equal(SHA256.HashData(part1), own);
        });
    }

    public static TheoryData<string> OperationStateMisuses =>
    [
        "save with no operation", "restore random bytes", "restore a truncated state",
        "restore with an encryption key", "restore with an authentication key",
    ];

    // The refusals §5.6.6 and §5.6.7 name, for a SHA-256 digest's state saved after one part:
    // C_GetOperationState with no operation active answers CKR_OPERATION_NOT_INITIALIZED; C_SetOperationState of
    // the state cut by its last byte answers CKR_SAVED_STATE_INVALID; and restoring it with an encryption or
    // authentication key, which a digest does not use, answers CKR_KEY_NOT_NEEDED (§5.1.6). Random bytes of the
    // saved state's length answer CKR_SAVED_STATE_INVALID or CKR_OK: §5.6.7 asks for the refusal only of a state
    // the module "can determine is not valid", and a state with no integrity check of its own can be any bytes of
    // that length; a module that takes them ends the digest they restored with C_DigestFinal. Both functions are
    // optional: a module without them answers CKR_FUNCTION_NOT_SUPPORTED, and the rows that need a saved state skip
    // where the module cannot save one (CKR_STATE_UNSAVEABLE), as DigestState_SavedAndRestored records per backend;
    // there the random bytes are 64, and refused. Whether a refused restore leaves the session's operation as it
    // was is not stated, so only the code is asserted. The state is restored into the session that saved it.
    internal static void Assert_OperationState_Misuse_IsRefused(IPkcs11Backend backend, string misuse)
    {
        backend.RequireMechanism(CKM.CKM_SHA256);
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        WithSession(backend, session =>
        {
            var sid = (NativeCULong)session.SessionId;
            if (misuse == "save with no operation")
            {
                CKR none = lowLevel.C_GetOperationState(sid, default, lengthOnly: true, out _);
                Assert.True(none is CKR.CKR_OPERATION_NOT_INITIALIZED or CKR.CKR_FUNCTION_NOT_SUPPORTED,
                    $"C_GetOperationState with no operation active returned {none}.");
                return;
            }

            using (var scope = new MechanismParameterScope())
            {
                CK_MECHANISM mech = new Mechanism(CKM.CKM_SHA256).Marshal(scope, out _);
                Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestInit(sid, in mech));
            }
            Assert.Equal(CKR.CKR_OK, lowLevel.C_DigestUpdate(sid, Message));
            CKR rv = lowLevel.C_GetOperationState(sid, default, lengthOnly: true, out NativeCULong length);
            if (misuse == "restore random bytes" && rv is CKR.CKR_FUNCTION_NOT_SUPPORTED or CKR.CKR_STATE_UNSAVEABLE)
            {
                // No state to take the length of: 64 random bytes, refused as invalid by a module that has the
                // function, or as not supported by one that has neither.
                CKR random = lowLevel.C_SetOperationState(sid, RandomNumberGenerator.GetBytes(64), default, default);
                Assert.True(random is CKR.CKR_SAVED_STATE_INVALID or CKR.CKR_FUNCTION_NOT_SUPPORTED,
                    $"C_SetOperationState of 64 random bytes returned {random} (C_GetOperationState returned {rv}).");
                return;
            }
            if (rv is CKR.CKR_FUNCTION_NOT_SUPPORTED or CKR.CKR_STATE_UNSAVEABLE)
                Assert.Skip($"The module does not save a digest's state ({rv}).");
            Assert.Equal(CKR.CKR_OK, rv);
            byte[] state = new byte[(int)(ulong)length];
            Assert.Equal(CKR.CKR_OK, lowLevel.C_GetOperationState(sid, state, lengthOnly: false, out length));
            state = state[..(int)(ulong)length];

            ObjectHandle aes = TestKeys.CreateAes256Key(session, RandomNumberGenerator.GetBytes(32));
            ObjectHandle mac = TestKeys.CreateGenericSecretKey(session, RandomNumberGenerator.GetBytes(32));
            try
            {
                (CKR expected, CKR restored) = misuse switch
                {
                    "restore random bytes" => (CKR.CKR_SAVED_STATE_INVALID,
                        lowLevel.C_SetOperationState(sid, RandomNumberGenerator.GetBytes(state.Length), default, default)),
                    "restore a truncated state" => (CKR.CKR_SAVED_STATE_INVALID,
                        lowLevel.C_SetOperationState(sid, state.AsSpan(0, state.Length - 1), default, default)),
                    "restore with an encryption key" => (CKR.CKR_KEY_NOT_NEEDED,
                        lowLevel.C_SetOperationState(sid, state, (NativeCULong)aes.ObjectId, default)),
                    "restore with an authentication key" => (CKR.CKR_KEY_NOT_NEEDED,
                        lowLevel.C_SetOperationState(sid, state, default, (NativeCULong)mac.ObjectId)),
                    _ => throw new ArgumentOutOfRangeException(nameof(misuse), misuse, null),
                };
                if (misuse == "restore random bytes" && restored == CKR.CKR_OK)
                {
                    // Whatever digest the bytes restored is ended; its value means nothing.
                    _ = lowLevel.C_DigestFinal(sid, new byte[64], lengthOnly: false, out _);
                    return;
                }
                Assert.True(restored == expected, $"C_SetOperationState ({misuse}) was expected to return {expected} but returned {restored}.");
            }
            finally { session.DestroyObject(mac); session.DestroyObject(aes); }
        });
    }

    // A saved signing state belongs to its key: restored with another key as hAuthenticationKey, it is refused with
    // CKR_KEY_CHANGED (PKCS#11 v3.2 §5.6.7, and §5.1.6: "the key supplied ... is not the same key that was being used
    // in the original saved session"); restored with its own key, it ends the signature it saved, and that signature
    // verifies over both parts. An ECDSA-with-SHA-256 signature over P-256, saved after its first part, in the session
    // that saved it. A module that does not save a signing state (CKR_STATE_UNSAVEABLE, or CKR_FUNCTION_NOT_SUPPORTED
    // without C_GetOperationState) skips. continuesARestoredSignature false records a module that takes the restore but
    // then fails the signature it restored: only the refusal and the restore are asserted.
    internal static void Assert_SignState_RestoredWithAnotherKey_IsKeyChanged(IPkcs11Backend backend, bool continuesARestoredSignature = true)
    {
        backend.RequireMechanisms(CKM.CKM_ECDSA_SHA256, CKM.CKM_EC_KEY_PAIR_GEN);
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        WithSession(backend, session =>
        {
            var sid = (NativeCULong)session.SessionId;
            var (pub, priv) = TestKeys.GenerateEcP256KeyPair(session);
            var (otherPub, otherPriv) = TestKeys.GenerateEcP256KeyPair(session);
            byte[] signature = new byte[256];
            try
            {
                using var scope = new MechanismParameterScope();
                CK_MECHANISM mech = new Mechanism(CKM.CKM_ECDSA_SHA256).Marshal(scope, out _);
                Assert.Equal(CKR.CKR_OK, lowLevel.C_SignInit(sid, in mech, (NativeCULong)priv.ObjectId));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_SignUpdate(sid, Message.AsSpan(0, 10)));
                CKR rv = lowLevel.C_GetOperationState(sid, default, lengthOnly: true, out NativeCULong length);
                if (rv is CKR.CKR_FUNCTION_NOT_SUPPORTED or CKR.CKR_STATE_UNSAVEABLE)
                {
                    _ = lowLevel.C_SignFinal(sid, signature, lengthOnly: false, out _); // ends the operation
                    Assert.Skip($"The module does not save a signing state ({rv}).");
                }
                Assert.Equal(CKR.CKR_OK, rv);
                byte[] state = new byte[(int)(ulong)length];
                Assert.Equal(CKR.CKR_OK, lowLevel.C_GetOperationState(sid, state, lengthOnly: false, out length));
                state = state[..(int)(ulong)length];

                CKR other = lowLevel.C_SetOperationState(sid, state, default, (NativeCULong)otherPriv.ObjectId);
                Assert.True(other == CKR.CKR_KEY_CHANGED,
                    $"C_SetOperationState of a signing state with another signing key returned {other}.");

                Assert.Equal(CKR.CKR_OK, lowLevel.C_SetOperationState(sid, state, default, (NativeCULong)priv.ObjectId));
                if (!continuesARestoredSignature)
                {
                    _ = lowLevel.C_SignFinal(sid, signature, lengthOnly: false, out _); // ends the operation, if anything is left of it
                    return;
                }
                Assert.Equal(CKR.CKR_OK, lowLevel.C_SignUpdate(sid, Message.AsSpan(10)));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_SignFinal(sid, signature, lengthOnly: false, out NativeCULong signatureLength));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_VerifyInit(sid, in mech, (NativeCULong)pub.ObjectId));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_Verify(sid, Message, signature.AsSpan(0, (int)(ulong)signatureLength)));
            }
            finally
            {
                foreach (ObjectHandle key in new[] { otherPriv, otherPub, priv, pub })
                    session.DestroyObject(key);
            }
        });
    }
}
