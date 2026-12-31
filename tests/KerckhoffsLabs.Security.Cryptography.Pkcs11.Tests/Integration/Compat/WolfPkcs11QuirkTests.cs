using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Sessions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per gate on <see cref="WolfPkcs11BackendFixture"/>: each reproduces a known wolfPKCS11 bug
/// directly and asserts that it is still there. When a submodule bump brings the upstream fix, the
/// matching test fails, telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("WolfPkcs11")]
public sealed class WolfPkcs11QuirkTests(WolfPkcs11BackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void DerivedKeySensitivity_QuirkStillPresent()
    {
        using var session = _backend.OpenSession();
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        Exception? ex = null;
        PropertyTestSupport.WithEcKey(_backend, session, "P-256", derive: true, aliceKey =>
            PropertyTestSupport.WithEcKey(_backend, session, "P-256", derive: true, bobKey =>
            {
                using var alice = new ECDiffieHellmanPkcs11(aliceKey);
                using var bob = new ECDiffieHellmanPkcs11(bobKey);
                ex = Record.Exception(() => alice.DeriveRawSecretAgreement(bob.PublicKey));
            }));

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_ATTRIBUTE_SENSITIVE },
            "The raw ECDH secret derived from a sensitive key with a CKA_SENSITIVE=false template is now readable " +
            $"(got {ex?.GetType().Name ?? "no exception"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11DerivedKeysTakeTheTemplatesSensitivity to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void EmptyOaepMessage_QuirkStillPresent()
    {
        Exception? ex = null;
        PropertyTestSupport.WithRsa(_backend, rsa => ex = Record.Exception(() => rsa.Encrypt([], RSAEncryptionPadding.OaepSHA256)));

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_FUNCTION_FAILED },
            "RSA-OAEP encryption of an empty message no longer gives CKR_FUNCTION_FAILED " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11AcceptsEmptyOaepMessage to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void MalformedSignature_QuirkStillPresent()
    {
        byte[] data = Encoding.UTF8.GetBytes("malformed signature");
        var failures = new List<string>();

        // RSA PKCS#1 v1.5, its last bit flipped.
        PropertyTestSupport.WithRsa(_backend, rsa =>
        {
            byte[] signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            signature[^1] ^= 0x01;
            failures.Add(Code(() => rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), "RSA PKCS#1 v1.5"));
        });

        // ECDSA P-521, r with its top bit set: above the 521-bit order.
        using (var session = _backend.OpenSession())
        {
            PropertyTestSupport.WithEcKey(_backend, session, "P-521", derive: false, key =>
            {
                using var ecdsa = new ECDsaPkcs11(key);
                byte[] signature = ecdsa.SignData(data, HashAlgorithmName.SHA512, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                signature[0] |= 0x80;
                failures.Add(Code(() => ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA512, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), "ECDSA P-521"));
            });
        }

        // ML-DSA-44, its last hint count past omega (80), which FIPS 204's HintBitUnpack rejects.
        PropertyTestSupport.WithPqcKey(_backend, CKK.CKK_ML_DSA, CKM.CKM_ML_DSA_KEY_PAIR_GEN, (ulong)CkpMlDsa.CKP_ML_DSA_44, (_, key) =>
        {
            using var mldsa = new MLDsaPkcs11(key);
            byte[] signature = mldsa.SignData(data);
            signature[^1] = 0xFF;
            failures.Add(Code(() => mldsa.VerifyData(data, signature), "ML-DSA-44"));
        });

        Assert.True(failures.TrueForAll(f => f.EndsWith(": CKR_FUNCTION_FAILED", StringComparison.Ordinal)),
            $"A malformed signature no longer gives CKR_FUNCTION_FAILED everywhere ({string.Join("; ", failures)}): " +
            "set WolfPkcs11BackendFixture.WolfPkcs11RejectsMalformedSignatures to true and delete this test, or split the " +
            "flag if only some are fixed.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void WrongLengthRsaSignature_QuirkStillPresent()
    {
        Exception? ex = null;
        PropertyTestSupport.WithRsa(_backend, rsa =>
        {
            byte[] data = Encoding.UTF8.GetBytes("wrong length");
            byte[] signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            ex = Record.Exception(() => rsa.VerifyData(data, signature[..^1], HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        });

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_FUNCTION_FAILED },
            "C_Verify of an RSA signature one byte short no longer gives CKR_FUNCTION_FAILED " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RejectsWrongLengthRsaSignatures to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void WrapTemplate_QuirkStillPresent()
    {
        using var session = _backend.OpenSession();

        var ex = Record.Exception(() => session.GenerateAesKeyEncryptionKey().Dispose());

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_ATTRIBUTE_VALUE_INVALID },
            "C_GenerateKey with CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE no longer gives CKR_ATTRIBUTE_VALUE_INVALID " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11AcceptsWrapTemplates to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void EcPrivateKeyUnwrap_StillMissing()
    {
        using var session = _backend.OpenSession();
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        byte[] rawKek = RandomNumberGenerator.GetBytes(32);
        ObjectHandle kekHandle = TestKeys.ImportAesWrappingKey(session.Core, rawKek);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var aes = Aes.Create();
        aes.Key = rawKek;
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] wrapped = aes.EncryptCbc(ec.ExportPkcs8PrivateKey(), iv, PaddingMode.PKCS7);
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);

#pragma warning disable KLPKCS11009 // CBC-PAD is the private-key wrap every backend offers.
        var ex = Record.Exception(() => session.Core.UnwrapKey(new Mechanism(CKM.CKM_AES_CBC_PAD, iv), kekHandle, wrapped, [cls, type, token, sign]));
#pragma warning restore KLPKCS11009
        session.Core.DestroyObject(kekHandle);

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_KEY_NOT_WRAPPABLE },
            "C_UnwrapKey of an EC private key no longer gives CKR_KEY_NOT_WRAPPABLE " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11UnwrapsEcPrivateKeys to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void SessionObjectVisibility_QuirkStillPresent()
    {
        using var other = TestKeys.OpenLoggedInSession(_backend);
        using var creator = _backend.Library.GetSlotList().First(s => s.SlotId.Value == (ulong)_backend.SlotId).OpenSessionCore();
        string label = $"kl-visibility-{Guid.NewGuid():N}";
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        creator.CreateObject([attrClass, attrToken, attrLabel]);

        int seen = other.FindAllObjects([attrClass, attrLabel]).Count;
        TestKeys.LogoutIfRequired(_backend, other);

        Assert.True(seen == 0,
            "Another session of the application now sees a session object: set " +
            "WolfPkcs11BackendFixture.WolfPkcs11SharesSessionObjectsAcrossSessions to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void MultipartSignAndEcb_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        var sid = (NativeCULong)session.SessionId;
        var (pub, priv) = TestKeys.GenerateEcP256KeyPair(session);
        ObjectHandle aes = TestKeys.CreateAes256Key(session, RandomNumberGenerator.GetBytes(32));
        var failures = new List<string>();
        try
        {
            using var scope = new MechanismParameterScope();
            CK_MECHANISM ecdsa = new Mechanism(CKM.CKM_ECDSA_SHA256).Marshal(scope, out _);
            CKR init = lowLevel.C_SignInit(sid, in ecdsa, (NativeCULong)priv.ObjectId);
            failures.Add($"ECDSA-SHA256 C_SignUpdate: {(init == CKR.CKR_OK ? lowLevel.C_SignUpdate(sid, new byte[32]) : init)}");
            if (init == CKR.CKR_OK) lowLevel.C_Sign(sid, new byte[32], new byte[132], lengthOnly: false, out _);
#pragma warning disable KLPKCS11009 // ECB is the mechanism whose multi-part support is checked; raw low-level calls, no policy.
            CK_MECHANISM ecb = new Mechanism(CKM.CKM_AES_ECB).Marshal(scope, out _);
#pragma warning restore KLPKCS11009
            init = lowLevel.C_EncryptInit(sid, in ecb, (NativeCULong)aes.ObjectId);
            failures.Add($"AES-ECB C_EncryptUpdate: {(init == CKR.CKR_OK ? lowLevel.C_EncryptUpdate(sid, new byte[16], new byte[16], lengthOnly: false, out _) : init)}");
        }
        finally
        {
            session.DestroyObject(aes);
            session.DestroyObject(priv);
            session.DestroyObject(pub);
            TestKeys.LogoutIfRequired(_backend, session);
        }

        Assert.True(failures.TrueForAll(f => f.EndsWith(": CKR_MECHANISM_INVALID", StringComparison.Ordinal)),
            $"A multi-part hash-and-sign or AES-ECB operation no longer gives CKR_MECHANISM_INVALID ({string.Join("; ", failures)}): " +
            "set WolfPkcs11BackendFixture.WolfPkcs11DoesMultipartSignAndEcb to true and delete this test, or split the flag " +
            "if only some are fixed.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void ShortBufferLength_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, $"kl-short-buffer-{Guid.NewGuid():N}");
        ObjectHandle data = session.CreateObject([attrClass, attrToken, attrLabel]);
        IntPtr buffer = System.Runtime.InteropServices.Marshal.AllocHGlobal(64);
        CKR rv;
        ulong length;
        try
        {
            CK_ATTRIBUTE[] template = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_LABEL, value = buffer, valueLen = (NativeCULong)1UL }];
            rv = _backend.Library.LowLevelLibrary!.C_GetAttributeValue((NativeCULong)session.SessionId, (NativeCULong)data.ObjectId, template);
            length = (ulong)template[0].valueLen;
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer);
            session.DestroyObject(data);
            TestKeys.LogoutIfRequired(_backend, session);
        }

        Assert.True(rv == CKR.CKR_BUFFER_TOO_SMALL && length == 1,
            $"C_GetAttributeValue into a 1-byte buffer now gives {rv} with ulValueLen {length}: set " +
            "WolfPkcs11BackendFixture.WolfPkcs11MarksAShortBufferUnavailable to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void PrivateKeyOfASecretKeyType_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        Exception? ex;
        try { ex = Record.Exception(() => session.DestroyObject(session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrValue]))); }
        finally { TestKeys.LogoutIfRequired(_backend, session); }

        Assert.True(ex is null,
            "C_CreateObject of a CKO_PRIVATE_KEY of type CKK_AES is now refused " +
            $"({(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAPrivateKeyOfASecretKeyType to true and delete this test.");
    }

    private static string Code(Func<bool> verify, string what)
    {
        Exception? ex = Record.Exception(() => verify());
        return $"{what}: {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "returned"}";
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void MinimumRsaKeySize_QuirkStillPresent()
    {
        using var session = _backend.OpenSession();
        Pkcs11Slot slot = _backend.Library.GetSlotList().First(s => s.SlotId.Value == (ulong)_backend.SlotId);
        ulong minimum = slot.GetMechanismInfo(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN).MinKeySize;
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var pubTpl = ObjectTemplate.ForPublicKey(CKK.CKK_RSA)
            .Verify().ModulusBits((int)minimum).PublicExponent([0x01, 0x00, 0x01]).OnToken(false).Build();
        using var privTpl = ObjectTemplate.ForPrivateKey(CKK.CKK_RSA).Sign().OnToken(false).Build();

        var ex = Record.Exception(() => session.GenerateKeyPair(new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN), pubTpl, privTpl).Dispose());

        Assert.True(minimum < 2048 && ex is Pkcs11Exception { ReturnValue: CKR.CKR_FUNCTION_FAILED },
            $"CKM_RSA_PKCS_KEY_PAIR_GEN now generates the {minimum}-bit minimum it advertises, or advertises 2048 or more " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11GeneratesItsMinimumRsaKeySize to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void VerifyRecoverUnderASign_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        var sid = (NativeCULong)session.SessionId;
        var (pub, priv) = TestKeys.GenerateEcP256KeyPair(session);
        CKR rv;
        try
        {
            using (var scope = new MechanismParameterScope())
            {
                CK_MECHANISM mech = new Mechanism(CKM.CKM_ECDSA).Marshal(scope, out _);
                Assert.Equal(CKR.CKR_OK, lowLevel.C_SignInit(sid, in mech, (NativeCULong)priv.ObjectId));
            }
            rv = lowLevel.C_VerifyRecover(sid, new byte[64], new byte[64], lengthOnly: false, out _);
            lowLevel.C_SessionCancel(sid, (NativeCULong)CKF.CKF_SIGN);
        }
        finally
        {
            session.DestroyObject(priv);
            session.DestroyObject(pub);
            TestKeys.LogoutIfRequired(_backend, session);
        }

        Assert.True(rv == CKR.CKR_MECHANISM_INVALID,
            $"C_VerifyRecover with an ECDSA C_SignInit active and no C_VerifyRecoverInit no longer answers CKR_MECHANISM_INVALID (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11ReportsAVerifyRecoverNeverStarted to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void CbcPadDecryptShortBuffer_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        var sid = (NativeCULong)session.SessionId;
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
        CKR rv;
        NativeCULong reported;
        try
        {
            using var aes = Aes.Create();
            aes.Key = rawKey;
            byte[] ciphertext = aes.EncryptCbc(new byte[43], iv, PaddingMode.PKCS7);
            using (var scope = new MechanismParameterScope())
            {
#pragma warning disable KLPKCS11009 // CKM_AES_CBC_PAD through the raw dispatch.
                CK_MECHANISM mech = new Mechanism(CKM.CKM_AES_CBC_PAD, iv).Marshal(scope, out _);
#pragma warning restore KLPKCS11009
                Assert.Equal(CKR.CKR_OK, lowLevel.C_DecryptInit(sid, in mech, (NativeCULong)key.ObjectId));
            }
            rv = lowLevel.C_Decrypt(sid, ciphertext, new byte[1], lengthOnly: false, out reported);
            lowLevel.C_SessionCancel(sid, (NativeCULong)CKF.CKF_DECRYPT);
        }
        finally
        {
            session.DestroyObject(key);
            TestKeys.LogoutIfRequired(_backend, session);
        }

        Assert.True(rv == CKR.CKR_BUFFER_TOO_SMALL && (ulong)reported == 32,
            $"C_Decrypt(CKM_AES_CBC_PAD) of 48 bytes into a 1-byte buffer now gives {rv} with {reported} bytes: set " +
            "WolfPkcs11BackendFixture.WolfPkcs11ReportsTheWholeCbcPadPlaintextLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void KeyWrapBlobOfAPartialSemiblock_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, RandomNumberGenerator.GetBytes(32));
        ObjectHandle target = TestKeys.ImportExtractableAesKey(session, RandomNumberGenerator.GetBytes(32));
        Exception? ex;
        try
        {
            var kw = new Mechanism(CKM.CKM_AES_KEY_WRAP);
            byte[] blob = session.WrapKey(kw, kek, target);
            using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var enc = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            ex = Record.Exception(() => session.DestroyObject(session.UnwrapKey(kw, kek, blob[..20], [c, t, tok, enc])));
        }
        finally
        {
            session.DestroyObject(target);
            session.DestroyObject(kek);
            TestKeys.LogoutIfRequired(_backend, session);
        }

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_WRAPPED_KEY_INVALID },
            $"C_UnwrapKey(CKM_AES_KEY_WRAP) of a 20-byte blob no longer answers CKR_WRAPPED_KEY_INVALID (got {ex?.Message ?? "no error"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAKeyWrapBlobByItsLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void OverlongRawRsaVerify_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        var sid = (NativeCULong)session.SessionId;
        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var onToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var bits = new ObjectAttribute(CKA.CKA_MODULUS_BITS, 2048UL);
        using var exponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, (byte[])[0x01, 0x00, 0x01]);
        session.GenerateKeyPair(new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN), [pubClass, keyType, onToken, verify, bits, exponent],
            [privClass, keyType, onToken, sign], out ObjectHandle pub, out ObjectHandle priv);
        CKR rv, again;
        try
        {
            byte[] m = RandomNumberGenerator.GetBytes(256);
            m[0] = 0x01;
            byte[] signature = new byte[256];
            using var scope = new MechanismParameterScope();
#pragma warning disable KLPKCS11008, KLPKCS11009 // CKM_RSA_X_509 through the raw dispatch.
            CK_MECHANISM mech = new Mechanism(CKM.CKM_RSA_X_509).Marshal(scope, out _);
#pragma warning restore KLPKCS11008, KLPKCS11009
            Assert.Equal(CKR.CKR_OK, lowLevel.C_SignInit(sid, in mech, (NativeCULong)priv.ObjectId));
            Assert.Equal(CKR.CKR_OK, lowLevel.C_Sign(sid, m, signature, lengthOnly: false, out _));
            Assert.Equal(CKR.CKR_OK, lowLevel.C_VerifyInit(sid, in mech, (NativeCULong)pub.ObjectId));
            rv = lowLevel.C_Verify(sid, [.. m, 0x00], signature);
            Assert.Equal(CKR.CKR_OK, lowLevel.C_VerifyInit(sid, in mech, (NativeCULong)pub.ObjectId));
            again = lowLevel.C_Verify(sid, m, signature);
        }
        finally
        {
            session.DestroyObject(priv);
            session.DestroyObject(pub);
            TestKeys.LogoutIfRequired(_backend, session);
        }

        Assert.Equal(CKR.CKR_OK, again);
        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_Verify(CKM_RSA_X_509) of 257 bytes under a 2048-bit key no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesOverlongRawRsaDataByItsLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void MalformedEcdhPeer_QuirkStillPresent()
    {
        var (rv, _) = Mechanisms.AlgorithmConformanceTestCases.DeriveEcdhWithFault(_backend, "a DER length that lies");

        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_DeriveKey(CKM_ECDH1_DERIVE) with a DER peer value whose length lies no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAMalformedEcdhPeerAsInvalid to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void HkdfOutputAboveTheRfcLimit_QuirkStillPresent()
    {
        var (rv, _) = Derive.HkdfTestCases.DeriveHkdfWithFault(_backend, "CKA_VALUE_LEN 255 x 32 + 1");

        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_DeriveKey(CKM_HKDF_DERIVE) past RFC 5869's limit no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAnHkdfOutputAboveTheRfcLimit to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void RsaExponentAbove64Bits_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        CKR rv;
        try
        {
            rv = Keys.GenerateRsaKeyPairTestCases.GenerateRawRsa(_backend, session, 2048, [0x01, 0, 0, 0, 0, 0, 0x01, 0x00, 0x01], out ObjectHandle pub, out ObjectHandle priv);
            if (rv == CKR.CKR_OK)
            {
                session.DestroyObject(priv);
                session.DestroyObject(pub);
            }
        }
        finally { TestKeys.LogoutIfRequired(_backend, session); }

        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN) with CKA_PUBLIC_EXPONENT 2^64 + 65537 no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAnRsaExponentAsInconsistent to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void GenericSecretPastItsMaximum_QuirkStillPresent()
    {
        var (rv, _) = Mechanisms.MechanismParameterTestCases.GenerateGenericSecret(_backend, 513);

        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN) of 513 bytes (ulMaxKeySize 4096 bits) no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAGenericSecretLengthAsInvalid to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void CheckValueInTheTemplate_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CheckValue_IdentifiesTheValue(_backend));
        Assert.True(failure is Pkcs11Exception { ReturnValue: CKR.CKR_ATTRIBUTE_VALUE_INVALID },
            $"A secret key's template with its right CKA_CHECK_VALUE is no longer refused ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11TakesACheckValueInTheTemplate to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void ShortEncryptData_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => MechanismCoverageTestCases.Assert_AesEncryptData_OfDataShorterThanTheKey_IsDataLenRange(_backend, CKM.CKM_AES_CBC_ENCRYPT_DATA));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_ATTRIBUTE_VALUE_INVALID", StringComparison.Ordinal),
            $"C_DeriveKey(CKM_AES_CBC_ENCRYPT_DATA) of data shorter than the key no longer answers CKR_ATTRIBUTE_VALUE_INVALID ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesShortEncryptDataAsDataLenRange to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void PublicKeyMadeWithoutALogin_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SessionConformanceTestCases.Assert_PublicTokenObjects_WithoutALogin_AreMadeAndKept(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("The collection was empty", StringComparison.Ordinal),
            $"The user's session no longer loses a public key made with nobody logged in ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11KeepsPublicKeysMadeWithoutALogin to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void OverlongRawRsaSign_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_RsaX509_Sign_OfDataLongerThanTheModulus_IsDataLenRange(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"An over-long raw RSA C_Sign no longer answers CKR_FUNCTION_FAILED ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesOverlongRawRsaSignDataByItsLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void WeakHashMlDsaPrehash_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_HashMlDsa_WeakerPrehash_IsTakenOrRefusedAsAParameter(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("refused with CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"HashML-DSA over SHA-256 under ML-DSA-65 is no longer refused with CKR_FUNCTION_FAILED ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAWeakHashMlDsaPrehashAsAParameter to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void UnalignedDigestState_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_DigestState_SavedAndRestored_FinishesTheDigest(_backend, stateOffset: 0));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("Collections differ", StringComparison.Ordinal),
            $"A SHA-256 state saved into a 16-byte aligned buffer now restores to the right digest ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11SavesADigestStateIntoAnyBuffer to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void SaltKeyWithDeriveFalse_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, "HKDF_DERIVE, hSaltKey"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("made a key", StringComparison.Ordinal),
            $"wolfPKCS11 no longer salts HKDF with a key whose CKA_DERIVE is FALSE ({failure?.Message ?? "the case passes"}): make " +
            "WolfPkcs11BackendFixture.WolfPkcs11ChecksTheSaltKeysDerive true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void WrapWithTrustedCleared_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("No exception was thrown", StringComparison.Ordinal),
            $"wolfPKCS11 no longer clears CKA_WRAP_WITH_TRUSTED ({failure?.Message ?? "the case passes"}): make " +
            "WolfPkcs11BackendFixture.WolfPkcs11KeepsWrapWithTrustedSet true and delete this test.");
    }

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [InlineData("C_WrapKey wrapped key")]
    [InlineData("C_DeriveKey base key")]
    [InlineData("C_EncapsulateKey public key")]
    [InlineData("C_DecapsulateKey private key")]
    public void DestroyedKeyRole_QuirkStillPresent(string role)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, role));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as the {role} now gets the spec's code ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11NamesADestroyedKeysRole to true and delete this test.");
    }

    // wolfPKCS11 refuses a bad CKM_RSA_PKCS block and a 15-byte AES value with different codes.
    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void RsaPkcs1UnwrapOracle_QuirkStillPresent()
    {
        var answers = AlgorithmConformanceTestCases.RsaPkcs1UnwrapAnswers(_backend, out _);
        string seen = string.Join("; ", answers.Select(a => $"{a.Key}: {a.Value}"));
        Assert.True(answers["a 15-byte key"] == "CKR_FUNCTION_FAILED" && answers.Where(a => a.Key != "a 15-byte key").All(a => a.Value == "CKR_WRAPPED_KEY_INVALID"),
            "C_UnwrapKey(CKM_RSA_PKCS) no longer answers a bad block CKR_WRAPPED_KEY_INVALID and a well-formed block around a 15-byte value " +
            $"CKR_FUNCTION_FAILED ({seen}): set WolfPkcs11BackendFixture.WolfPkcs11UnwrapsEveryRsaPkcs1FaultAlike to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void CmacOfAnotherLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SignatureLengthTestCases.Assert_Mac_OfAnotherLength_IsRefusedByTheToken(_backend, "AES-CMAC"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"wolfPKCS11 no longer refuses a CKM_AES_CMAC MAC of another length with CKR_FUNCTION_FAILED ({failure?.Message ?? "the case passes"}): make " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesACmacOfAnotherLengthByLength true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void HmacAsTheHkdfPrf_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_HKDF_DERIVE);
        var (rv, valueLen) = Derive.HkdfTestCases.DeriveHkdfWithFault(_backend, "prfHashMechanism CKM_SHA256_HMAC");

        Assert.True(rv == CKR.CKR_OK && valueLen == 42,
            $"C_DeriveKey(CKM_HKDF_DERIVE) with prfHashMechanism CKM_SHA256_HMAC no longer makes a key (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAnHmacAsTheHkdfPrf to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void DhPeerOutOfRange_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_DH_PKCS_DERIVE);
        var (rv, _) = Derive.DhDeriveTestCases.DeriveDhWithPeer(_backend, "p − 1");

        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with the peer value p − 1 no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAnOutOfRangeDhPeerAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [InlineData("C_GenerateKey(CKM_AES_KEY_GEN) CK_ULONG_MAX")]
    [InlineData("C_GenerateKey(CKM_AES_KEY_GEN) CK_ULONG_MAX / 8 + 1")]
    public void HugeAesKeyLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"An AES CKA_VALUE_LEN near CK_ULONG_MAX no longer gets CKR_FUNCTION_FAILED ({row}: {failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAKeySizeOutOfRangeAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [InlineData("RSA ulMinKeySize - 8")]
    public void KeySizeOutOfRange_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_KeyGeneration_OutsideTheAdvertisedRange_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"An RSA modulus below the minimum no longer gets CKR_FUNCTION_FAILED ({row}: {failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAKeySizeOutOfRangeAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [InlineData("CKK_AES with CKA_VALUE_LEN 32")]
    public void UnwrapAsAnotherLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 16-byte AES key no longer unwraps for a CKA_VALUE_LEN of 32 ({row}: {failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11ChecksAnUnwrappedKeysLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void WrongWidthValue_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            ObjectConformanceTestCases.Assert_MalformedAttribute_IsRefusedHarmlessly(_backend, "C_SetAttributeValue with a 4-byte CKA_SIGN"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_BUFFER_TOO_SMALL", StringComparison.Ordinal),
            $"C_SetAttributeValue of a 4-byte CKA_SIGN no longer answers CKR_BUFFER_TOO_SMALL ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAWrongWidthValueAsInvalid to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void CbcPadUpdateInOneBuffer_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationContractTestCases.Assert_Update_InOneBuffer_MatchesBcl(_backend, CKM.CKM_AES_CBC_PAD));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("in one buffer per part differ", StringComparison.Ordinal),
            $"A CKM_AES_CBC_PAD C_EncryptUpdate into its own input buffer no longer writes a wrong ciphertext ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11EncryptsACbcPadPartInPlace to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void ObjectMadeByAnotherProcess_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => Lifecycle.SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("is not found here", StringComparison.Ordinal),
            $"A token object another process makes is now found here ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11SeesAnotherProcessesTokenObjects to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void EcPublicKeyValue_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_PublicKey_HasCkaValueOnlyWhereItsTypeDefinesIt(_backend, "EC"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_ATTRIBUTE_SENSITIVE", StringComparison.Ordinal),
            $"wolfPKCS11 no longer answers an EC public key's CKA_VALUE with CKR_ATTRIBUTE_SENSITIVE ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11AnswersAnUndefinedCkaValueAsTypeInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [InlineData("a ciphertext 1 byte short")]
    [InlineData("a ciphertext 1 byte long")]
    public void MlKemCiphertextLength_QuirkStillPresent(string malformed)
    {
        Exception? failure = Record.Exception(() => EncapsulateKeyTestCases.Assert_MlKem_MalformedInput_IsRefused(_backend, malformed));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"wolfPKCS11 no longer answers {malformed} with CKR_FUNCTION_FAILED ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11RefusesAWrongLengthMlKemCiphertextAsLenRange to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void EncapsulatedKeyHistory_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => EncapsulateKeyTestCases.Assert_EncapsulatedKeys_HaveNoProtectedHistory(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKA_ALWAYS_SENSITIVE", StringComparison.Ordinal),
            $"wolfPKCS11 no longer reports an encapsulated key as CKA_ALWAYS_SENSITIVE ({failure?.Message ?? "the case passes"}): set " +
            "WolfPkcs11BackendFixture.WolfPkcs11GivesAnEncapsulatedKeyNoHistory to true and delete this test.");
    }
}
