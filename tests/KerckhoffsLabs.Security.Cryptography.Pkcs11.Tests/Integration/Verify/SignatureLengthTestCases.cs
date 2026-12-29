using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;

/// <summary>
/// A signature or MAC of the wrong length is an invalid signature: verify returns <see langword="false"/>, as the
/// BCL does, never throws, and the session stays usable.
/// </summary>
/// <remarks>
/// Backends disagree on how they report it. SoftHSM2 (<c>AsymVerify</c>/<c>MacVerify</c>) and Kryoptic
/// (<c>fns/signing.rs</c>) answer CKR_SIGNATURE_LEN_RANGE, which the spec defines as "invalid purely on the
/// basis of its length". NSS since 3.126 (68af90f46, Bug 2054695) compares only <c>min(macLen, sigLen)</c>
/// bytes of a non-general HMAC and leaves the length check to the caller, so on its own it accepts a
/// truncated or even empty MAC as valid. NSS 3.51 answers an ECDSA signature of the wrong length with
/// CKR_DATA_LEN_RANGE and a short HMAC with CKR_DEVICE_ERROR. Each case therefore covers a truncated, an over-long and an empty
/// value, then a valid one on the same session.
/// </remarks>
internal static class SignatureLengthTestCases
{
    private static readonly byte[] Data = Encoding.ASCII.GetBytes("signature length");

    private static IEnumerable<byte[]> WrongLengths(byte[] valid) =>
    [
        valid[..(valid.Length / 2)],
        valid[..^1],
        [.. valid, 0x00],
        [],
    ];

    private static void DestroyByLabel(Pkcs11Session session, string label)
    {
        using var filter = ObjectTemplate.Empty().Label(label).Build();
        foreach (var k in session.FindKeys(filter))
        {
            k.Destroy();
            k.Dispose();
        }
    }

    internal static void Assert_EcDsa_WrongLengthSignature_ReturnsFalse(IPkcs11Backend backend)
    {
        if (!backend.Supports(CKM.CKM_EC_KEY_PAIR_GEN) || !backend.Supports(CKM.CKM_ECDSA))
            Assert.Skip("Backend does not advertise CKM_EC_KEY_PAIR_GEN + CKM_ECDSA.");

        using var session = backend.OpenSession();
        string label = $"siglen-ec-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);
        using var pubTpl = ObjectTemplate.ForPublicKey(CKK.CKK_EC).Label(label).Id(id).Verify().EcParams(TestKeys.EcP256Oid).Build();
        using var privTpl = ObjectTemplate.ForPrivateKey(CKK.CKK_EC).Label(label).Id(id).Sign().Build();
        using var key = session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), pubTpl, privTpl);
        try
        {
            using var ec = new ECDsaPkcs11(key);
            byte[] signature = ec.SignData(Data, HashAlgorithmName.SHA256);
            byte[] hash = SHA256.HashData(Data);

            foreach (byte[] wrong in WrongLengths(signature))
            {
                Assert.False(ec.VerifyData(Data, wrong, HashAlgorithmName.SHA256), $"VerifyData accepted a {wrong.Length}-byte signature.");
                Assert.False(ec.VerifyHash(hash, wrong), $"VerifyHash accepted a {wrong.Length}-byte signature.");
            }

            Assert.True(ec.VerifyData(Data, signature, HashAlgorithmName.SHA256));
        }
        finally
        {
            try { key.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }

    internal static void Assert_Rsa_WrongLengthSignature_ReturnsFalse(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_SHA256_RSA_PKCS_PSS);
        using var session = backend.OpenSession();
        string label = $"siglen-rsa-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);
        using var pubTpl = ObjectTemplate.ForPublicKey(CKK.CKK_RSA)
            .Label(label).Id(id).Verify().ModulusBits(2048).PublicExponent([0x01, 0x00, 0x01]).Build();
        using var privTpl = ObjectTemplate.ForPrivateKey(CKK.CKK_RSA).Label(label).Id(id).Sign().Build();
        using var key = session.GenerateKeyPair(new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN), pubTpl, privTpl);
        try
        {
            using var rsa = new RSAPkcs11(key);
            byte[] signature = rsa.SignData(Data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            foreach (byte[] wrong in WrongLengths(signature))
                Assert.False(rsa.VerifyData(Data, wrong, HashAlgorithmName.SHA256, RSASignaturePadding.Pss), $"VerifyData accepted a {wrong.Length}-byte signature.");

            Assert.True(rsa.VerifyData(Data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        }
        finally
        {
            try { key.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }

    internal static void Assert_Hmac_WrongLengthMac_ReturnsFalse(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_SHA256_HMAC);
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        byte[] mac = HMACSHA256.HashData(rawKey, Data);

        using var session = backend.OpenSession();
        string label = $"siglen-hmac-{Guid.NewGuid():N}";
        using var tpl = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET)
            .Label(label).Value(rawKey).Sign().Verify().OnToken(backend.SupportsTokenObjects).Build();
        try
        {
            using var key = session.ImportKey(tpl);
            var mechanism = new Mechanism(CKM.CKM_SHA256_HMAC);

            foreach (byte[] wrong in WrongLengths(mac))
                Assert.False(key.Verify(mechanism, Data, wrong), $"Verify accepted a {wrong.Length}-byte MAC.");

            Assert.True(key.Verify(mechanism, Data, mac));
        }
        finally { DestroyByLabel(session, label); }
    }

    public static TheoryData<string> FixedLengthMacs => ["HMAC-SHA256", "AES-CMAC"];

    // The token's own C_Verify of a fixed-length MAC refuses one of another length: half of it, one byte short and
    // one byte over each give CKR_SIGNATURE_LEN_RANGE or CKR_SIGNATURE_INVALID, end the operation (the next
    // C_VerifyInit is not CKR_OPERATION_ACTIVE), and the full MAC then verifies. The short ones are a shorter length
    // over the MAC's own buffer, so a module that reads past the length it is given is caught on every run. Through
    // the raw dispatch, past the library's own length check (Hmac_WrongLengthMac_ReturnsFalse never reaches the token
    // with such a MAC): a module that compares only the bytes it is given accepts a one-byte forgery from any caller
    // that skips it.
    internal static void Assert_Mac_OfAnotherLength_IsRefusedByTheToken(IPkcs11Backend backend, string mac)
    {
        bool hmac = mac == "HMAC-SHA256";
        CKM mechanismType = hmac ? CKM.CKM_SHA256_HMAC : CKM.CKM_AES_CMAC;
        backend.RequireMechanism(mechanismType);
        backend.RequireMechanismFlags(mechanismType, f => f.Sign && f.Verify, "CKF_SIGN and CKF_VERIFY");
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, hmac ? CKK.CKK_GENERIC_SECRET : CKK.CKK_AES);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var value = new ObjectAttribute(CKA.CKA_VALUE, rawKey);
            ObjectHandle key = session.CreateObject([cls, type, token, sign, verify, value]);
            try
            {
                var mechanism = new Mechanism(mechanismType);
                byte[] tag = session.Sign(mechanism, key, Data);
                Assert.Equal(hmac ? 32 : 16, tag.Length);
                if (hmac)
                    Assert.Equal(HMACSHA256.HashData(rawKey, Data), tag);

                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                CKR VerifyInit()
                {
                    using var scope = new MechanismParameterScope();
                    CK_MECHANISM mech = mechanism.Marshal(scope, out _);
                    return lowLevel.C_VerifyInit(sid, in mech, (NativeCULong)key.ObjectId);
                }
                // The short MACs are prefixes of the MAC's own buffer, so a module that reads the MAC's whole length
                // from a shorter one finds the rest of the MAC past its end and accepts on every run, not only when
                // the bytes there happen to match.
                byte[] overlong = [.. tag, 0x00];
                foreach (int length in (int[])[tag.Length / 2, tag.Length - 1, overlong.Length])
                {
                    ReadOnlySpan<byte> wrong = length < tag.Length ? tag.AsSpan(0, length) : overlong;
                    Assert.Equal(CKR.CKR_OK, VerifyInit());
                    CKR rv = lowLevel.C_Verify(sid, Data, wrong);
                    Assert.True(rv is CKR.CKR_SIGNATURE_LEN_RANGE or CKR.CKR_SIGNATURE_INVALID,
                        $"C_Verify({mechanismType}) of a {wrong.Length}-byte MAC (the MAC is {tag.Length} bytes) returned {rv}.");
                }
                Assert.Equal(CKR.CKR_OK, VerifyInit());
                Assert.Equal(CKR.CKR_OK, lowLevel.C_Verify(sid, Data, tag));
            }
            finally { session.DestroyObject(key); }
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    // The token's own C_Verify of a fixed-length MAC refuses one of the right length that differs from it in one byte:
    // the first, a middle one or the last (the last shares all but one byte with the right MAC, the case a comparison
    // that stops early or checks only a prefix lets through), and one of all zero bytes. Each gives
    // CKR_SIGNATURE_INVALID, ends the operation, and the right MAC then verifies. Through the raw dispatch, as
    // Mac_OfAnotherLength_IsRefusedByTheToken. The data is all zero bytes, then all 0xFF bytes, a block and one byte
    // long, under one random key.
    // A module that refuses a wrong MAC with another code gives it as refusedWith; the right MAC must still verify.
    internal static void Assert_Mac_WrongInOneByte_IsRefusedByTheToken(IPkcs11Backend backend, string mac,
        CKR refusedWith = CKR.CKR_SIGNATURE_INVALID)
    {
        bool hmac = mac == "HMAC-SHA256";
        CKM mechanismType = hmac ? CKM.CKM_SHA256_HMAC : CKM.CKM_AES_CMAC;
        backend.RequireMechanism(mechanismType);
        backend.RequireMechanismFlags(mechanismType, f => f.Sign && f.Verify, "CKF_SIGN and CKF_VERIFY");
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, hmac ? CKK.CKK_GENERIC_SECRET : CKK.CKK_AES);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var value = new ObjectAttribute(CKA.CKA_VALUE, rawKey);
            ObjectHandle key = session.CreateObject([cls, type, token, sign, verify, value]);
            try
            {
                var mechanism = new Mechanism(mechanismType);
                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                CKR VerifyInit()
                {
                    using var scope = new MechanismParameterScope();
                    CK_MECHANISM mech = mechanism.Marshal(scope, out _);
                    return lowLevel.C_VerifyInit(sid, in mech, (NativeCULong)key.ObjectId);
                }

                foreach (byte fill in (byte[])[0x00, 0xFF])
                {
                    byte[] data = new byte[hmac ? 65 : 17];
                    data.AsSpan().Fill(fill);
                    byte[] tag = session.Sign(mechanism, key, data);
                    Assert.Equal(hmac ? 32 : 16, tag.Length);
                    if (hmac)
                        Assert.True(HMACSHA256.HashData(rawKey, data).AsSpan().SequenceEqual(tag), "The token's HMAC is not the BCL's.");

                    var wrongs = new List<(string Name, byte[] Value)>();
                    foreach (int at in (int[])[0, tag.Length / 2, tag.Length - 1])
                    {
                        byte[] wrong = (byte[])tag.Clone();
                        wrong[at] ^= 0x01;
                        wrongs.Add(($"byte {at} wrong", wrong));
                    }
                    if (tag.AsSpan().ContainsAnyExcept((byte)0))
                        wrongs.Add(("all zero bytes", new byte[tag.Length]));

                    foreach (var (name, wrong) in wrongs)
                    {
                        Assert.Equal(CKR.CKR_OK, VerifyInit());
                        CKR rv = lowLevel.C_Verify(sid, data, wrong);
                        Assert.True(rv == refusedWith,
                            $"C_Verify({mechanismType}) of a MAC with {name} over {data.Length} bytes of 0x{fill:X2} returned {rv}.");
                    }
                    Assert.Equal(CKR.CKR_OK, VerifyInit());
                    Assert.Equal(CKR.CKR_OK, lowLevel.C_Verify(sid, data, tag));
                }
            }
            finally { session.DestroyObject(key); }
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }
}
