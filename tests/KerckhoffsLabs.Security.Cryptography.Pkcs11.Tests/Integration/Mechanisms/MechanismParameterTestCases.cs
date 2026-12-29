using System.Buffers.Binary;
using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>
/// A mechanism parameter outside what PKCS#11 v3.2 allows is refused at the <c>C_*Init</c> that receives it,
/// checked on every real backend: the AES-GCM and AES-CCM parameter blocks with a NULL pointer behind a length
/// or a length out of its range, AES-CTR's counter width and the overflow of its counter, the output length of
/// the general-length MACs, and the generic secret key lengths <c>CKM_GENERIC_SECRET_KEY_GEN</c> gives in bits.
/// </summary>
/// <remarks>
/// <para>
/// The library's parameter types refuse these values before any native call, so each case lays the
/// <c>CK_*_PARAMS</c> struct out itself, with pointers into unmanaged memory it owns, and passes it as a raw
/// block through the raw dispatch: the refusal is the module's. A module must not read through a NULL
/// pointer it was given a length for, so a crash is a finding, not a skip.
/// </para>
/// <para>
/// Every refused Init is followed, in the same session, by an Init with good parameters whose result is
/// checked against the BCL: the refusal started no operation (§5.2) and left nothing behind.
/// </para>
/// </remarks>
internal static class MechanismParameterTestCases
{
    private static readonly byte[] Message = "the quick brown fox jumps over the lazy dog"u8.ToArray();
    private static readonly byte[] Aad = "header.v1"u8.ToArray();

    private delegate CKR KeyedInit(NativeCULong session, in CK_MECHANISM mechanism, NativeCULong key);

    private static void AssertOk(CKR rv, string step) =>
        Assert.True(rv == CKR.CKR_OK, $"{step} was expected to succeed but returned {rv}.");

    private static void WithSession(IPkcs11Backend backend, Action<LowLevelPkcs11Library, NativeCULong, Pkcs11SessionCore> body)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            body(backend.Library.LowLevelLibrary!, (NativeCULong)session.SessionId, session);
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    private static CKR Init(KeyedInit init, NativeCULong sid, Mechanism mechanism, ObjectHandle key)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = mechanism.Marshal(scope, out _);
        return init(sid, in mech, (NativeCULong)key.ObjectId);
    }

    // === AES-GCM and AES-CCM ================================================

    public static TheoryData<string> AeadParameterFaults =>
    [
        "GCM pIv NULL", "GCM ulIvLen 0", "GCM pAAD NULL", "GCM ulTagBits 136",
        "CCM pNonce NULL", "CCM ulNonceLen 6", "CCM ulNonceLen 14", "CCM pAAD NULL",
        "CCM ulMACLen 2", "CCM ulMACLen 5", "CCM ulMACLen 18",
    ];

    // PKCS#11 v3.2 §6.13.7: CK_GCM_PARAMS takes an IV of 1 to 2^32 - 1 bytes and a tag of 0 to 128 bits;
    // CK_CCM_PARAMS a nonce of 7 to 13 bytes and a MAC of 4, 6, 8, 10, 12, 14 or 16 bytes; and §6.13.2, §6.13.4
    // let pAAD be NULL only when ulAADLen is 0. C_EncryptInit and C_DecryptInit refuse a value outside that
    // with CKR_MECHANISM_PARAM_INVALID (§5.1.6: "invalid parameters were supplied to the mechanism"). A NULL
    // pointer behind a non-zero length may also be refused as CKR_ARGUMENTS_BAD, the code §5.1.6 gives for
    // arguments "in some way not appropriate"; nothing else is taken. After each refusal the same session runs
    // the Init again with good parameters, and its result is the BCL's.
    internal static void Assert_AeadParameter_OutOfRange_IsMechanismParamInvalid(IPkcs11Backend backend, string fault)
    {
        bool gcm = fault.StartsWith("GCM", StringComparison.Ordinal);
        CKM type = gcm ? CKM.CKM_AES_GCM : CKM.CKM_AES_CCM;
        backend.RequireMechanismFlags(type, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        bool nullPointer = fault.EndsWith("NULL", StringComparison.Ordinal);
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                using var buffers = new NativeBuffers();
                byte[] nonce = RandomNumberGenerator.GetBytes(12);
                Mechanism bad = gcm ? Gcm(lowLevel, buffers, nonce, fault) : Ccm(buffers, nonce, fault);
                Mechanism good = gcm ? Gcm(lowLevel, buffers, nonce, fault: null) : Ccm(buffers, nonce, fault: null);
                byte[] expected = new byte[Message.Length + 16];
                if (gcm)
                {
                    using var bcl = new AesGcm(rawKey, 16);
                    bcl.Encrypt(nonce, Message, expected.AsSpan(0, Message.Length), expected.AsSpan(Message.Length), Aad);
                }
                else
                {
                    using var bcl = new AesCcm(rawKey);
                    bcl.Encrypt(nonce, Message, expected.AsSpan(0, Message.Length), expected.AsSpan(Message.Length), Aad);
                }

                foreach (bool encrypt in (bool[])[true, false])
                {
                    string op = encrypt ? "C_EncryptInit" : "C_DecryptInit";
                    KeyedInit init = encrypt ? lowLevel.C_EncryptInit : lowLevel.C_DecryptInit;
                    CKR rv = Init(init, sid, bad, key);
                    Assert.True(rv == CKR.CKR_MECHANISM_PARAM_INVALID || (nullPointer && rv == CKR.CKR_ARGUMENTS_BAD),
                        $"{op}({type}) with {fault} returned {rv}.");

                    AssertOk(Init(init, sid, good, key), $"{op}({type}) with good parameters after the refusal");
                    byte[] input = encrypt ? Message : expected;
                    byte[] output = new byte[expected.Length];
                    rv = encrypt
                        ? lowLevel.C_Encrypt(sid, input, output, lengthOnly: false, out NativeCULong written)
                        : lowLevel.C_Decrypt(sid, input, output, lengthOnly: false, out written);
                    AssertOk(rv, encrypt ? "C_Encrypt" : "C_Decrypt");
                    Assert.Equal(encrypt ? expected : Message, output.AsSpan(0, (int)(ulong)written).ToArray());
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // A CK_GCM_PARAMS with a 12-byte IV, the AAD and a 128-bit tag, but for the fault. ulIvBits is the IV length
    // in bits for a module bound through a v3.x interface and 0 otherwise, as the library sends it.
    private static Mechanism Gcm(LowLevelPkcs11Library lowLevel, NativeBuffers buffers, byte[] iv, string? fault)
    {
        ulong ivLen = fault == "GCM ulIvLen 0" ? 0UL : (ulong)iv.Length;
        var parameter = new CK_GCM_PARAMS
        {
            Iv = fault == "GCM pIv NULL" ? IntPtr.Zero : buffers.Of(iv),
            IvLen = (NativeCULong)ivLen,
            IvBits = (NativeCULong)(lowLevel.IsBoundThroughV3Interface ? ivLen * 8 : 0UL),
            AAD = fault == "GCM pAAD NULL" ? IntPtr.Zero : buffers.Of(Aad),
            AADLen = (NativeCULong)(ulong)Aad.Length,
            TagBits = (NativeCULong)(fault == "GCM ulTagBits 136" ? 136UL : 128UL),
        };
        return RawParameter.From(CKM.CKM_AES_GCM, in parameter);
    }

    // A CK_CCM_PARAMS for the message, with a 12-byte nonce, the AAD and a 16-byte MAC, but for the fault. A nonce
    // of the wrong length is the first bytes of a longer one.
    private static Mechanism Ccm(NativeBuffers buffers, byte[] nonce, string? fault)
    {
        int nonceLen = fault switch { "CCM ulNonceLen 6" => 6, "CCM ulNonceLen 14" => 14, _ => nonce.Length };
        byte[] nonceBytes = [.. nonce, .. RandomNumberGenerator.GetBytes(2)];
        var parameter = new CK_CCM_PARAMS
        {
            DataLen = (NativeCULong)(ulong)Message.Length,
            Nonce = fault == "CCM pNonce NULL" ? IntPtr.Zero : buffers.Of(nonceBytes[..nonceLen]),
            NonceLen = (NativeCULong)(ulong)nonceLen,
            AAD = fault == "CCM pAAD NULL" ? IntPtr.Zero : buffers.Of(Aad),
            AADLen = (NativeCULong)(ulong)Aad.Length,
            MACLen = (NativeCULong)(fault switch { "CCM ulMACLen 2" => 2UL, "CCM ulMACLen 5" => 5UL, "CCM ulMACLen 18" => 18UL, _ => 16UL }),
        };
        return RawParameter.From(CKM.CKM_AES_CCM, in parameter);
    }

    // === AES-CTR ============================================================

    // A CK_AES_CTR_PARAMS: ulCounterBits, then the 16-byte counter block.
    private static Mechanism Ctr(ulong counterBits, byte[] counterBlock)
    {
        byte[] parameter = new byte[UnmanagedMemory.NativeULongSize + 16];
        if (UnmanagedMemory.NativeULongSize == 8)
            BinaryPrimitives.WriteUInt64LittleEndian(parameter, counterBits);
        else
            BinaryPrimitives.WriteUInt32LittleEndian(parameter, checked((uint)counterBits));
        counterBlock.CopyTo(parameter, parameter.Length - 16);
#pragma warning disable KLPKCS11009 // CKM_AES_CTR through the raw dispatch, which the policy does not see.
        return new Mechanism(CKM.CKM_AES_CTR, parameter);
#pragma warning restore KLPKCS11009
    }

    // AES-CTR over the whole counter block as a 128-bit big-endian counter, from the BCL's AES-ECB.
    private static byte[] AesCtr(byte[] key, byte[] initialCounter, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        byte[] counter = (byte[])initialCounter.Clone();
        byte[] output = new byte[data.Length];
        for (int offset = 0; offset < data.Length; offset += 16)
        {
            byte[] keystream = aes.EncryptEcb(counter, PaddingMode.None);
            for (int i = 0; i < 16 && offset + i < data.Length; i++)
                output[offset + i] = (byte)(data[offset + i] ^ keystream[i]);
            int carry = 15;
            while (carry >= 0 && unchecked(++counter[carry]) == 0)
                carry--;
        }
        return output;
    }

    public static TheoryData<ulong> AesCtrCounterBitsOutOfRange => [0UL, 129UL];

    // PKCS#11 v3.2 §6.11.2: ulCounterBits "shall be such that 0 < ulCounterBits ≤ 128. For any values outside
    // this range the mechanism shall return CKR_MECHANISM_PARAM_INVALID", at C_EncryptInit and C_DecryptInit
    // alike. After each refusal the same session runs the Init with a 128-bit counter, and its result is the
    // BCL's. That check runs over two whole blocks: what a token does with a partial last block is the AES-CTR
    // length query case's to see, not this one's.
    internal static void Assert_AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(IPkcs11Backend backend, ulong counterBits)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_CTR, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                byte[] counter = RandomNumberGenerator.GetBytes(16);
                byte[] message = Message[..32];
                byte[] expected = AesCtr(rawKey, counter, message);
                foreach (bool encrypt in (bool[])[true, false])
                {
                    string op = encrypt ? "C_EncryptInit" : "C_DecryptInit";
                    KeyedInit init = encrypt ? lowLevel.C_EncryptInit : lowLevel.C_DecryptInit;
                    CKR rv = Init(init, sid, Ctr(counterBits, counter), key);
                    Assert.True(rv == CKR.CKR_MECHANISM_PARAM_INVALID, $"{op}(CKM_AES_CTR) with ulCounterBits {counterBits} returned {rv}.");

                    AssertOk(Init(init, sid, Ctr(128, counter), key), $"{op}(CKM_AES_CTR) with a 128-bit counter after the refusal");
                    byte[] input = encrypt ? message : expected;
                    byte[] output = new byte[input.Length];
                    rv = encrypt
                        ? lowLevel.C_Encrypt(sid, input, output, lengthOnly: false, out NativeCULong written)
                        : lowLevel.C_Decrypt(sid, input, output, lengthOnly: false, out written);
                    AssertOk(rv, encrypt ? "C_Encrypt" : "C_Decrypt");
                    Assert.Equal(encrypt ? expected : message, output.AsSpan(0, (int)(ulong)written).ToArray());
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // PKCS#11 v3.2 §6.11.3: "If an attempt to encrypt/decrypt is made which will cause an overflow of the counter
    // block's counter bits, then the mechanism shall return CKR_DATA_LEN_RANGE", and its example is the one here:
    // with ulCounterBits = 2 and the counter bits starting at 1, "only 3 blocks of data can be processed". Three
    // blocks encrypt to the BCL's CTR (the counter takes 1, 2 and 3, so it never carries); a fourth is refused,
    // rather than wrapping the counter (which reuses keystream) or carrying into the nonce, and the refusal ends
    // the operation (§5.2), so the next C_EncryptInit succeeds.
    internal static void Assert_AesCtr_CounterOverflow_IsDataLenRange(IPkcs11Backend backend)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_CTR, f => f.Encrypt, "CKF_ENCRYPT");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                byte[] counter = RandomNumberGenerator.GetBytes(16);
                counter[15] = (byte)((counter[15] & 0xFC) | 0x01);
                byte[] threeBlocks = RandomNumberGenerator.GetBytes(48);
                byte[] fourBlocks = RandomNumberGenerator.GetBytes(64);

                AssertOk(Init(lowLevel.C_EncryptInit, sid, Ctr(2, counter), key), "C_EncryptInit(CKM_AES_CTR) with a 2-bit counter");
                byte[] output = new byte[64];
                AssertOk(lowLevel.C_Encrypt(sid, threeBlocks, output, lengthOnly: false, out NativeCULong written), "C_Encrypt of three blocks");
                Assert.Equal(AesCtr(rawKey, counter, threeBlocks), output.AsSpan(0, (int)(ulong)written).ToArray());

                AssertOk(Init(lowLevel.C_EncryptInit, sid, Ctr(2, counter), key), "C_EncryptInit(CKM_AES_CTR) with a 2-bit counter");
                CKR rv = lowLevel.C_Encrypt(sid, fourBlocks, output, lengthOnly: false, out _);
                Assert.True(rv == CKR.CKR_DATA_LEN_RANGE, $"C_Encrypt of four blocks under a 2-bit counter starting at 1 returned {rv}.");

                AssertOk(Init(lowLevel.C_EncryptInit, sid, Ctr(128, counter), key), "C_EncryptInit(CKM_AES_CTR) after the refusal");
                AssertOk(lowLevel.C_Encrypt(sid, fourBlocks, output, lengthOnly: false, out written), "C_Encrypt of four blocks under a 128-bit counter");
                Assert.Equal(AesCtr(rawKey, counter, fourBlocks), output.AsSpan(0, (int)(ulong)written).ToArray());
            }
            finally { session.DestroyObject(key); }
        });
    }

    /// <summary>The direction of the full-width counter case: "<c>C_Encrypt</c>" or "<c>C_Decrypt</c>".</summary>
    public static TheoryData<string> AesCtrDirections => ["C_Encrypt", "C_Decrypt"];

    // The same rule (§6.11.3) at the counter's full width: a 128-bit counter at its maximum, with two blocks. Every
    // way of counting wraps here, so CKR_DATA_LEN_RANGE is the only answer; a module that hands CTR to a library
    // whose counter is the whole 16-byte block wraps it to zero and reuses the keystream, which the 2-bit case above
    // does not see. The control runs two blocks from FF..FD, which reach FF..FE without carrying, so a 128-bit
    // counter near its top works and matches the BCL's CTR; it stops short of the last counter value, which Kryoptic
    // refuses (KryopticBackendFixture.KryopticEncryptsTheLastCounterValue). The refusal ends the operation (§5.2):
    // the next init succeeds. Decryption counts the same way, and may answer with C_Decrypt's own length code. After pkcs11-check's test_ctr_counter_overflow
    // (https://github.com/mingulov/pkcs11-check, ckr/test_ckr_encrypt.py, 0.3.2).
    internal static void Assert_AesCtr_FullWidthCounterOverflow_IsDataLenRange(IPkcs11Backend backend, string direction)
    {
        bool encrypt = direction == "C_Encrypt";
        backend.RequireMechanismFlags(CKM.CKM_AES_CTR, f => encrypt ? f.Encrypt : f.Decrypt, encrypt ? "CKF_ENCRYPT" : "CKF_DECRYPT");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                string init = encrypt ? "C_EncryptInit" : "C_DecryptInit";
                KeyedInit keyedInit = encrypt ? lowLevel.C_EncryptInit : lowLevel.C_DecryptInit;
                CKR Run(byte[] input, byte[] output, out NativeCULong written) => encrypt
                    ? lowLevel.C_Encrypt(sid, input, output, lengthOnly: false, out written)
                    : lowLevel.C_Decrypt(sid, input, output, lengthOnly: false, out written);

                byte[] belowTop = [.. Enumerable.Repeat((byte)0xff, 15), 0xfd];
                byte[] top = [.. Enumerable.Repeat((byte)0xff, 16)];
                byte[] twoBlocks = RandomNumberGenerator.GetBytes(32);
                byte[] output = new byte[32];

                AssertOk(Init(keyedInit, sid, Ctr(128, belowTop), key), $"{init}(CKM_AES_CTR) with a 128-bit counter at FF..FD");
                AssertOk(Run(twoBlocks, output, out NativeCULong written), $"{direction} of two blocks from FF..FD");
                Assert.Equal(AesCtr(rawKey, belowTop, twoBlocks), output.AsSpan(0, (int)(ulong)written).ToArray());

                AssertOk(Init(keyedInit, sid, Ctr(128, top), key), $"{init}(CKM_AES_CTR) with a 128-bit counter at FF..FF");
                // C_Decrypt's return list (§5.10.2) has CKR_ENCRYPTED_DATA_LEN_RANGE, not the CKR_DATA_LEN_RANGE §6.11.3
                // names, so decryption may answer either (SoftHSM2 answers the former).
                CKR rv = Run(twoBlocks, output, out _);
                Assert.True(rv == CKR.CKR_DATA_LEN_RANGE || (!encrypt && rv == CKR.CKR_ENCRYPTED_DATA_LEN_RANGE),
                    $"{direction} of two blocks under a 128-bit counter at its maximum returned {rv}.");

                AssertOk(Init(keyedInit, sid, Ctr(128, belowTop), key), $"{init}(CKM_AES_CTR) after the refusal");
                AssertOk(Run(twoBlocks, output, out written), $"{direction} of two blocks after the refusal");
                Assert.Equal(AesCtr(rawKey, belowTop, twoBlocks), output.AsSpan(0, (int)(ulong)written).ToArray());
            }
            finally { session.DestroyObject(key); }
        });
    }

    // === General-length MACs ================================================

    // RFC 4493 §4's AES-128 key and 64-byte message, whose CMAC is 51f0bebf7e3b9d92fc49741779363cfe.
    private static readonly byte[] CmacKey = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
    private static readonly byte[] CmacMessage = Convert.FromHexString(
        "6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51" +
        "30c81c46a35ce411e5fbc1191a0a52ef" + "f69f2445df4f9b17ad2b417be66c3710");
    private static readonly byte[] CmacOfTheMessage = Convert.FromHexString("51f0bebf7e3b9d92fc49741779363cfe");

    public static TheoryData<string> MacGeneralLengthsOutOfRange =>
        ["HMAC-SHA256 33", "HMAC-SHA256 2^32 + 16", "CMAC 17", "CMAC 2^32 + 8"];

    // A CK_MAC_GENERAL_PARAMS: the MAC length, a CK_ULONG.
    private static Mechanism MacGeneral(CKM type, ulong length)
    {
        byte[] parameter = new byte[UnmanagedMemory.NativeULongSize];
        if (parameter.Length == 8)
            BinaryPrimitives.WriteUInt64LittleEndian(parameter, length);
        else
            BinaryPrimitives.WriteUInt32LittleEndian(parameter, checked((uint)length));
        return new Mechanism(type, parameter);
    }

    // The general-length MACs take a CK_MAC_GENERAL_PARAMS holding the output length: 1 to 32 bytes for
    // CKM_SHA256_HMAC_GENERAL (PKCS#11 v3.2 §6.22.3) and 1 to the block size for CKM_AES_CMAC_GENERAL (§6.14.3,
    // Table 121). A length outside that is an invalid parameter, and C_SignInit refuses it with
    // CKR_MECHANISM_PARAM_INVALID (§5.1.6). The rows above 2^32, where CK_ULONG is 64 bits, catch a module that
    // narrows the length to 32 bits and signs 16 (8) bytes. After the refusal the same session signs with a length
    // in range, and the MAC is the start of the full one (the BCL's HMAC-SHA256; RFC 4493's CMAC).
    internal static void Assert_MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(IPkcs11Backend backend, string row)
    {
        bool hmac = row.StartsWith("HMAC", StringComparison.Ordinal);
        if (row.Contains("2^32", StringComparison.Ordinal))
            Assert.SkipUnless(UnmanagedMemory.NativeULongSize == 8, "CK_ULONG is 32 bits on this platform.");
        CKM type = hmac ? CKM.CKM_SHA256_HMAC_GENERAL : CKM.CKM_AES_CMAC_GENERAL;
        backend.RequireMechanismFlags(type, f => f.Sign, "CKF_SIGN");
        ulong length = row switch
        {
            "HMAC-SHA256 33" => 33,
            "HMAC-SHA256 2^32 + 16" => (1UL << 32) + 16,
            "CMAC 17" => 17,
            _ => (1UL << 32) + 8,
        };
        int inRange = hmac ? 16 : 8;
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = hmac ? RandomNumberGenerator.GetBytes(32) : CmacKey;
            byte[] message = hmac ? Message : CmacMessage;
            ObjectHandle key = CreateSigningKey(session, hmac ? CKK.CKK_GENERIC_SECRET : CKK.CKK_AES, rawKey);
            try
            {
                CKR rv = Init(lowLevel.C_SignInit, sid, MacGeneral(type, length), key);
                Assert.True(rv == CKR.CKR_MECHANISM_PARAM_INVALID, $"C_SignInit({type}) with a MAC length of {length} returned {rv}.");

                AssertOk(Init(lowLevel.C_SignInit, sid, MacGeneral(type, (ulong)inRange), key), $"C_SignInit({type}) with a MAC length of {inRange} after the refusal");
                byte[] mac = new byte[64];
                AssertOk(lowLevel.C_Sign(sid, message, mac, lengthOnly: false, out NativeCULong written), "C_Sign");
                byte[] full = hmac ? HMACSHA256.HashData(rawKey, message) : CmacOfTheMessage;
                Assert.Equal(full[..inRange], mac.AsSpan(0, (int)(ulong)written).ToArray());
            }
            finally { session.DestroyObject(key); }
        });
    }

    private static ObjectHandle CreateSigningKey(Pkcs11SessionCore session, CKK keyType, byte[] value)
    {
        using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, keyType);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
        return session.CreateObject([keyClass, type, token, sign, verify, attrValue]);
    }

    // === Generic secret key generation ======================================

    // For the tripwires: C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN) of a session key of the length, and the
    // CKA_VALUE_LEN of the key made, if one is (destroyed again).
    internal static (CKR Rv, ulong? ValueLen) GenerateGenericSecret(IPkcs11Backend backend, ulong length)
    {
        (CKR, ulong?) result = default;
        WithSession(backend, (lowLevel, sid, session) =>
        {
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, length);
            using var scope = new MechanismParameterScope();
            CK_MECHANISM mech = new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN).Marshal(scope, out _);
            CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, valueLen }.Select(a => a.DangerousCkAttribute)];
            CKR rv = lowLevel.C_GenerateKey(sid, in mech, template, out NativeCULong handle);
            if (rv != CKR.CKR_OK)
            {
                result = (rv, null);
                return;
            }
            var key = new ObjectHandle((ulong)handle);
            try
            {
                using var read = session.GetAttributeValue(key, [CKA.CKA_VALUE_LEN]);
                result = (rv, read[0].GetValueAsUlong());
            }
            finally { session.DestroyObject(key); }
        });
        return result;
    }

    public static TheoryData<string> GenericSecretLengths => ["ceil(ulMinKeySize / 8)", "ulMaxKeySize / 8", "ulMaxKeySize / 8 + 1", "2^32 + 16"];

    // For CKM_GENERIC_SECRET_KEY_GEN, ulMinKeySize and ulMaxKeySize are in bits (PKCS#11 v3.2 §6.8.3), and
    // CKA_VALUE_LEN, in bytes, sets the key's length. C_GenerateKey therefore makes a key of ceil(min / 8) bytes and
    // of max / 8 bytes, each reading back that CKA_VALUE_LEN, and refuses max / 8 + 1 (a module that reports bytes
    // takes it), and 2^32 + 16 where CK_ULONG is 64 bits (a module that narrows it makes 16 bytes): with
    // CKR_ATTRIBUTE_VALUE_INVALID or CKR_TEMPLATE_INCONSISTENT (§4.1, §5.1.6) or CKR_KEY_SIZE_RANGE (§5.1 leaves
    // room for it), making no key (found by label). The max rows run where max / 8 is at most 16 MiB.
    internal static void Assert_GenericSecretKeyGen_LengthIsBoundedInBits(IPkcs11Backend backend, string row)
    {
        if (row == "2^32 + 16")
            Assert.SkipUnless(UnmanagedMemory.NativeULongSize == 8, "CK_ULONG is 32 bits on this platform.");
        backend.RequireMechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN);
        MechanismInfo info = backend.Library.GetSlotList().First(s => s.SlotId.Value == (ulong)backend.SlotId)
            .GetMechanismInfo(CKM.CKM_GENERIC_SECRET_KEY_GEN);
        if (row.StartsWith("ulMaxKeySize", StringComparison.Ordinal))
            Assert.SkipUnless(info.MaxKeySize is > 0 and <= 8UL * 16 * 1024 * 1024, $"CKM_GENERIC_SECRET_KEY_GEN reports ulMaxKeySize {info.MaxKeySize}.");
        if (row.StartsWith("ceil", StringComparison.Ordinal))
            Assert.SkipUnless(info.MinKeySize > 0, "CKM_GENERIC_SECRET_KEY_GEN reports ulMinKeySize 0.");
        (ulong length, bool made) = row switch
        {
            "ceil(ulMinKeySize / 8)" => ((info.MinKeySize + 7) / 8, true),
            "ulMaxKeySize / 8" => (info.MaxKeySize / 8, true),
            "ulMaxKeySize / 8 + 1" => (info.MaxKeySize / 8 + 1, false),
            _ => ((1UL << 32) + 16, false),
        };
        WithSession(backend, (lowLevel, sid, session) =>
        {
            string label = $"kl-generic-len-{Guid.NewGuid():N}";
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, length);
            using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var scope = new MechanismParameterScope();
            CK_MECHANISM mech = new Mechanism(CKM.CKM_GENERIC_SECRET_KEY_GEN).Marshal(scope, out _);
            CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, valueLen, sign, labelAttribute }.Select(a => a.DangerousCkAttribute)];
            CKR rv = lowLevel.C_GenerateKey(sid, in mech, template, out NativeCULong handle);
            var key = new ObjectHandle((ulong)handle);
            if (made)
            {
                Assert.True(rv == CKR.CKR_OK,
                    $"C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN) of {length} bytes (ulMinKeySize {info.MinKeySize}, ulMaxKeySize {info.MaxKeySize} bits) returned {rv}.");
                try
                {
                    using var read = session.GetAttributeValue(key, [CKA.CKA_VALUE_LEN]);
                    Assert.Equal(length, read[0].GetValueAsUlong());
                }
                finally { session.DestroyObject(key); }
                return;
            }
            if (rv == CKR.CKR_OK)
                session.DestroyObject(key);
            Assert.True(rv is CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT or CKR.CKR_KEY_SIZE_RANGE,
                $"C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN) of {length} bytes (ulMaxKeySize {info.MaxKeySize} bits) returned {rv}.");
            Assert.Empty(session.FindAllObjects([labelAttribute]));
        });
    }

    // === A mechanism that takes a parameter, given none =====================

    public static TheoryData<string> ParameterRequiringMechanisms =>
    [
        "CKM_AES_MAC_GENERAL", "CKM_AES_CMAC_GENERAL", "CKM_DES3_MAC_GENERAL", "CKM_SHA256_HMAC_GENERAL",
        "CKM_AES_CBC", "CKM_AES_GCM", "CKM_AES_CCM", "CKM_RSA_PKCS_OAEP", "CKM_RSA_PKCS_PSS", "CKM_SHA256_RSA_PKCS_PSS",
        "CKM_ECDH1_DERIVE", "CKM_HKDF_DERIVE",
    ];

    // Each of these mechanisms takes a parameter block (PKCS#11 v3.2: CK_MAC_GENERAL_PARAMS, an IV for
    // CBC, CK_GCM_PARAMS and CK_CCM_PARAMS §6.13, CK_RSA_PKCS_OAEP_PARAMS §6.1.8, CK_RSA_PKCS_PSS_PARAMS
    // §6.1.10, CK_ECDH1_DERIVE_PARAMS §6.3.17, CK_HKDF_PARAMS §6.62). Given none, a NULL pParameter and an
    // ulParameterLen of 0, the C_*Init or C_DeriveKey refuses it with CKR_MECHANISM_PARAM_INVALID, or with
    // CKR_ARGUMENTS_BAD (§5.1.6), and makes nothing; a module that reads through the NULL ends the test process
    // (pkcs11-check found NSS doing so on arm64, 2a0e9982). The library's parameter types cannot leave the
    // block out, so the mechanism goes through the raw dispatch. The session then still signs: an HMAC-SHA256
    // that matches the BCL's, or a SHA-256 digest where the token has no CKM_SHA256_HMAC.
    internal static void Assert_ParameterRequiredMechanism_WithNoParameter_IsRefused(IPkcs11Backend backend, string row)
    {
        CKM type = Enum.Parse<CKM>(row);
        bool derive = row.EndsWith("_DERIVE", StringComparison.Ordinal);
        bool encrypt = row is "CKM_AES_CBC" or "CKM_AES_GCM" or "CKM_AES_CCM" or "CKM_RSA_PKCS_OAEP";
        if (derive)
            backend.RequireMechanismFlags(type, f => f.Derive, "CKF_DERIVE");
        else if (encrypt)
            backend.RequireMechanismFlags(type, f => f.Encrypt, "CKF_ENCRYPT");
        else
            backend.RequireMechanismFlags(type, f => f.Sign, "CKF_SIGN");
        if (row == "CKM_DES3_MAC_GENERAL")
            backend.RequireMechanism(CKM.CKM_DES3_KEY_GEN);
        if (row.Contains("RSA", StringComparison.Ordinal))
            backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        if (row == "CKM_ECDH1_DERIVE")
            backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        WithSession(backend, (lowLevel, sid, session) =>
        {
            var created = new List<ObjectHandle>();
            try
            {
                ObjectHandle key = row switch
                {
                    "CKM_AES_MAC_GENERAL" or "CKM_AES_CMAC_GENERAL" => CreateSigningKey(session, CKK.CKK_AES, RandomNumberGenerator.GetBytes(32)),
                    "CKM_SHA256_HMAC_GENERAL" => CreateSigningKey(session, CKK.CKK_GENERIC_SECRET, RandomNumberGenerator.GetBytes(32)),
                    "CKM_DES3_MAC_GENERAL" => GenerateDes3SigningKey(lowLevel, sid),
                    "CKM_AES_CBC" or "CKM_AES_GCM" or "CKM_AES_CCM" => TestKeys.CreateAes256Key(session, RandomNumberGenerator.GetBytes(32)),
                    "CKM_HKDF_DERIVE" => CreateDeriveKey(session),
                    "CKM_ECDH1_DERIVE" => Keep(created, GenerateEcP256DeriveKeyPair(session)),
                    "CKM_RSA_PKCS_OAEP" => KeepPublic(created, TestKeys.GenerateRsa2048KeyPair(session)),
                    _ => Keep(created, TestKeys.GenerateRsa2048SigningKeyPair(session)),
                };
                created.Add(key);

                using var scope = new MechanismParameterScope();
                CK_MECHANISM mech = new Mechanism(type).Marshal(scope, out _);
                Assert.True(mech.Parameter == IntPtr.Zero && (ulong)mech.ParameterLen == 0, "The mechanism was sent with a parameter.");
                string label = $"kl-no-parameter-{Guid.NewGuid():N}";
                CKR rv;
                string call;
                if (derive)
                {
                    using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                    using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
                    using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
                    using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
                    using var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label);
                    CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, valueLen, labelAttribute }.Select(a => a.DangerousCkAttribute)];
                    rv = lowLevel.C_DeriveKey(sid, in mech, (NativeCULong)key.ObjectId, template, out NativeCULong derived);
                    if (rv == CKR.CKR_OK)
                        created.Add(new ObjectHandle((ulong)derived));
                    call = "C_DeriveKey";
                    Assert.True(rv is CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_ARGUMENTS_BAD, $"{call}({type}) with no parameter returned {rv}.");
                    Assert.Empty(session.FindAllObjects([labelAttribute]));
                }
                else if (encrypt)
                {
                    rv = lowLevel.C_EncryptInit(sid, in mech, (NativeCULong)key.ObjectId);
                    call = "C_EncryptInit";
                }
                else
                {
                    rv = lowLevel.C_SignInit(sid, in mech, (NativeCULong)key.ObjectId);
                    call = "C_SignInit";
                }
                Assert.True(rv is CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_ARGUMENTS_BAD,
                    $"{call}({type}) with no parameter returned {rv}.");

                AssertTheSessionStillSigns(backend, lowLevel, sid, session);
            }
            finally
            {
                foreach (ObjectHandle handle in created)
                    session.DestroyObject(handle);
            }
        });
    }

    private static ObjectHandle Keep(List<ObjectHandle> created, (ObjectHandle Pub, ObjectHandle Priv) pair)
    {
        created.Add(pair.Pub);
        return pair.Priv;
    }

    private static ObjectHandle KeepPublic(List<ObjectHandle> created, (ObjectHandle Pub, ObjectHandle Priv) pair)
    {
        created.Add(pair.Priv);
        return pair.Pub;
    }

    // A DES3 session key with CKA_SIGN, from the token's own generator (so its parity is the token's), through
    // the raw dispatch: the policy refuses DES3.
    private static ObjectHandle GenerateDes3SigningKey(LowLevelPkcs11Library lowLevel, NativeCULong sid)
    {
        using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_DES3);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var scope = new MechanismParameterScope();
#pragma warning disable KLPKCS11009 // DES3 through the raw dispatch, which the policy does not see.
        CK_MECHANISM mech = new Mechanism(CKM.CKM_DES3_KEY_GEN).Marshal(scope, out _);
#pragma warning restore KLPKCS11009
        CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, sign }.Select(a => a.DangerousCkAttribute)];
        AssertOk(lowLevel.C_GenerateKey(sid, in mech, template, out NativeCULong key), "C_GenerateKey(CKM_DES3_KEY_GEN)");
        return new ObjectHandle((ulong)key);
    }

    // A P-256 session key pair whose private key has CKA_DERIVE.
    private static (ObjectHandle Pub, ObjectHandle Priv) GenerateEcP256DeriveKeyPair(Pkcs11SessionCore session)
    {
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var ecParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
        using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var deriveAttr = new ObjectAttribute(CKA.CKA_DERIVE, true);
        session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), [token, ecParams], [token, sensitive, deriveAttr], out ObjectHandle pub, out ObjectHandle priv);
        return (pub, priv);
    }

    // A 32-byte generic secret with CKA_DERIVE.
    private static ObjectHandle CreateDeriveKey(Pkcs11SessionCore session)
    {
        using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var deriveAttr = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        return session.CreateObject([keyClass, type, token, deriveAttr, attrValue]);
    }

    // The refusal left the session able to sign: C_SignInit(CKM_SHA256_HMAC) and C_Sign give the BCL's MAC, or,
    // on a token without that mechanism, C_Digest gives SHA-256.
    private static void AssertTheSessionStillSigns(IPkcs11Backend backend, LowLevelPkcs11Library lowLevel, NativeCULong sid, Pkcs11SessionCore session)
    {
        using var scope = new MechanismParameterScope();
        if (!backend.SupportedMechanisms.Contains(CKM.CKM_SHA256_HMAC))
        {
            CK_MECHANISM sha = new Mechanism(CKM.CKM_SHA256).Marshal(scope, out _);
            AssertOk(lowLevel.C_DigestInit(sid, in sha), "C_DigestInit(CKM_SHA256) after the refusal");
            byte[] digest = new byte[32];
            AssertOk(lowLevel.C_Digest(sid, Message, digest, lengthOnly: false, out _), "C_Digest after the refusal");
            Assert.Equal(SHA256.HashData(Message), digest);
            return;
        }
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        ObjectHandle key = CreateSigningKey(session, CKK.CKK_GENERIC_SECRET, rawKey);
        try
        {
            CK_MECHANISM hmac = new Mechanism(CKM.CKM_SHA256_HMAC).Marshal(scope, out _);
            AssertOk(lowLevel.C_SignInit(sid, in hmac, (NativeCULong)key.ObjectId), "C_SignInit(CKM_SHA256_HMAC) after the refusal");
            byte[] mac = new byte[32];
            AssertOk(lowLevel.C_Sign(sid, Message, mac, lengthOnly: false, out NativeCULong written), "C_Sign after the refusal");
            Assert.Equal(HMACSHA256.HashData(rawKey, Message), mac.AsSpan(0, (int)(ulong)written).ToArray());
        }
        finally { session.DestroyObject(key); }
    }

    // === A key length near CK_ULONG_MAX =====================================

    public static TheoryData<string> HugeValueLenCalls =>
    [
        "C_GenerateKey(CKM_AES_KEY_GEN) CK_ULONG_MAX", "C_GenerateKey(CKM_AES_KEY_GEN) CK_ULONG_MAX / 8 + 1",
        "C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN) CK_ULONG_MAX", "C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN) CK_ULONG_MAX / 8 + 1",
        "C_DeriveKey(CKM_SHA256_KEY_DERIVATION) CK_ULONG_MAX", "C_DeriveKey(CKM_SHA256_KEY_DERIVATION) CK_ULONG_MAX / 8 + 1",
        "C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA) CK_ULONG_MAX", "C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA) CK_ULONG_MAX / 8 + 1",
        "C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX", "C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX / 8 + 1",
    ];

    // A CKA_VALUE_LEN of CK_ULONG_MAX, or of CK_ULONG_MAX / 8 + 1, whose length in bits overflows a CK_ULONG, names a
    // key no token can make: C_GenerateKey and C_DeriveKey refuse it with CKR_ATTRIBUTE_VALUE_INVALID,
    // CKR_TEMPLATE_INCONSISTENT or CKR_KEY_SIZE_RANGE (§4.1, §5.1.6), and make nothing (found by label). A module
    // that multiplies or allocates by it without a check overflows, makes a key of another length, or ends the
    // test process. After pkcs11-check's derive_value_len probe (eae219ed). The session then still signs.
    internal static void Assert_HugeValueLen_IsRefused(IPkcs11Backend backend, string row)
    {
        int split = row.LastIndexOf(") ", StringComparison.Ordinal);
        string call = row[..(split + 1)];
        CKM type = Enum.Parse<CKM>(call[(call.IndexOf('(') + 1)..^1]);
        ulong max = UnmanagedMemory.NativeULongSize == 8 ? ulong.MaxValue : uint.MaxValue;
        ulong length = row.EndsWith("/ 8 + 1", StringComparison.Ordinal) ? max / 8 + 1 : max;
        bool derive = call.StartsWith("C_DeriveKey", StringComparison.Ordinal);
        if (derive)
            backend.RequireMechanismFlags(type, f => f.Derive, "CKF_DERIVE");
        else
            backend.RequireMechanism(type);
        if (type == CKM.CKM_ECDH1_DERIVE)
            backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        WithSession(backend, (lowLevel, sid, session) =>
        {
            var created = new List<ObjectHandle>();
            using var buffers = new NativeBuffers();
            try
            {
                string label = $"kl-huge-value-len-{Guid.NewGuid():N}";
                CKK keyType = type == CKM.CKM_AES_KEY_GEN ? CKK.CKK_AES : CKK.CKK_GENERIC_SECRET;
                using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var keyTypeAttr = new ObjectAttribute(CKA.CKA_KEY_TYPE, keyType);
                using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, length);
                using var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label);
                CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyTypeAttr, token, valueLen, labelAttribute }.Select(a => a.DangerousCkAttribute)];
                CKR rv;
                NativeCULong made;
                if (!derive)
                {
                    using var scope = new MechanismParameterScope();
                    CK_MECHANISM mech = new Mechanism(type).Marshal(scope, out _);
                    rv = lowLevel.C_GenerateKey(sid, in mech, template, out made);
                }
                else
                {
                    ObjectHandle baseKey;
                    Mechanism mechanism;
                    if (type == CKM.CKM_ECDH1_DERIVE)
                    {
                        baseKey = Keep(created, GenerateEcP256DeriveKeyPair(session));
                        using var peer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                        ECPoint q = peer.ExportParameters(includePrivateParameters: false).Q;
                        byte[] point = [0x04, .. q.X!, .. q.Y!];
                        var parameter = new CK_ECDH1_DERIVE_PARAMS
                        {
                            Kdf = (NativeCULong)(ulong)CKD.CKD_NULL,
                            PublicData = buffers.Of(point),
                            PublicDataLen = (NativeCULong)(ulong)point.Length,
                        };
                        mechanism = RawParameter.From(type, in parameter);
                    }
                    else
                    {
                        baseKey = CreateDeriveKey(session);
                        if (type == CKM.CKM_CONCATENATE_BASE_AND_DATA)
                        {
                            byte[] data = RandomNumberGenerator.GetBytes(16);
                            var parameter = new CK_KEY_DERIVATION_STRING_DATA { Data = buffers.Of(data), Len = (NativeCULong)(ulong)data.Length };
                            mechanism = RawParameter.From(type, in parameter);
                        }
                        else
                            mechanism = new Mechanism(type);
                    }
                    created.Add(baseKey);
                    using var scope = new MechanismParameterScope();
                    CK_MECHANISM mech = mechanism.Marshal(scope, out _);
                    rv = lowLevel.C_DeriveKey(sid, in mech, (NativeCULong)baseKey.ObjectId, template, out made);
                }
                string madeLength = "";
                if (rv == CKR.CKR_OK)
                {
                    created.Add(new ObjectHandle((ulong)made));
                    using var read = session.GetAttributeValue(new ObjectHandle((ulong)made), [CKA.CKA_VALUE_LEN]);
                    madeLength = $", a key of CKA_VALUE_LEN {read[0].GetValueAsUlong()}";
                }
                Assert.True(rv is CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT or CKR.CKR_KEY_SIZE_RANGE,
                    $"{call} with CKA_VALUE_LEN {length} returned {rv}{madeLength}.");
                Assert.Empty(session.FindAllObjects([labelAttribute]));
                AssertTheSessionStillSigns(backend, lowLevel, sid, session);
            }
            finally
            {
                foreach (ObjectHandle handle in created)
                    session.DestroyObject(handle);
            }
        });
    }

    // === Key generation outside the advertised sizes ========================

    public static TheoryData<string> KeySizesOutsideTheAdvertisedRange =>
        ["AES ulMinKeySize - 1", "AES ulMaxKeySize + 1", "RSA ulMinKeySize - 8", "RSA ulMaxKeySize + 8"];

    // C_GenerateKey(CKM_AES_KEY_GEN) of a CKA_VALUE_LEN one byte outside the [ulMinKeySize, ulMaxKeySize] the token
    // gives for the mechanism (bytes, for AES), and C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN) of a modulus eight
    // bits outside its range (bits, §6.1.4), are refused with CKR_KEY_SIZE_RANGE, CKR_ATTRIBUTE_VALUE_INVALID or
    // CKR_TEMPLATE_INCONSISTENT, and make nothing (found by label): the range MechanismInfo reports is the one the
    // token holds to. The AES rows run where the range is in bytes (min at least 2, max at most 64), the RSA rows
    // where it is in bits, with min above 512 and max at most 4096, so a token that took the size would not spend
    // minutes making it.
    internal static void Assert_KeyGeneration_OutsideTheAdvertisedRange_IsRefused(IPkcs11Backend backend, string row)
    {
        bool aes = row.StartsWith("AES", StringComparison.Ordinal);
        bool above = row.Contains("Max", StringComparison.Ordinal);
        CKM type = aes ? CKM.CKM_AES_KEY_GEN : CKM.CKM_RSA_PKCS_KEY_PAIR_GEN;
        backend.RequireMechanism(type);
        MechanismInfo info = backend.Library.GetSlotList().First(s => s.SlotId.Value == (ulong)backend.SlotId).GetMechanismInfo(type);
        if (aes)
            Assert.SkipUnless(above ? info.MaxKeySize is > 0 and <= 64 : info.MinKeySize >= 2,
                $"{type} reports [{info.MinKeySize}, {info.MaxKeySize}], not a range in bytes this row can step out of.");
        else
            Assert.SkipUnless(above ? info.MaxKeySize is > 512 and <= 4096 : info.MinKeySize > 512,
                $"{type} reports [{info.MinKeySize}, {info.MaxKeySize}] bits; the RSA rows need a minimum above 512 and a maximum of at most 4096.");
        ulong size = above ? info.MaxKeySize + (aes ? 1UL : 8UL) : info.MinKeySize - (aes ? 1UL : 8UL);
        WithSession(backend, (lowLevel, sid, session) =>
        {
            string label = $"kl-key-size-range-{Guid.NewGuid():N}";
            using var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var scope = new MechanismParameterScope();
            CK_MECHANISM mech = new Mechanism(type).Marshal(scope, out _);
            CKR rv;
            var made = new List<NativeCULong>();
            if (aes)
            {
                using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
                using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, size);
                using var encryptAttr = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
                CK_ATTRIBUTE[] template = [.. new[] { keyClass, keyType, token, valueLen, encryptAttr, labelAttribute }.Select(a => a.DangerousCkAttribute)];
                rv = lowLevel.C_GenerateKey(sid, in mech, template, out NativeCULong key);
                if (rv == CKR.CKR_OK)
                    made.Add(key);
            }
            else
            {
                using var bits = new ObjectAttribute(CKA.CKA_MODULUS_BITS, size);
                using var exponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, [0x01, 0x00, 0x01]);
                using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
                using var signAttr = new ObjectAttribute(CKA.CKA_SIGN, true);
                using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
                CK_ATTRIBUTE[] publicTemplate = [.. new[] { token, bits, exponent, verify, labelAttribute }.Select(a => a.DangerousCkAttribute)];
                CK_ATTRIBUTE[] privateTemplate = [.. new[] { token, signAttr, sensitive, labelAttribute }.Select(a => a.DangerousCkAttribute)];
                rv = lowLevel.C_GenerateKeyPair(sid, in mech, publicTemplate, privateTemplate, out NativeCULong pub, out NativeCULong priv);
                if (rv == CKR.CKR_OK)
                    made.AddRange([pub, priv]);
            }
            foreach (NativeCULong handle in made)
                lowLevel.C_DestroyObject(sid, handle);
            Assert.True(rv is CKR.CKR_KEY_SIZE_RANGE or CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT,
                $"{type} of {size} {(aes ? "bytes" : "bits")} (advertised [{info.MinKeySize}, {info.MaxKeySize}]) returned {rv}.");
            Assert.Empty(session.FindAllObjects([labelAttribute]));
        });
    }
}
