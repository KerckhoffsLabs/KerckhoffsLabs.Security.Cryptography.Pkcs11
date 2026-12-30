using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

// The CBC cases opt in to CKM_AES_CBC and CKM_AES_CBC_PAD on the session (UsePolicy), and the recover cases
// reach CKM_RSA_PKCS through the raw dispatch, which the compile-time policy analyzer cannot see, so its
// warnings are suppressed for this file only.
#pragma warning disable KLPKCS11008, KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>
/// The parts of the PKCS#11 operation contract this library builds on, checked on every real backend: the
/// two-call length convention and <c>CKR_BUFFER_TOO_SMALL</c> (§5.2), the multi-part paths the session's
/// stream overloads drive, and the operation ending on an error so that the next <c>C_*Init</c> succeeds.
/// </summary>
/// <remarks>
/// Each case is a regression test for a class of module bug found and fixed in a real token: a
/// <c>C_DecryptFinal</c> that reported a zero length and then wrote the CBC-PAD tail into the caller's
/// empty buffer; a short-buffer <c>C_Sign</c> that answered <c>CKR_FUNCTION_FAILED</c> and lost the
/// operation; operations left active after a refused <c>C_VerifyFinal</c> or a failed decryption, so the next
/// Init answered <c>CKR_OPERATION_ACTIVE</c>; and multi-part digests and MACs that hard-coded one hash or
/// failed at <c>C_*Update</c>. The public adapters buffer and make one single-part call, so these paths are
/// reached through <see cref="Pkcs11SessionCore"/>'s stream overloads or the raw dispatch.
/// </remarks>
internal static class OperationContractTestCases
{
    private static readonly byte[] Message = "the quick brown fox jumps over the lazy dog, twice over."u8.ToArray();

    private static CK_MECHANISM Marshal(MechanismParameterScope scope, Mechanism m) => m.Marshal(scope, out _);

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

    private delegate CKR KeyedInit(NativeCULong session, in CK_MECHANISM mechanism, NativeCULong key);

    private static CKR Init(KeyedInit init, NativeCULong sid, Mechanism mechanism, ObjectHandle key)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = Marshal(scope, mechanism);
        return init(sid, in mech, (NativeCULong)key.ObjectId);
    }

    private static CKR DigestInit(LowLevelPkcs11Library lowLevel, NativeCULong sid, CKM mechanism)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = Marshal(scope, new Mechanism(mechanism));
        return lowLevel.C_DigestInit(sid, in mech);
    }

    // === Multi-part CBC-PAD decryption ======================================

    // C_DecryptFinal carries the plaintext tail CBC-PAD holds back. The stream overload asks for its length
    // and allocates what was reported, the call pattern that overflowed a module answering 0 to the query.
    internal static void Assert_CbcPad_MultipartDecrypt_MatchesBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_CBC_PAD, f => f.Decrypt, "CKF_DECRYPT");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                using var aes = Aes.Create();
                aes.Key = rawKey;
                foreach (int length in (int[])[1, 15, 16, 17, 31, 33])
                {
                    byte[] plaintext = Message.AsSpan(0, length).ToArray();
                    byte[] iv = RandomNumberGenerator.GetBytes(16);
                    byte[] ciphertext = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
                    var mechanism = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);

                    // Whole blocks per C_DecryptUpdate: NSS refuses a CBC-PAD part that is not a multiple of
                    // the block size with CKR_ENCRYPTED_DATA_LEN_RANGE.
                    foreach (int bufferLength in (int[])[16, 32, 48, 64])
                    {
                        using var input = new MemoryStream(ciphertext);
                        using var output = new MemoryStream();
                        session.Decrypt(mechanism, key, input, output, bufferLength);
                        Assert.True(plaintext.AsSpan().SequenceEqual(output.ToArray()),
                            $"{length}-byte plaintext decrypted in {bufferLength}-byte pieces");
                    }

                    // Raw: every block through C_DecryptUpdate, then the length query and the tail.
                    AssertOk(Init(lowLevel.C_DecryptInit, sid, mechanism, key), "DecryptInit");
                    byte[] part = new byte[ciphertext.Length];
                    AssertOk(lowLevel.C_DecryptUpdate(sid, ciphertext, part, lengthOnly: false, out NativeCULong partLen), "DecryptUpdate");
                    AssertOk(lowLevel.C_DecryptFinal(sid, [], lengthOnly: true, out NativeCULong reported), "DecryptFinal (length query)");
                    int tail = length - (int)partLen;
                    Assert.True((int)reported >= tail, $"C_DecryptFinal reported {reported} bytes for a {tail}-byte tail.");
                    byte[] last = new byte[(int)reported];
                    AssertOk(lowLevel.C_DecryptFinal(sid, last, lengthOnly: false, out NativeCULong lastLen), "DecryptFinal");
                    byte[] whole = [.. part.AsSpan(0, (int)partLen), .. last.AsSpan(0, (int)lastLen)];
                    Assert.Equal(plaintext, whole);
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // Multi-part CBC-PAD encryption: C_EncryptUpdate in pieces that are not whole blocks, then C_EncryptFinal,
    // whose length query covers the padded last block (16 bytes for a plaintext of whole blocks) and whose
    // output completes the BCL's PKCS#7 CBC ciphertext.
    internal static void Assert_CbcPad_MultipartEncrypt_MatchesBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_CBC_PAD, f => f.Encrypt, "CKF_ENCRYPT");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                using var aes = Aes.Create();
                aes.Key = rawKey;
                foreach (int length in (int[])[1, 15, 16, 17, 32, 33, 48])
                {
                    byte[] plaintext = RandomNumberGenerator.GetBytes(length);
                    byte[] iv = RandomNumberGenerator.GetBytes(16);
                    byte[] expected = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);

                    InputsOnFailure.Run(() =>
                    {
                        AssertOk(Init(lowLevel.C_EncryptInit, sid, new Mechanism(CKM.CKM_AES_CBC_PAD, iv), key), "EncryptInit");
                        using var output = new MemoryStream();
                        byte[] part = new byte[64];
                        for (int offset = 0; offset < length; offset += 7)
                        {
                            ReadOnlySpan<byte> piece = plaintext.AsSpan(offset, Math.Min(7, length - offset));
                            AssertOk(lowLevel.C_EncryptUpdate(sid, piece, part, lengthOnly: false, out NativeCULong n), "EncryptUpdate");
                            output.Write(part, 0, (int)n);
                        }
                        AssertOk(lowLevel.C_EncryptFinal(sid, [], lengthOnly: true, out NativeCULong reported), "EncryptFinal (length query)");
                        int tail = expected.Length - (int)output.Length;
                        Assert.True((int)reported >= tail, $"C_EncryptFinal reported {reported} bytes for a {tail}-byte last part of {length} bytes of plaintext.");
                        byte[] last = new byte[(int)reported];
                        AssertOk(lowLevel.C_EncryptFinal(sid, last, lengthOnly: false, out NativeCULong lastLen), "EncryptFinal");
                        Assert.True((int)lastLen == tail, $"C_EncryptFinal of {length} bytes of plaintext wrote {lastLen} bytes for a {tail}-byte last part.");
                        output.Write(last, 0, (int)lastLen);
                        Assert.Equal(expected, output.ToArray());
                    }, ("plaintext", plaintext), ("iv", iv));
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // === Multi-part AES-GCM ===================================================

    public static TheoryData<int> GcmPieceLengths => [1, 15, 17, 4097];

    // AES-GCM fed through several C_EncryptUpdate (C_DecryptUpdate) calls of the same odd length, none of them a
    // whole number of blocks, and a shorter last one, then C_EncryptFinal (C_DecryptFinal), gives the BCL's
    // ciphertext and tag (plaintext) whatever the module releases at each update (§6.13.2). A module that loses
    // or repeats the partial block it carries from one update to the next gives another result.
    internal static void Assert_AesGcm_MultipartInOddPieces_MatchesBcl(IPkcs11Backend backend, int piece)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_GCM, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        if (!backend.SupportsMultipartAesGcm)
            Assert.Skip("Backend runs CKM_AES_GCM single-part only.");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                byte[] plaintext = RandomNumberGenerator.GetBytes(3 * piece + 2);
                byte[] nonce = RandomNumberGenerator.GetBytes(12);
                byte[] aad = "multi-part header"u8.ToArray();
                using var aes = new AesGcm(rawKey, 16);
                byte[] ciphertext = new byte[plaintext.Length];
                byte[] tag = new byte[16];
                aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                var mechanism = new Mechanism(CKM.CKM_AES_GCM, new CkmAesGcmParams(nonce, aad, 128));

                AssertOk(Init(lowLevel.C_EncryptInit, sid, mechanism, key), "EncryptInit");
                byte[] encrypted = InPieces(plaintext, piece,
                    (part, output) => (lowLevel.C_EncryptUpdate(sid, part, output, lengthOnly: false, out NativeCULong n), n),
                    output => (lowLevel.C_EncryptFinal(sid, output, lengthOnly: false, out NativeCULong n), n), "Encrypt");
                Assert.Equal([.. ciphertext, .. tag], encrypted);

                AssertOk(Init(lowLevel.C_DecryptInit, sid, mechanism, key), "DecryptInit");
                byte[] decrypted = InPieces([.. ciphertext, .. tag], piece,
                    (part, output) => (lowLevel.C_DecryptUpdate(sid, part, output, lengthOnly: false, out NativeCULong n), n),
                    output => (lowLevel.C_DecryptFinal(sid, output, lengthOnly: false, out NativeCULong n), n), "Decrypt");
                Assert.Equal(plaintext, decrypted);
            }
            finally { session.DestroyObject(key); }
        });
    }

    private delegate (CKR rv, NativeCULong length) UpdateCall(ReadOnlySpan<byte> part, Span<byte> output);

    private delegate (CKR rv, NativeCULong length) FinalOnlyCall(Span<byte> output);

    // Feeds input to update in pieces of the length given, then calls final, each into a buffer that holds the
    // whole input and a tag, and returns what they wrote.
    private static byte[] InPieces(byte[] input, int piece, UpdateCall update, FinalOnlyCall final, string what)
    {
        using var output = new MemoryStream();
        byte[] buffer = new byte[input.Length + 32];
        for (int offset = 0; offset < input.Length; offset += piece)
        {
            var (rv, n) = update(input.AsSpan(offset, Math.Min(piece, input.Length - offset)), buffer);
            AssertOk(rv, $"{what}Update of bytes {offset}.. in pieces of {piece}");
            output.Write(buffer, 0, (int)n);
        }
        var (finalRv, last) = final(buffer);
        AssertOk(finalRv, $"{what}Final after pieces of {piece}");
        output.Write(buffer, 0, (int)last);
        return output.ToArray();
    }

    // === AES-CTR length queries ================================================

    // AES-CTR is a stream cipher: the length queries (pOutput NULL) of a single-part C_Encrypt and C_Decrypt
    // answer CKR_OK with no less than the input's length (§5.2), and the call into a buffer of the input's
    // length gives the keystream XOR, here checked against a counter built from the BCL's AES-ECB (a 128-bit
    // big-endian counter, CK_AES_CTR_PARAMS.ulCounterBits = 128, §6.11).
    internal static void Assert_AesCtr_LengthQuery_ReportsTheInputLength(IPkcs11Backend backend)
    {
        backend.RequireMechanismFlags(CKM.CKM_AES_CTR, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                byte[] counter = RandomNumberGenerator.GetBytes(16);
                counter[15] = 0xFE; // the counter carries into the next byte within the message
                byte[] parameter = new byte[System.Runtime.CompilerServices.Unsafe.SizeOf<NativeCULong>() + 16];
                if (parameter.Length == 24)
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(parameter, 128);
                else
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(parameter, 128);
                counter.CopyTo(parameter, parameter.Length - 16);
                var mechanism = new Mechanism(CKM.CKM_AES_CTR, parameter);
                byte[] expected = AesCtr(rawKey, counter, Message);

                foreach (bool encrypt in (bool[])[true, false])
                {
                    string op = encrypt ? "C_Encrypt" : "C_Decrypt";
                    byte[] input = encrypt ? Message : expected;
                    byte[] result = encrypt ? expected : Message;
                    AssertOk(Init(encrypt ? lowLevel.C_EncryptInit : lowLevel.C_DecryptInit, sid, mechanism, key), op + "Init");
                    CKR rv = encrypt
                        ? lowLevel.C_Encrypt(sid, input, [], lengthOnly: true, out NativeCULong reported)
                        : lowLevel.C_Decrypt(sid, input, [], lengthOnly: true, out reported);
                    AssertOk(rv, op + " (length query)");
                    Assert.True((ulong)reported >= (ulong)input.Length, $"The AES-CTR {op} length query reported {reported} bytes for {input.Length} bytes.");
                    byte[] output = new byte[input.Length];
                    rv = encrypt
                        ? lowLevel.C_Encrypt(sid, input, output, lengthOnly: false, out NativeCULong written)
                        : lowLevel.C_Decrypt(sid, input, output, lengthOnly: false, out written);
                    AssertOk(rv, $"{op} into {input.Length} bytes");
                    Assert.Equal(result, output.AsSpan(0, (int)written).ToArray());
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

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

    // === CKR_BUFFER_TOO_SMALL ================================================

    public static TheoryData<string> BufferTooSmallOperations =>
        ["ECDSA-P256", "RSA-PSS-SHA256", "RSA-OAEP-SHA256", "Ed25519", "Ed448", "ML-DSA-44", "RSA sign-recover", "RSA verify-recover",
         "SHA-256 digest", "AES-CBC-PAD decrypt", "AES-CBC-PAD decrypt update", "AES-KW decrypt", "AES-KWP decrypt",
         "AES-CBC-PAD encrypt", "RSA-OAEP-SHA256 encrypt", "HMAC-SHA256", "AES-CMAC", "AES-KW wrap"];

    // A single-part call with a 1-byte buffer must answer CKR_BUFFER_TOO_SMALL (§5.2), report a length the
    // caller can act on, and keep the operation for the retry. Two recorded deviations are tolerated, as the
    // library tolerates them: a module that reports no length (leaves the caller's in place, as opencryptoki
    // does, or answers 0, as NSS does), so that the caller asks again, and one that ends the operation on the
    // error (NSS), so that the caller starts it again. Anything else, CKR_FUNCTION_FAILED included, fails.
    internal static void Assert_SingleCall_BufferTooSmall_ReportsAUsableLength(IPkcs11Backend backend, string operation)
    {
        CKM[] needed = operation switch
        {
            "ECDSA-P256" => [CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA],
            "RSA-PSS-SHA256" => [CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_SHA256_RSA_PKCS_PSS],
            "Ed25519" or "Ed448" => [CKM.CKM_EC_EDWARDS_KEY_PAIR_GEN, CKM.CKM_EDDSA],
            "ML-DSA-44" => [CKM.CKM_ML_DSA_KEY_PAIR_GEN, CKM.CKM_ML_DSA],
            "RSA sign-recover" or "RSA verify-recover" => [],
            "SHA-256 digest" => [CKM.CKM_SHA256],
            "AES-CBC-PAD decrypt" or "AES-CBC-PAD decrypt update" => [],
            "AES-KW decrypt" or "AES-KWP decrypt" => [],
            "AES-CBC-PAD encrypt" => [],
            "HMAC-SHA256" => [CKM.CKM_SHA256_HMAC],
            "AES-CMAC" => [CKM.CKM_AES_CMAC],
            "AES-KW wrap" => [CKM.CKM_AES_KEY_WRAP],
            _ => [CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP],
        };
        backend.RequireMechanisms(needed);
        if (operation == "AES-CBC-PAD encrypt")
            backend.RequireMechanismFlags(CKM.CKM_AES_CBC_PAD, f => f.Encrypt, "CKF_ENCRYPT");
        if (operation == "RSA-OAEP-SHA256 encrypt")
            backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS_OAEP, f => f.Encrypt, "CKF_ENCRYPT");
        if (operation == "AES-KW wrap")
            backend.RequireMechanismFlags(CKM.CKM_AES_KEY_WRAP, f => f.Wrap, "CKF_WRAP");
        // The symmetric rows decrypt through C_Decrypt (C_DecryptUpdate), so they need the mechanism for
        // CKF_DECRYPT; the key-wrap ones also for CKF_ENCRYPT, which makes their ciphertext.
        if (operation.StartsWith("AES-CBC-PAD", StringComparison.Ordinal))
            backend.RequireMechanismFlags(CKM.CKM_AES_CBC_PAD, f => f.Decrypt, "CKF_DECRYPT");
        if (operation is "AES-KW decrypt" or "AES-KWP decrypt")
            backend.RequireMechanismFlags(operation == "AES-KW decrypt" ? CKM.CKM_AES_KEY_WRAP : CKM.CKM_AES_KEY_WRAP_KWP,
                f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        // The recover rows (C_SignRecover, C_VerifyRecover: §5.13.6, §5.15.6 follow §5.2) run where CKM_RSA_PKCS
        // has CKF_SIGN_RECOVER or CKF_VERIFY_RECOVER, with an imported key, so that the result is the BCL's.
        if (operation is "RSA sign-recover" or "RSA verify-recover")
        {
            bool sign = operation == "RSA sign-recover";
            backend.RequireMechanismFlags(CKM.CKM_RSA_PKCS, f => sign ? f.SignRecover : f.VerifyRecover, sign ? "CKF_SIGN_RECOVER" : "CKF_VERIFY_RECOVER");
        }

        WithSession(backend, (lowLevel, sid, session) =>
        {
            byte[] digest = SHA256.HashData(Message);
            switch (operation)
            {
                case "ECDSA-P256":
                    {
                        var (pub, priv) = TestKeys.GenerateEcP256KeyPair(session);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_ECDSA);
                            byte[] signature = SignWithAShortBufferFirst(lowLevel, sid, mechanism, priv, digest, 64);
                            Assert.True(session.Verify(mechanism, pub, digest, signature));
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
                case "Ed25519":
                case "Ed448":
                    {
                        var (pub, priv) = operation == "Ed25519" ? TestKeys.GenerateEd25519KeyPair(session) : TestKeys.GenerateEd448KeyPair(session);
                        try
                        {
                            // A bare CKM_EDDSA is not taken for Ed448 everywhere; the pure-EdDSA parameters are.
                            var mechanism = operation == "Ed25519" ? new Mechanism(CKM.CKM_EDDSA) : new Mechanism(CKM.CKM_EDDSA, new CkmEddsaParams(phFlag: false));
                            byte[] signature = SignWithAShortBufferFirst(lowLevel, sid, mechanism, priv, Message, operation == "Ed25519" ? 64 : 114);
                            Assert.True(session.Verify(mechanism, pub, Message, signature));
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
                case "ML-DSA-44":
                    {
                        var (pub, priv) = TestKeys.GenerateMlDsaKeyPair(session, CkpMlDsa.CKP_ML_DSA_44);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_ML_DSA);
                            byte[] signature = SignWithAShortBufferFirst(lowLevel, sid, mechanism, priv, Message, 2420);
                            Assert.True(session.Verify(mechanism, pub, Message, signature));
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
                case "SHA-256 digest":
                    {
                        byte[] digested = RunWithAShortBufferFirst(
                            () => DigestInit(lowLevel, sid, CKM.CKM_SHA256),
                            (buffer, lengthOnly) => (lowLevel.C_Digest(sid, Message, buffer, lengthOnly, out NativeCULong n), n),
                            32);
                        Assert.Equal(SHA256.HashData(Message), digested);
                        break;
                    }
                case "AES-CBC-PAD decrypt":
                case "AES-CBC-PAD decrypt update":
                    {
                        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
                        ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
                        try
                        {
                            // 48 bytes of ciphertext, 43 of plaintext.
                            byte[] plaintext = Message.AsSpan(0, 43).ToArray();
                            byte[] iv = RandomNumberGenerator.GetBytes(16);
                            using var aes = Aes.Create();
                            aes.Key = rawKey;
                            byte[] ciphertext = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
                            var mechanism = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);
                            byte[] recovered = operation == "AES-CBC-PAD decrypt"
                                ? RunWithAShortBufferFirst(
                                    () => Init(lowLevel.C_DecryptInit, sid, mechanism, key),
                                    (buffer, lengthOnly) => (lowLevel.C_Decrypt(sid, ciphertext, buffer, lengthOnly, out NativeCULong n), n),
                                    plaintext.Length)
                                : DecryptUpdateWithAShortBufferFirst(lowLevel, sid, () => Init(lowLevel.C_DecryptInit, sid, mechanism, key), ciphertext);
                            Assert.Equal(plaintext, recovered);
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "AES-KW decrypt":
                case "AES-KWP decrypt":
                    {
                        ObjectHandle key = TestKeys.CreateAes256Key(session, RandomNumberGenerator.GetBytes(32));
                        try
                        {
                            // A 32-byte key value, what a key-wrap decryption returns.
                            var mechanism = new Mechanism(operation == "AES-KW decrypt" ? CKM.CKM_AES_KEY_WRAP : CKM.CKM_AES_KEY_WRAP_KWP);
                            byte[] plaintext = RandomNumberGenerator.GetBytes(32);
                            AssertOk(Init(lowLevel.C_EncryptInit, sid, mechanism, key), "EncryptInit");
                            byte[] wrapped = new byte[64];
                            AssertOk(lowLevel.C_Encrypt(sid, plaintext, wrapped, lengthOnly: false, out NativeCULong wrappedLen), "Encrypt");
                            byte[] ciphertext = wrapped.AsSpan(0, (int)wrappedLen).ToArray();
                            byte[] recovered = RunWithAShortBufferFirst(
                                () => Init(lowLevel.C_DecryptInit, sid, mechanism, key),
                                (buffer, lengthOnly) => (lowLevel.C_Decrypt(sid, ciphertext, buffer, lengthOnly, out NativeCULong n), n),
                                plaintext.Length);
                            Assert.Equal(plaintext, recovered);
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "RSA sign-recover":
                case "RSA verify-recover":
                    {
                        using var rsa = RSA.Create(2048);
                        var (pub, priv) = TestKeys.ImportRsaRecoveryKeyPair(session, rsa);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_RSA_PKCS);
                            byte[] data = TestKeys.Sha256DigestInfo(Message);
                            byte[] signature = rsa.SignData(Message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                            byte[] result = operation == "RSA sign-recover"
                                ? RunWithAShortBufferFirst(
                                    () => Init(lowLevel.C_SignRecoverInit, sid, mechanism, priv),
                                    (buffer, lengthOnly) => (lowLevel.C_SignRecover(sid, data, buffer, lengthOnly, out NativeCULong n), n),
                                    signature.Length)
                                : RunWithAShortBufferFirst(
                                    () => Init(lowLevel.C_VerifyRecoverInit, sid, mechanism, pub),
                                    (buffer, lengthOnly) => (lowLevel.C_VerifyRecover(sid, signature, buffer, lengthOnly, out NativeCULong n), n),
                                    data.Length);
                            Assert.Equal(operation == "RSA sign-recover" ? signature : data, result);
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
                case "AES-CBC-PAD encrypt":
                    {
                        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
                        ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
                        try
                        {
                            byte[] iv = RandomNumberGenerator.GetBytes(16);
                            using var aes = Aes.Create();
                            aes.Key = rawKey;
                            byte[] expected = aes.EncryptCbc(Message, iv, PaddingMode.PKCS7);
                            var mechanism = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);
                            Assert.Equal(expected, RunWithAShortBufferFirst(
                                () => Init(lowLevel.C_EncryptInit, sid, mechanism, key),
                                (buffer, lengthOnly) => (lowLevel.C_Encrypt(sid, Message, buffer, lengthOnly, out NativeCULong n), n),
                                expected.Length));
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "RSA-OAEP-SHA256 encrypt":
                    {
                        var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_RSA_PKCS_OAEP, new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256));
                            OrSkipIfOaepHashUnsupported(() => session.Encrypt(mechanism, pub, Message));
                            byte[] ciphertext = RunWithAShortBufferFirst(
                                () => Init(lowLevel.C_EncryptInit, sid, mechanism, pub),
                                (buffer, lengthOnly) => (lowLevel.C_Encrypt(sid, Message, buffer, lengthOnly, out NativeCULong n), n),
                                256);
                            Assert.Equal(Message, session.Decrypt(mechanism, priv, ciphertext));
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
                case "HMAC-SHA256":
                    {
                        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
                        ObjectHandle key = TestKeys.CreateGenericSecretKey(session, rawKey);
                        try
                        {
                            byte[] mac = SignWithAShortBufferFirst(lowLevel, sid, new Mechanism(CKM.CKM_SHA256_HMAC), key, Message, 32);
                            Assert.Equal(HMACSHA256.HashData(rawKey, Message), mac);
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "AES-CMAC":
                    {
                        ObjectHandle key = CreateAesMacKey(session, RandomNumberGenerator.GetBytes(32));
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_AES_CMAC);
                            byte[] mac = SignWithAShortBufferFirst(lowLevel, sid, mechanism, key, Message, 16);
                            Assert.True(session.Verify(mechanism, key, Message, mac));
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "AES-KW wrap":
                    {
                        // C_WrapKey has no Init: each call is the whole operation.
                        ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, RandomNumberGenerator.GetBytes(32));
                        ObjectHandle target = TestKeys.ImportExtractableAesKey(session, RandomNumberGenerator.GetBytes(32));
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_AES_KEY_WRAP);
                            byte[] wrapped = RunWithAShortBufferFirst(
                                () => CKR.CKR_OK,
                                (buffer, lengthOnly) =>
                                {
                                    using var scope = new MechanismParameterScope();
                                    CK_MECHANISM mech = Marshal(scope, mechanism);
                                    CKR rv = lowLevel.C_WrapKey(sid, in mech, (NativeCULong)kek.ObjectId, (NativeCULong)target.ObjectId, buffer, lengthOnly, out NativeCULong n);
                                    return (rv, n);
                                },
                                40);
                            Assert.Equal(session.WrapKey(mechanism, kek, target), wrapped);
                        }
                        finally { session.DestroyObject(target); session.DestroyObject(kek); }
                        break;
                    }
                case "RSA-PSS-SHA256":
                    {
                        var (pub, priv) = TestKeys.GenerateRsa2048SigningKeyPair(session);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_SHA256_RSA_PKCS_PSS, new CkmRsaPkcsPssParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256, 32));
                            byte[] signature = SignWithAShortBufferFirst(lowLevel, sid, mechanism, priv, Message, 256);
                            Assert.True(session.Verify(mechanism, pub, Message, signature));
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
                default:
                    {
                        var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_RSA_PKCS_OAEP, new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256));
                            byte[] plaintext = Message.AsSpan(0, 29).ToArray();
                            byte[] ciphertext = OrSkipIfOaepHashUnsupported(() => session.Encrypt(mechanism, pub, plaintext));
                            byte[] recovered = RunWithAShortBufferFirst(
                                () => Init(lowLevel.C_DecryptInit, sid, mechanism, priv),
                                (buffer, lengthOnly) => (lowLevel.C_Decrypt(sid, ciphertext, buffer, lengthOnly, out NativeCULong n), n),
                                plaintext.Length);
                            Assert.Equal(plaintext, recovered);
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
            }
        });
    }

    // An AES key for CKM_AES_CMAC.
    private static ObjectHandle CreateAesMacKey(Pkcs11SessionCore session, byte[] rawKey)
    {
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var value = new ObjectAttribute(CKA.CKA_VALUE, rawKey);
        return session.CreateObject([cls, type, token, sign, verify, value]);
    }

    private static byte[] SignWithAShortBufferFirst(
        LowLevelPkcs11Library lowLevel, NativeCULong sid, Mechanism mechanism, ObjectHandle key, byte[] data, int length) =>
        RunWithAShortBufferFirst(
            () => Init(lowLevel.C_SignInit, sid, mechanism, key),
            (buffer, lengthOnly) => (lowLevel.C_Sign(sid, data, buffer, lengthOnly, out NativeCULong n), n),
            length);

    private delegate (CKR rv, NativeCULong length) SingleCall(Span<byte> buffer, bool lengthOnly);

    // C_DecryptUpdate of a whole ciphertext into a 1-byte buffer (§5.2 applies to it as to C_Decrypt): a module
    // may hold every block back and answer CKR_OK with nothing, or answer CKR_BUFFER_TOO_SMALL with what it
    // needs and keep the operation; either way it writes nothing past the buffer, and the update and the final
    // then give the plaintext.
    private static byte[] DecryptUpdateWithAShortBufferFirst(LowLevelPkcs11Library lowLevel, NativeCULong sid, Func<CKR> init, byte[] ciphertext)
    {
        AssertOk(init(), "DecryptInit");
        byte[] guarded = new byte[1 + ciphertext.Length + Guard];
        guarded.AsSpan().Fill(Canary);
        CKR rv = lowLevel.C_DecryptUpdate(sid, ciphertext, guarded.AsSpan(0, 1), lengthOnly: false, out NativeCULong reported);
        int past = guarded.AsSpan(1).IndexOfAnyExcept(Canary);
        Assert.True(past < 0, $"C_DecryptUpdate of {ciphertext.Length} bytes into a 1-byte buffer (it returned {rv}) wrote past it, at byte {1 + past}.");
        byte[] updated;
        if (rv == CKR.CKR_OK)
        {
            updated = guarded.AsSpan(0, (int)reported).ToArray();
        }
        else
        {
            Assert.True(rv == CKR.CKR_BUFFER_TOO_SMALL, $"C_DecryptUpdate of {ciphertext.Length} bytes into a 1-byte buffer returned {rv}.");
            byte[] buffer = new byte[Math.Max((int)(ulong)reported, ciphertext.Length)];
            AssertOk(lowLevel.C_DecryptUpdate(sid, ciphertext, buffer, lengthOnly: false, out NativeCULong written),
                $"C_DecryptUpdate into {buffer.Length} bytes (CKR_BUFFER_TOO_SMALL reported {reported})");
            updated = buffer.AsSpan(0, (int)written).ToArray();
        }
        byte[] last = new byte[ciphertext.Length];
        AssertOk(lowLevel.C_DecryptFinal(sid, last, lengthOnly: false, out NativeCULong lastLen), "DecryptFinal");
        return [.. updated, .. last.AsSpan(0, (int)lastLen)];
    }

    private const int Guard = 64;
    private const byte Canary = 0xA5;

    // How far past the result a reported length may go: a module may report a bound (the modulus for an RSA
    // decryption, the ciphertext for CBC-PAD), not an exact length; a length past this is not one to allocate.
    private const int MaxLengthSlack = 4096;

    // The 1-byte buffer is the start of a larger one, room for the whole result and more, whose other bytes
    // must come back as they were: a module that ignores the declared length writes into memory this case
    // owns rather than past an allocation.
    private static byte[] RunWithAShortBufferFirst(Func<CKR> init, SingleCall call, int length)
    {
        AssertOk(init(), "Init");
        byte[] guarded = new byte[1 + length + Guard];
        guarded.AsSpan().Fill(Canary);
        Span<byte> tiny = guarded.AsSpan(0, 1);
        var (rv, reported) = call(tiny, false);
        int past = guarded.AsSpan(1).IndexOfAnyExcept(Canary);
        Assert.True(past < 0, $"A call with a 1-byte buffer for a {length}-byte result (it returned {rv}) wrote past it, at byte {1 + past}.");
        Assert.True(rv == CKR.CKR_BUFFER_TOO_SMALL, $"A 1-byte buffer for a {length}-byte result returned {rv}.");
        // At least the result (or no length), and not more than a caller could sensibly allocate for it.
        Assert.True(((ulong)reported >= (ulong)length && (ulong)reported <= (ulong)(length + MaxLengthSlack)) || (ulong)reported <= (ulong)tiny.Length,
            $"CKR_BUFFER_TOO_SMALL reported {reported} bytes for a {length}-byte result.");

        if ((ulong)reported <= (ulong)tiny.Length)
        {
            // No length reported: ask for it, as the library does.
            (rv, reported) = CallAgain(init, () => call([], true));
            AssertOk(rv, "the length query");
            Assert.True((ulong)reported >= (ulong)length && (ulong)reported <= (ulong)(length + MaxLengthSlack),
                $"The length query reported {reported} bytes for a {length}-byte result.");
        }
        byte[] buffer = new byte[Math.Max((int)(ulong)reported, length)];
        (rv, NativeCULong written) = CallAgain(init, () => call(buffer, false));
        AssertOk(rv, $"the call with a {buffer.Length}-byte buffer (CKR_BUFFER_TOO_SMALL reported {reported})");
        return buffer.AsSpan(0, (int)written).ToArray();
    }

    // A module that ended the operation on CKR_BUFFER_TOO_SMALL answers the next call with
    // CKR_OPERATION_NOT_INITIALIZED; the operation is started again for it.
    private static (CKR rv, NativeCULong length) CallAgain(Func<CKR> init, Func<(CKR rv, NativeCULong length)> call)
    {
        var result = call();
        if (result.rv != CKR.CKR_OPERATION_NOT_INITIALIZED)
            return result;
        AssertOk(init(), "Init (again)");
        return call();
    }

    // === The session after an error ==========================================

    public static TheoryData<string> FailingOperations => ["AES-CBC partial block", "HMAC wrong MAC", "RSA-OAEP tampered", "AES-KWP corrupted"];

    // An operation that fails part-way leaves the session usable: the same kind of operation then succeeds
    // on it. PKCS#11 has the error end the operation (§5.2); where a module keeps it active, the library
    // cancels it with C_SessionCancel. A module that kept it active and could not cancel it failed the next
    // C_*Init with CKR_OPERATION_ACTIVE.
    internal static void Assert_Operation_AfterAnError_TheSessionStaysUsable(IPkcs11Backend backend, string failure)
    {
        CKM[] needed = failure switch
        {
            "AES-CBC partial block" => [CKM.CKM_AES_CBC],
            "HMAC wrong MAC" => [CKM.CKM_SHA256_HMAC],
            "AES-KWP corrupted" => [CKM.CKM_AES_KEY_WRAP_KWP],
            _ => [CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP],
        };
        backend.RequireMechanisms(needed);
        if (failure == "AES-KWP corrupted")
            backend.RequireMechanismFlags(CKM.CKM_AES_KEY_WRAP_KWP, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");

        WithSession(backend, (lowLevel, sid, session) =>
        {
            switch (failure)
            {
                case "AES-CBC partial block":
                    {
                        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
                        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
                        byte[] iv = RandomNumberGenerator.GetBytes(16);
                        ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_AES_CBC, iv);
                            // One and a half blocks: C_DecryptFinal (or the update) refuses the partial block.
                            using (var input = new MemoryStream(new byte[24]))
                            using (var output = new MemoryStream())
                                Assert.ThrowsAny<CryptographicException>(() => session.Decrypt(mechanism, key, input, output, bufferLength: 16));

                            using var aes = Aes.Create();
                            aes.Key = rawKey;
                            byte[] block = RandomNumberGenerator.GetBytes(16);
                            Assert.Equal(block, session.Decrypt(mechanism, key, aes.EncryptCbc(block, iv, PaddingMode.None)));
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "HMAC wrong MAC":
                    {
                        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
                        ObjectHandle key = TestKeys.CreateGenericSecretKey(session, rawKey);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_SHA256_HMAC);
                            byte[] mac = HMACSHA256.HashData(rawKey, Message);
                            byte[] wrong = (byte[])mac.Clone();
                            wrong[0] ^= 0x01;

                            using (var input = new MemoryStream(Message))
                                Assert.False(session.Verify(mechanism, key, input, wrong, bufferLength: 7));
                            using (var input = new MemoryStream(Message))
                                Assert.True(session.Verify(mechanism, key, input, mac, bufferLength: 7));
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                case "AES-KWP corrupted":
                    {
                        // A CKM_AES_KEY_WRAP_KWP C_Decrypt of a 40-byte blob whose integrity check fails, into the
                        // 32 bytes (its length less 8) a caller would give it, at the start of a larger buffer: the
                        // module refuses it and writes nothing past the 32 bytes (opencryptoki with OpenSSL 4 did).
                        ObjectHandle key = TestKeys.CreateAes256Key(session, RandomNumberGenerator.GetBytes(32));
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_AES_KEY_WRAP_KWP);
                            byte[] plaintext = RandomNumberGenerator.GetBytes(32);
                            AssertOk(Init(lowLevel.C_EncryptInit, sid, mechanism, key), "EncryptInit");
                            byte[] wrapped = new byte[64];
                            AssertOk(lowLevel.C_Encrypt(sid, plaintext, wrapped, lengthOnly: false, out NativeCULong wrappedLen), "Encrypt");
                            byte[] blob = wrapped.AsSpan(0, (int)wrappedLen).ToArray();
                            byte[] corrupted = (byte[])blob.Clone();
                            corrupted[^1] ^= 0x01;

                            int declared = corrupted.Length - 8;
                            byte[] guarded = new byte[declared + corrupted.Length + Guard];
                            guarded.AsSpan().Fill(Canary);
                            AssertOk(Init(lowLevel.C_DecryptInit, sid, mechanism, key), "DecryptInit");
                            CKR rv = lowLevel.C_Decrypt(sid, corrupted, guarded.AsSpan(0, declared), lengthOnly: false, out _);
                            int past = guarded.AsSpan(declared).IndexOfAnyExcept(Canary);
                            Assert.True(past < 0, $"C_Decrypt(CKM_AES_KEY_WRAP_KWP) of a corrupted {corrupted.Length}-byte blob into {declared} bytes (it returned {rv}) wrote past them, at byte {declared + past}.");
                            Assert.True(rv != CKR.CKR_OK, "C_Decrypt(CKM_AES_KEY_WRAP_KWP) of a blob that fails its integrity check returned CKR_OK.");

                            AssertOk(Init(lowLevel.C_DecryptInit, sid, mechanism, key), "DecryptInit (after the refusal)");
                            byte[] recovered = new byte[blob.Length];
                            AssertOk(lowLevel.C_Decrypt(sid, blob, recovered, lengthOnly: false, out NativeCULong recoveredLen), "Decrypt (after the refusal)");
                            Assert.Equal(plaintext, recovered.AsSpan(0, (int)recoveredLen).ToArray());
                        }
                        finally { session.DestroyObject(key); }
                        break;
                    }
                default:
                    {
                        var (pub, priv) = TestKeys.GenerateRsa2048KeyPair(session);
                        try
                        {
                            var mechanism = new Mechanism(CKM.CKM_RSA_PKCS_OAEP, new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256));
                            byte[] ciphertext = OrSkipIfOaepHashUnsupported(() => session.Encrypt(mechanism, pub, Message));
                            byte[] tampered = (byte[])ciphertext.Clone();
                            tampered[^1] ^= 0x01;

                            Assert.ThrowsAny<CryptographicException>(() => session.Decrypt(mechanism, priv, tampered));
                            Assert.Equal(Message, session.Decrypt(mechanism, priv, ciphertext));
                        }
                        finally { session.DestroyObject(priv); session.DestroyObject(pub); }
                        break;
                    }
            }
        });
    }

    // A session closed in the middle of an operation leaves nothing behind for the next session, even when
    // the module hands out the same session handle again.
    internal static void Assert_Session_ClosedMidOperation_LeavesTheNextSessionClean(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_SHA256);
        WithSession(backend, (lowLevel, sid, _) =>
        {
            AssertOk(DigestInit(lowLevel, sid, CKM.CKM_SHA256), "DigestInit");
            AssertOk(lowLevel.C_DigestUpdate(sid, Message), "DigestUpdate");
        });
        WithSession(backend, (lowLevel, sid, _) =>
        {
            AssertOk(DigestInit(lowLevel, sid, CKM.CKM_SHA256), "DigestInit in the next session");
            byte[] buffer = new byte[32];
            AssertOk(lowLevel.C_Digest(sid, Message, buffer, lengthOnly: false, out NativeCULong n), "Digest");
            Assert.Equal(SHA256.HashData(Message), buffer.AsSpan(0, (int)n).ToArray());
        });
    }

    // === Unpadded block modes through the stream overloads ====================

    public static TheoryData<CKM> UnpaddedStreamModes => [CKM.CKM_AES_CBC, CKM.CKM_AES_ECB];

    // A block mode without padding writes every block as its update consumes it, so its final has nothing
    // to write. The stream overloads still ask the final for its length; a module whose length query ends
    // the operation then has the final answer CKR_OPERATION_NOT_INITIALIZED, which completes the stream
    // rather than failing it. Whole-block pieces, so that every module takes each update.
    internal static void Assert_UnpaddedBlockMode_StreamRoundTrip_MatchesBcl(IPkcs11Backend backend, CKM mode)
    {
        backend.RequireMechanismFlags(mode, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        WithSession(backend, (_, _, session) =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                using var aes = Aes.Create();
                aes.Key = rawKey;
                foreach (int length in (int[])[16, 48, 4112])
                {
                    byte[] plaintext = RandomNumberGenerator.GetBytes(length);
                    foreach (int bufferLength in (int[])[16, 48, 4096])
                    {
                        // A fresh IV for every encryption: Craton HSM refuses to encrypt twice under one key and IV.
                        byte[] iv = RandomNumberGenerator.GetBytes(16);
                        var mechanism = mode == CKM.CKM_AES_CBC ? new Mechanism(mode, iv) : new Mechanism(mode);
                        byte[] expected = mode == CKM.CKM_AES_CBC ? aes.EncryptCbc(plaintext, iv, PaddingMode.None) : aes.EncryptEcb(plaintext, PaddingMode.None);

                        using var encrypted = new MemoryStream();
                        using (var input = new MemoryStream(plaintext))
                            session.Encrypt(mechanism, key, input, encrypted, bufferLength);
                        Assert.True(expected.AsSpan().SequenceEqual(encrypted.ToArray()), $"{length} bytes encrypted in {bufferLength}-byte pieces");

                        using var decrypted = new MemoryStream();
                        using (var input = new MemoryStream(expected))
                            session.Decrypt(mechanism, key, input, decrypted, bufferLength);
                        Assert.True(plaintext.AsSpan().SequenceEqual(decrypted.ToArray()), $"{length} bytes decrypted in {bufferLength}-byte pieces");
                    }
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // === Input and output in one buffer ======================================

    public static TheoryData<CKM> InOneBufferBlockModes =>
        [CKM.CKM_AES_ECB, CKM.CKM_AES_CBC, CKM.CKM_AES_CBC_PAD, CKM.CKM_DES3_ECB, CKM.CKM_DES3_CBC, CKM.CKM_DES3_CBC_PAD];

    // C_EncryptUpdate and C_DecryptUpdate may read and write the same buffer (PKCS#11 v3.2 §5.8 and §5.9: pPart and
    // pEncryptedPart may point to the same location). Each part is copied to the start of a buffer of its own, with
    // room for the block the mode may still hold, and the call writes its output there, over the part. A padded
    // encryption, which takes a part of any length, is fed parts that are not whole blocks, so most parts follow an
    // incomplete block; everything else is fed whole blocks, which every module takes in each part of an unpadded mode
    // (NSS refuses less), and under which every part of a padded decryption follows the block it held back. The same
    // parts go first through separate buffers, the control: both ways the ciphertext must be the BCL's and decrypt to
    // the plaintext. After FreeHSM 2.12.0, which overwrote such a part before reading it and answered CKR_OK.
    internal static void Assert_Update_InOneBuffer_MatchesBcl(IPkcs11Backend backend, CKM mode)
    {
        backend.RequireMechanismFlags(mode, f => f.Encrypt && f.Decrypt, "CKF_ENCRYPT and CKF_DECRYPT");
        bool des3 = mode is CKM.CKM_DES3_ECB or CKM.CKM_DES3_CBC or CKM.CKM_DES3_CBC_PAD;
        bool ecb = mode is CKM.CKM_AES_ECB or CKM.CKM_DES3_ECB;
        bool padded = mode is CKM.CKM_AES_CBC_PAD or CKM.CKM_DES3_CBC_PAD;
        int block = des3 ? 8 : 16;
        WithSession(backend, (lowLevel, sid, session) =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            byte[] rawKey = des3 ? RandomDes3Key() : RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = des3 ? CreateDes3Key(session, rawKey) : TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                using SymmetricAlgorithm cipher = des3 ? TripleDES.Create() : Aes.Create();
                cipher.Key = rawKey;
                byte[] plaintext = RandomNumberGenerator.GetBytes((5 * block) + (padded ? 3 : 0));
                PaddingMode padding = padded ? PaddingMode.PKCS7 : PaddingMode.None;
                int[] wholeBlocks = [block, 2 * block];
                int[] encryptParts = padded ? [5, block + 3, 1, (2 * block) - 1] : wholeBlocks;

                foreach (bool oneBuffer in (bool[])[false, true])
                {
                    // An IV of its own for each pass: Craton HSM refuses a CBC encryption under a key and IV it has used.
                    byte[] iv = ecb ? [] : RandomNumberGenerator.GetBytes(block);
                    byte[] expected = ecb ? cipher.EncryptEcb(plaintext, padding) : cipher.EncryptCbc(plaintext, iv, padding);
                    var mechanism = ecb ? new Mechanism(mode) : new Mechanism(mode, iv);
                    string how = oneBuffer ? "in one buffer per part" : "in separate buffers";
                    InputsOnFailure.Run(() =>
                    {
                        AssertOk(Init(lowLevel.C_EncryptInit, sid, mechanism, key), "EncryptInit");
                        byte[] encrypted = UpdateInParts(plaintext, encryptParts, block, oneBuffer, $"EncryptUpdate {how}",
                            (input, output) => (lowLevel.C_EncryptUpdate(sid, input.Span, output.Span, lengthOnly: false, out NativeCULong n), n));
                        // Room for the whole message: Craton HSM writes nothing until the final.
                        byte[] last = new byte[expected.Length + block];
                        AssertOk(lowLevel.C_EncryptFinal(sid, last, lengthOnly: false, out NativeCULong lastLen), $"EncryptFinal {how}");
                        byte[] ciphertext = [.. encrypted, .. last.AsSpan(0, (int)lastLen)];
                        Assert.True(expected.AsSpan().SequenceEqual(ciphertext),
                            $"{mode}: {plaintext.Length} bytes encrypted {how} differ from the BCL's ciphertext.");

                        AssertOk(Init(lowLevel.C_DecryptInit, sid, mechanism, key), "DecryptInit");
                        byte[] decrypted = UpdateInParts(expected, wholeBlocks, block, oneBuffer, $"DecryptUpdate {how}",
                            (input, output) => (lowLevel.C_DecryptUpdate(sid, input.Span, output.Span, lengthOnly: false, out NativeCULong n), n));
                        AssertOk(lowLevel.C_DecryptFinal(sid, last, lengthOnly: false, out lastLen), $"DecryptFinal {how}");
                        byte[] recovered = [.. decrypted, .. last.AsSpan(0, (int)lastLen)];
                        Assert.True(plaintext.AsSpan().SequenceEqual(recovered),
                            $"{mode}: the BCL's ciphertext decrypted {how} is not the plaintext.");
                    }, ("key", rawKey), ("plaintext", plaintext), ("iv", iv));
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // Feeds input to update in parts of the lengths given, in turn. Each part is at the start of a buffer block bytes
    // longer than it, which is also the call's output when oneBuffer; otherwise the output is a buffer of its own.
    private static byte[] UpdateInParts(byte[] input, int[] parts, int block, bool oneBuffer, string step,
        Func<ReadOnlyMemory<byte>, Memory<byte>, (CKR Rv, NativeCULong Written)> update)
    {
        using var output = new MemoryStream();
        for (int offset = 0, i = 0; offset < input.Length; i++)
        {
            int length = Math.Min(parts[i % parts.Length], input.Length - offset);
            byte[] buffer = new byte[length + block];
            input.AsSpan(offset, length).CopyTo(buffer);
            byte[] target = oneBuffer ? buffer : new byte[length + block];
            (CKR rv, NativeCULong written) = update(buffer.AsMemory(0, length), target);
            AssertOk(rv, $"{step} of bytes {offset} to {offset + length}");
            output.Write(target, 0, (int)written);
            offset += length;
        }
        return output.ToArray();
    }

    // Three random 8-byte DES keys, each byte of odd parity (FIPS 46-3 §3), as some modules check.
    private static byte[] RandomDes3Key()
    {
        byte[] key = RandomNumberGenerator.GetBytes(24);
        for (int i = 0; i < key.Length; i++)
            key[i] = (byte)((key[i] & 0xFE) | (System.Numerics.BitOperations.PopCount((uint)(key[i] & 0xFE)) % 2 == 0 ? 1 : 0));
        return key;
    }

    private static ObjectHandle CreateDes3Key(Pkcs11SessionCore session, byte[] rawKey)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_DES3);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, rawKey);
        return session.CreateObject([attrClass, attrKeyType, attrToken, attrEncrypt, attrDecrypt, attrValue]);
    }

    // === Multi-part digests and MACs =========================================

    public static TheoryData<CKM> MultipartDigests =>
    [
        CKM.CKM_SHA224, CKM.CKM_SHA256, CKM.CKM_SHA384, CKM.CKM_SHA512, CKM.CKM_SHA512_224, CKM.CKM_SHA512_256,
        CKM.CKM_SHA3_256, CKM.CKM_SHA3_384, CKM.CKM_SHA3_512,
    ];

    // C_DigestUpdate in 7-byte pieces equals the single-part C_Digest, for every digest the token lists.
    internal static void Assert_Digest_Multipart_MatchesSinglePart(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanism(mechanism);
        WithSession(backend, (_, _, session) =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            var m = new Mechanism(mechanism);
            byte[] oneShot = session.Digest(m, Message);
            using var input = new MemoryStream(Message);
            Assert.Equal(oneShot, session.Digest(m, input, bufferLength: 7));

            byte[]? reference = mechanism switch
            {
                CKM.CKM_SHA256 => SHA256.HashData(Message),
                CKM.CKM_SHA384 => SHA384.HashData(Message),
                CKM.CKM_SHA512 => SHA512.HashData(Message),
                CKM.CKM_SHA3_256 when SHA3_256.IsSupported => SHA3_256.HashData(Message),
                CKM.CKM_SHA3_384 when SHA3_384.IsSupported => SHA3_384.HashData(Message),
                CKM.CKM_SHA3_512 when SHA3_512.IsSupported => SHA3_512.HashData(Message),
                _ => null,
            };
            if (reference is not null)
                Assert.Equal(reference, oneShot);
        });
    }

    public static TheoryData<CKM> MultipartHmacs => [CKM.CKM_SHA256_HMAC, CKM.CKM_SHA384_HMAC, CKM.CKM_SHA512_HMAC, CKM.CKM_SHA3_256_HMAC];

    // C_SignUpdate x3 + C_SignFinal, and the stream verify, against the BCL's HMAC.
    internal static void Assert_Hmac_Multipart_MatchesBcl(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanism(mechanism);
        if (mechanism == CKM.CKM_SHA3_256_HMAC && !HMACSHA3_256.IsSupported)
            Assert.Skip("The platform has no HMAC-SHA3-256 to compare with.");

        WithSession(backend, (lowLevel, sid, session) =>
        {
            // As long as the MAC: SoftHSM refuses a shorter HMAC key with CKR_KEY_SIZE_RANGE.
            byte[] rawKey = RandomNumberGenerator.GetBytes(mechanism switch
            {
                CKM.CKM_SHA384_HMAC => 48,
                CKM.CKM_SHA512_HMAC => 64,
                _ => 32,
            });
            byte[] expected = mechanism switch
            {
                CKM.CKM_SHA256_HMAC => HMACSHA256.HashData(rawKey, Message),
                CKM.CKM_SHA384_HMAC => HMACSHA384.HashData(rawKey, Message),
                CKM.CKM_SHA512_HMAC => HMACSHA512.HashData(rawKey, Message),
                _ => HMACSHA3_256.HashData(rawKey, Message),
            };
            ObjectHandle key = TestKeys.CreateGenericSecretKey(session, rawKey);
            try
            {
                var m = new Mechanism(mechanism);
                AssertOk(Init(lowLevel.C_SignInit, sid, m, key), "SignInit");
                AssertOk(lowLevel.C_SignUpdate(sid, Message.AsSpan(0, 5)), "SignUpdate 1");
                AssertOk(lowLevel.C_SignUpdate(sid, Message.AsSpan(5, 20)), "SignUpdate 2");
                AssertOk(lowLevel.C_SignUpdate(sid, Message.AsSpan(25)), "SignUpdate 3");
                byte[] mac = new byte[64];
                AssertOk(lowLevel.C_SignFinal(sid, mac, lengthOnly: false, out NativeCULong n), "SignFinal");
                Assert.Equal(expected, mac.AsSpan(0, (int)n).ToArray());

                using var input = new MemoryStream(Message);
                Assert.True(session.Verify(m, key, input, expected, bufferLength: 7));
            }
            finally { session.DestroyObject(key); }
        });
    }

    // SoftHSM 2.5 (the softhsm-v240 CI leg's pinned Debian binary) advertises CKM_RSA_PKCS_OAEP but only
    // accepts CKM_SHA_1 as the hash parameter: SHA-256 fails at C_EncryptInit with CKR_ARGUMENTS_BAD.
    // Mirrors RSAPkcs11TestCases.OrSkipIfOaepHashUnsupported's convention for this limitation.
    private static byte[] OrSkipIfOaepHashUnsupported(Func<byte[]> op)
    {
        try
        {
            return op();
        }
        catch (Pkcs11Exception ex) when (ex.ReturnValue is
            CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_MECHANISM_INVALID or
            CKR.CKR_ARGUMENTS_BAD or CKR.CKR_FUNCTION_NOT_SUPPORTED)
        {
            Assert.Skip("Token advertises OAEP but rejects this hash parameter.");
            throw; // Assert.Skip always throws; xunit.v3.assert 4.0.1 lacks [DoesNotReturn].
        }
    }

    // === The v3.0 message functions and the v3.2 signature-first verification ======================================

    private static MechanismFlags FlagsOf(IPkcs11Backend backend, CKM mechanism)
        => backend.Library.GetSlotList().First(s => (NativeCULong)s.SlotId.Value == backend.SlotId).GetMechanismInfo(mechanism).MechanismFlags;

    // The message-based encryption functions (PKCS#11 v3.0 §5.9, §5.11) through the session's MessageEncrypt and
    // MessageDecrypt: CKM_AES_GCM advertises CKF_MESSAGE_ENCRYPT and CKF_MESSAGE_DECRYPT; two messages, each with its
    // own IV and AAD, come out as the runtime's AES-GCM, ciphertext and tag, and decrypt back; a tampered tag is
    // refused and gives no plaintext. For a backend that implements the message functions (FreeHSM from 2.10.0,
    // Kryoptic, NSS): a module whose CKM_AES_GCM advertises neither flag does not run it through them, and skips.
    internal static void Assert_MessageEncrypt_AesGcm_MatchesBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_GCM);
        MechanismFlags flags = FlagsOf(backend, CKM.CKM_AES_GCM);
        if (!flags.MessageEncrypt && !flags.MessageDecrypt)
            Assert.Skip("CKM_AES_GCM advertises neither CKF_MESSAGE_ENCRYPT nor CKF_MESSAGE_DECRYPT.");
        Assert.True(flags.MessageEncrypt && flags.MessageDecrypt, "CKM_AES_GCM advertises no CKF_MESSAGE_ENCRYPT and CKF_MESSAGE_DECRYPT.");
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);

        WithSession(backend, (_, _, session) =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // the IVs are the case's, not the token's
            ObjectHandle key = TestKeys.CreateAes256Key(session, rawKey);
            try
            {
                using var aes = new AesGcm(rawKey, 16);
                var gcm = new Mechanism(CKM.CKM_AES_GCM);
                foreach (int length in new[] { 1, 45 })
                {
                    byte[] iv = RandomNumberGenerator.GetBytes(12);
                    byte[] aad = RandomNumberGenerator.GetBytes(length + 3);
                    byte[] plaintext = RandomNumberGenerator.GetBytes(length);
                    byte[] expected = new byte[length];
                    byte[] expectedTag = new byte[16];
                    aes.Encrypt(iv, plaintext, expected, expectedTag, aad);

                    var encrypting = CkmGcmMessageParams.ForEncrypt(iv, tagBytes: 16);
                    byte[] ciphertext = session.MessageEncrypt(gcm, key, encrypting, aad, plaintext);
                    byte[] tag = new byte[16];
                    encrypting.CopyTagTo(tag);
                    Assert.Equal(expected, ciphertext);
                    Assert.Equal(expectedTag, tag);

                    Assert.Equal(plaintext, session.MessageDecrypt(gcm, key, CkmGcmMessageParams.ForDecrypt(iv, tag), aad, ciphertext));
                    tag[0] ^= 0x01;
                    var refusal = Assert.ThrowsAny<Pkcs11Exception>(() => session.MessageDecrypt(gcm, key, CkmGcmMessageParams.ForDecrypt(iv, tag), aad, ciphertext));
                    Assert.True(refusal.ReturnValue is CKR.CKR_AEAD_DECRYPT_FAILED or CKR.CKR_ENCRYPTED_DATA_INVALID,
                        $"C_DecryptMessage of a tampered tag returned {refusal.ReturnValue}.");
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // The message-based signing functions (PKCS#11 v3.0 §5.14, §5.16): CKM_SHA256_HMAC advertises CKF_MESSAGE_SIGN and
    // CKF_MESSAGE_VERIFY; one C_MessageSignInit signs two messages through C_SignMessage, each the runtime's HMAC, and
    // one C_MessageVerifyInit verifies them through C_VerifyMessage and refuses a tampered one with
    // CKR_SIGNATURE_INVALID. HMAC takes no per-message parameter (NULL, 0). For a backend that implements the message
    // functions: FreeHSM from 2.10.0. A module whose CKM_SHA256_HMAC advertises neither flag does not run it through
    // them, and skips.
    internal static void Assert_SignMessage_Hmac_MatchesBcl(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_SHA256_HMAC);
        MechanismFlags flags = FlagsOf(backend, CKM.CKM_SHA256_HMAC);
        if (!flags.MessageSign && !flags.MessageVerify)
            Assert.Skip("CKM_SHA256_HMAC advertises neither CKF_MESSAGE_SIGN nor CKF_MESSAGE_VERIFY.");
        Assert.True(flags.MessageSign && flags.MessageVerify, "CKM_SHA256_HMAC advertises no CKF_MESSAGE_SIGN and CKF_MESSAGE_VERIFY.");
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        byte[][] messages = [Message, [.. Message.Reverse()]];

        WithSession(backend, (lowLevel, sid, session) =>
        {
            ObjectHandle key = TestKeys.CreateGenericSecretKey(session, rawKey);
            try
            {
                var hmac = new Mechanism(CKM.CKM_SHA256_HMAC);
                AssertOk(Init(lowLevel.C_MessageSignInit, sid, hmac, key), "C_MessageSignInit");
                var macs = new List<byte[]>();
                foreach (byte[] message in messages)
                {
                    byte[] mac = new byte[32];
                    AssertOk(lowLevel.C_SignMessage(sid, IntPtr.Zero, (NativeCULong)0UL, message, mac, lengthOnly: false, out NativeCULong length), "C_SignMessage");
                    Assert.Equal(32UL, (ulong)length);
                    Assert.Equal(HMACSHA256.HashData(rawKey, message), mac);
                    macs.Add(mac);
                }
                AssertOk(lowLevel.C_MessageSignFinal(sid), "C_MessageSignFinal");

                AssertOk(Init(lowLevel.C_MessageVerifyInit, sid, hmac, key), "C_MessageVerifyInit");
                for (int i = 0; i < messages.Length; i++)
                    AssertOk(lowLevel.C_VerifyMessage(sid, IntPtr.Zero, (NativeCULong)0UL, messages[i], macs[i]), $"C_VerifyMessage of message {i + 1}");
                byte[] tampered = [.. macs[0]];
                tampered[0] ^= 0x01;
                CKR rv = lowLevel.C_VerifyMessage(sid, IntPtr.Zero, (NativeCULong)0UL, messages[0], tampered);
                Assert.True(rv == CKR.CKR_SIGNATURE_INVALID, $"C_VerifyMessage of a tampered MAC returned {rv}.");
                AssertOk(lowLevel.C_MessageVerifyFinal(sid), "C_MessageVerifyFinal");
            }
            finally { session.DestroyObject(key); }
        });
    }

    // The HMAC of every hash family through the message functions: for each HMAC the backend lists with
    // CKF_MESSAGE_SIGN, C_SignMessage under one C_MessageSignInit gives, for two messages, what single-part C_Sign
    // gives under the same key, and C_VerifyMessage takes it. The single-part HMAC is pinned to RFC 2104 by
    // MechanismCoverageTestCases.Assert_Hmac_IsRfc2104OverTheHash, BLAKE2b included. An HMAC the backend does not
    // list, or lists without the flag, skips.
    public static TheoryData<string> MessageHmacFamilies =>
        [.. Mechanisms.MechanismCoverageTestCases.Families.Where(f => f.Hmac is not null).Select(f => f.Name)];

    internal static void Assert_SignMessage_Hmac_EqualsSinglePartHmac(IPkcs11Backend backend, string familyName)
    {
        CKM hmac = Mechanisms.MechanismCoverageTestCases.Families.Single(f => f.Name == familyName).Hmac!.Value;
        backend.RequireMechanism(hmac);
        MechanismFlags flags = FlagsOf(backend, hmac);
        Assert.SkipUnless(flags.MessageSign, $"{hmac} advertises no CKF_MESSAGE_SIGN.");
        byte[] rawKey = RandomNumberGenerator.GetBytes(32);
        byte[][] messages = [Message, [.. Message.Reverse()]];

        WithSession(backend, (lowLevel, sid, session) =>
        {
            // The single-part reference names hashes outside the default policy (MD5, SHA-1).
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            ObjectHandle key = TestKeys.CreateGenericSecretKey(session, rawKey);
            try
            {
                var mechanism = new Mechanism(hmac);
                byte[][] expected = [.. messages.Select(m => session.Sign(mechanism, key, m))];
                AssertOk(Init(lowLevel.C_MessageSignInit, sid, mechanism, key), $"C_MessageSignInit({hmac})");
                for (int i = 0; i < messages.Length; i++)
                {
                    byte[] mac = new byte[expected[i].Length];
                    AssertOk(lowLevel.C_SignMessage(sid, IntPtr.Zero, (NativeCULong)0UL, messages[i], mac, lengthOnly: false, out NativeCULong length),
                        $"C_SignMessage({hmac}) of message {i + 1}");
                    Assert.Equal((ulong)expected[i].Length, (ulong)length);
                    Assert.Equal(expected[i], mac);
                }
                AssertOk(lowLevel.C_MessageSignFinal(sid), "C_MessageSignFinal");

                if (flags.MessageVerify)
                {
                    AssertOk(Init(lowLevel.C_MessageVerifyInit, sid, mechanism, key), $"C_MessageVerifyInit({hmac})");
                    for (int i = 0; i < messages.Length; i++)
                        AssertOk(lowLevel.C_VerifyMessage(sid, IntPtr.Zero, (NativeCULong)0UL, messages[i], expected[i]), $"C_VerifyMessage of message {i + 1}");
                    AssertOk(lowLevel.C_MessageVerifyFinal(sid), "C_MessageVerifyFinal");
                }
            }
            finally { session.DestroyObject(key); }
        });
    }

    // Verification with the signature given first (PKCS#11 v3.2 §5.15.7 to §5.15.10) through the session's
    // VerifySignature: an ECDSA P-256 signature the token made verifies over its data in one part
    // (C_VerifySignature) and streamed (C_VerifySignatureUpdate, C_VerifySignatureFinal), and over other data does
    // not. For a backend that implements the v3.2 functions (FreeHSM from 2.10.0): the functions are optional, so a
    // module whose C_VerifySignatureInit answers CKR_FUNCTION_NOT_SUPPORTED, or that has none, skips.
    internal static void Assert_VerifySignature_TakesTheSignatureFirst(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA_SHA256);
        WithSession(backend, (lowLevel, sid, session) =>
        {
            (ObjectHandle publicKey, ObjectHandle privateKey) = TestKeys.GenerateEcP256KeyPair(session);
            try
            {
                var ecdsa = new Mechanism(CKM.CKM_ECDSA_SHA256);
                byte[] signature = session.Sign(ecdsa, privateKey, Message);
                byte[] other = [.. Message];
                other[^1] ^= 0x01;

                CKR init;
                using (var scope = new MechanismParameterScope())
                {
                    CK_MECHANISM mech = ecdsa.Marshal(scope, out _);
                    init = lowLevel.C_VerifySignatureInit(sid, in mech, (NativeCULong)publicKey.ObjectId, signature);
                }
                if (init == CKR.CKR_FUNCTION_NOT_SUPPORTED)
                    Assert.Skip("The module does not implement C_VerifySignatureInit (CKR_FUNCTION_NOT_SUPPORTED).");
                AssertOk(init, "C_VerifySignatureInit");
                AssertOk(lowLevel.C_VerifySignature(sid, Message), "C_VerifySignature");

                Assert.True(session.VerifySignature(ecdsa, publicKey, signature, Message), "C_VerifySignature refused the token's own signature.");
                using (var stream = new MemoryStream(Message))
                    Assert.True(session.VerifySignature(ecdsa, publicKey, signature, stream, bufferLength: 7),
                        "C_VerifySignatureFinal refused the token's own signature, streamed.");
                Assert.False(session.VerifySignature(ecdsa, publicKey, signature, other), "C_VerifySignature took the signature over other data.");
                using (var stream = new MemoryStream(other))
                    Assert.False(session.VerifySignature(ecdsa, publicKey, signature, stream, bufferLength: 7),
                        "C_VerifySignatureFinal took the signature over other data, streamed.");
            }
            finally
            {
                session.DestroyObject(privateKey);
                session.DestroyObject(publicKey);
            }
        });
    }

    // === A search, and object handles that name nothing ======================

    // A session closed in the middle of a search leaves no search behind for the next session, even when the
    // module hands out the same session handle again: C_FindObjects and C_FindObjectsFinal there answer as they
    // do with no search active (CKR_OPERATION_NOT_INITIALIZED, or the backend's recorded answer, as in
    // OperationStateTestCases.CallsWithoutInit), C_FindObjects returns no handle, and a new search starts and ends.
    internal static void Assert_Session_ClosedMidSearch_LeavesTheNextSessionClean(IPkcs11Backend backend,
        CKR findObjectsWithoutASearch = CKR.CKR_OPERATION_NOT_INITIALIZED, CKR findObjectsFinalWithoutASearch = CKR.CKR_OPERATION_NOT_INITIALIZED)
    {
        WithSession(backend, (lowLevel, sid, _) =>
        {
            AssertOk(lowLevel.C_FindObjectsInit(sid, []), "FindObjectsInit");
            AssertOk(lowLevel.C_FindObjects(sid, new NativeCULong[1], out NativeCULong _), "FindObjects");
        });
        WithSession(backend, (lowLevel, sid, _) =>
        {
            CKR rv = lowLevel.C_FindObjects(sid, new NativeCULong[4], out NativeCULong count);
            Assert.True(rv == findObjectsWithoutASearch, $"C_FindObjects in the next session returned {rv}.");
            if (rv == CKR.CKR_OK)
                Assert.True((ulong)count == 0, $"C_FindObjects in the next session returned {(ulong)count} handles of the closed session's search.");
            rv = lowLevel.C_FindObjectsFinal(sid);
            Assert.True(rv == findObjectsFinalWithoutASearch, $"C_FindObjectsFinal in the next session returned {rv}.");
            AssertOk(lowLevel.C_FindObjectsInit(sid, []), "FindObjectsInit in the next session");
            AssertOk(lowLevel.C_FindObjectsFinal(sid), "FindObjectsFinal in the next session");
        });
    }

    public static TheoryData<string> HandlesThatNameNothing => ["CK_INVALID_HANDLE (0)", "0xFFFFFFFF", "the largest CK_ULONG"];

    // An object handle that names no object answers CKR_OBJECT_HANDLE_INVALID from every object function
    // (§5.1.6), CK_INVALID_HANDLE (0) and the values at the top of the range included, which a module that
    // indexes a table by the handle or truncates it to 32 bits might mistake for an object.
    // checksObjectSize false records a module whose C_GetObjectSize answers CKR_OK for any handle, and answer
    // a module's own code for such a handle; copyAndSizeAnswer the code of a module whose C_GetObjectSize and
    // C_CopyObject answer otherwise than its other object functions.
    internal static void Assert_HandleThatNamesNothing_IsObjectHandleInvalid(IPkcs11Backend backend, string row, bool checksObjectSize = true,
        CKR answer = CKR.CKR_OBJECT_HANDLE_INVALID, CKR? copyAndSizeAnswer = null)
    {
        NativeCULong handle = row switch
        {
            "CK_INVALID_HANDLE (0)" => (NativeCULong)0UL,
            "0xFFFFFFFF" => (NativeCULong)0xFFFF_FFFFUL,
            _ => NativeCULong.MaxValue,
        };
        WithSession(backend, (lowLevel, sid, _) =>
        {
            CK_ATTRIBUTE[] cls = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CLASS }];
            // A template for C_SetAttributeValue and C_CopyObject, so that no argument is NULL: SoftHSM 2.5 answers a
            // copy with a NULL template CKR_ARGUMENTS_BAD before it looks at the handle.
            CK_ATTRIBUTE[] emptyLabel = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_LABEL }];
            (string Call, CKR Answer)[] answers =
            [
                ("C_GetAttributeValue", lowLevel.C_GetAttributeValue(sid, handle, cls)),
                ("C_SetAttributeValue", lowLevel.C_SetAttributeValue(sid, handle, emptyLabel)),
                ("C_GetObjectSize", lowLevel.C_GetObjectSize(sid, handle, out NativeCULong _)),
                ("C_CopyObject", lowLevel.C_CopyObject(sid, handle, emptyLabel, out NativeCULong _)),
                ("C_DestroyObject", lowLevel.C_DestroyObject(sid, handle)),
            ];
            string[] wrong = [.. answers.Where(a => a.Answer != (a.Call is "C_GetObjectSize" or "C_CopyObject" ? copyAndSizeAnswer ?? answer : answer)
                    // A module may leave C_GetObjectSize (§5.7.4) or C_CopyObject out.
                    && !(a.Call is "C_GetObjectSize" or "C_CopyObject" && a.Answer == CKR.CKR_FUNCTION_NOT_SUPPORTED)
                    && !(a.Call == "C_GetObjectSize" && !checksObjectSize))
                .Select(a => $"{a.Call} returned {a.Answer}")];
            Assert.True(wrong.Length == 0, $"Object handle {row}: {string.Join("; ", wrong)}.");
        });
    }
}
