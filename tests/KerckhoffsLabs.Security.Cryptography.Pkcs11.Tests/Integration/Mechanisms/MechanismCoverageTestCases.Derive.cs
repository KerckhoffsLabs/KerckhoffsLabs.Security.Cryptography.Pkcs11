using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

// These cases derive with mechanisms outside the default policy (digests as KDFs, ECB, string-data derivation) on
// purpose, under a scoped AllowInsecure lease; the compile-time policy analyzer flags them, so its warnings are
// suppressed for this file only.
#pragma warning disable KLPKCS11008, KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

// Key derivation by a digest, by an encryption, by concatenation, by XOR and by extraction.
internal static partial class MechanismCoverageTestCases
{
    private static readonly byte[] BaseSecret = [.. Enumerable.Range(0, 32).Select(i => (byte)(0xA0 + i))];
    private static readonly byte[] DerivationData = [.. Enumerable.Range(0, 32).Select(i => (byte)(0x10 + 3 * i))];

    public static TheoryData<string> KeyDerivationFamilies => FamiliesWhere(f => f.KeyDerivation is not null);

    // A CK_KEY_DERIVATION_STRING_DATA naming data the caller keeps alive in buffers until the call returns.
    private static Mechanism StringData(CKM type, NativeBuffers buffers, byte[] data)
        => RawParameter.From(type, new CK_KEY_DERIVATION_STRING_DATA { Data = buffers.Of(data), Len = (NativeCULong)(ulong)data.Length });

    // Derives from a generic base secret and compares the derived key with the expected value through an HMAC.
    private static void AssertDerivesFromGenericSecret(IPkcs11Backend backend, byte[] baseValue, Func<NativeBuffers, Mechanism> mechanism,
        byte[] expected, string what, string? notTakenBecause = null, bool baseInTheClear = false)
    {
        WithSession(backend, session =>
        {
            ObjectHandle baseKey = baseInTheClear
                ? CreateClearSecret(session, CKK.CKK_GENERIC_SECRET, baseValue, CKA.CKA_DERIVE)
                : CreateSecret(session, CKK.CKK_GENERIC_SECRET, baseValue, CKA.CKA_DERIVE);
            try
            {
                using var buffers = new NativeBuffers();
                byte[] mac = Taken(() => HmacOfDerived(session, mechanism(buffers), baseKey, (ulong)expected.Length), what, notTakenBecause);
                Assert.Equal(HMACSHA256.HashData(expected, Message), mac);
            }
            finally { session.DestroyObject(baseKey); }
        });
    }

    // === Digest derivation ======================================================

    // A digest derivation (PKCS#11 v3.2, the digest key derivation mechanisms) gives the digest of the base key's value; asked for
    // fewer bytes, the leading bytes of it.
    internal static void Assert_DigestKeyDerivation_IsTheDigestOfTheBaseKey(IPkcs11Backend backend, string familyName)
    {
        HashFamily family = Family(familyName);
        CKM derivation = family.KeyDerivation!.Value;
        if (family.Bcl is null)
            backend.RequireMechanisms(derivation, family.Digest, CKM.CKM_SHA256_HMAC);
        else
            backend.RequireMechanisms(derivation, CKM.CKM_SHA256_HMAC);
        byte[] digest = [];
        WithSession(backend, session => digest = HashOf(session, family)(BaseSecret));
        foreach (int length in new[] { family.Size, family.Size / 2 }.Distinct())
            AssertDerivesFromGenericSecret(backend, BaseSecret, _ => new Mechanism(derivation), digest[..length], $"{derivation} for {length} bytes");
    }

    // The SHAKE derivations (PKCS#11 v3.2) give the extendable output of the base key's value, as many bytes
    // as CKA_VALUE_LEN asks for: shorter and longer than the hash's own security strength.
    public static TheoryData<CKM, int> ShakeDerivations => new()
    {
        { CKM.CKM_SHAKE_128_KEY_DERIVATION, 16 }, { CKM.CKM_SHAKE_128_KEY_DERIVATION, 32 }, { CKM.CKM_SHAKE_128_KEY_DERIVATION, 64 },
        { CKM.CKM_SHAKE_256_KEY_DERIVATION, 32 }, { CKM.CKM_SHAKE_256_KEY_DERIVATION, 64 }, { CKM.CKM_SHAKE_256_KEY_DERIVATION, 96 },
    };

    internal static void Assert_ShakeKeyDerivation_IsTheXofOfTheBaseKey(IPkcs11Backend backend, CKM mechanism, int length, string? notTakenBecause = null)
    {
        backend.RequireMechanisms(mechanism, CKM.CKM_SHA256_HMAC);
        bool shake128 = mechanism == CKM.CKM_SHAKE_128_KEY_DERIVATION;
        Assert.SkipUnless(shake128 ? Shake128.IsSupported : Shake256.IsSupported, "The runtime has no SHAKE to compare with.");
        byte[] expected = shake128 ? Shake128.HashData(BaseSecret, length) : Shake256.HashData(BaseSecret, length);
        AssertDerivesFromGenericSecret(backend, BaseSecret, _ => new Mechanism(mechanism), expected, $"{mechanism} for {length} bytes", notTakenBecause);
    }

    // === Derivation by encryption ===============================================

    // CKM_AES_ECB_ENCRYPT_DATA takes a CK_KEY_DERIVATION_STRING_DATA and gives the AES-ECB encryption of its data
    // under the base key; CKM_AES_CBC_ENCRYPT_DATA takes a CK_AES_CBC_ENCRYPT_DATA_PARAMS and gives the AES-CBC
    // encryption under its IV (PKCS#11 v3.2, the AES key derivation mechanisms), each without padding.
    internal static void Assert_AesEncryptData_IsTheEncryptionOfTheData(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanisms(mechanism, CKM.CKM_SHA256_HMAC);
        byte[] aesKey = BaseSecret;
        using var aes = Aes.Create();
        aes.Key = aesKey;
        byte[] expected = mechanism == CKM.CKM_AES_ECB_ENCRYPT_DATA
            ? aes.EncryptEcb(DerivationData, PaddingMode.None)
            : aes.EncryptCbc(DerivationData, Iv16, PaddingMode.None);
        AssertDerivesByEncryption(backend, CKK.CKK_AES, aesKey, mechanism, expected);
    }

    // "If the data is too short to make the requested key then the mechanism returns CKR_DATA_LEN_RANGE" (PKCS#11
    // v3.2, the AES key derivation mechanisms): an AES-256 key asked of 16 bytes of data is refused with that code,
    // and makes no key. Through the raw C_DeriveKey, so the answer is the module's. FreeHSM answered
    // CKR_ATTRIBUTE_VALUE_INVALID before 2.10.0; SoftHSM2, Kryoptic, NSS, wolfPKCS11 and BouncyHsm answer other codes, which their fixtures record.
    internal static void Assert_AesEncryptData_OfDataShorterThanTheKey_IsDataLenRange(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanism(mechanism);
        byte[] shortData = DerivationData[..16];
        WithSession(backend, session =>
        {
            ObjectHandle baseKey = CreateSecret(session, CKK.CKK_AES, BaseSecret, CKA.CKA_DERIVE);
            try
            {
                using var buffers = new NativeBuffers();
                Mechanism derive = mechanism == CKM.CKM_AES_CBC_ENCRYPT_DATA
                    ? CbcEncryptData(mechanism, buffers, shortData)
                    : StringData(mechanism, buffers, shortData);
                string label = $"kl-short-data-{Guid.NewGuid():N}";
                using var template = new Template(
                [
                    new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_AES), new(CKA.CKA_TOKEN, false),
                    new(CKA.CKA_VALUE_LEN, 32UL), new(CKA.CKA_ENCRYPT, true), new(CKA.CKA_LABEL, label),
                ]);
                using var scope = new MechanismParameterScope();
                CK_MECHANISM mech = derive.Marshal(scope, out _);
                CK_ATTRIBUTE[] attributes = [.. template.Attributes.Select(a => a.DangerousCkAttribute)];
                CKR rv = backend.Library.LowLevelLibrary!.C_DeriveKey((NativeCULong)session.SessionId, in mech,
                    (NativeCULong)baseKey.ObjectId, attributes, out NativeCULong derived);
                if (rv == CKR.CKR_OK)
                    session.DestroyObject(new ObjectHandle((ulong)derived));
                Assert.True(rv == CKR.CKR_DATA_LEN_RANGE, $"C_DeriveKey({mechanism}) of a 32-byte AES key from 16 bytes of data returned {rv}.");
                using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
                Assert.Empty(session.FindAllObjects([attrLabel]));
            }
            finally { session.DestroyObject(baseKey); }
        });
    }

    // RFC 3713 §A key and a 32-byte plaintext; the ciphertexts were computed with OpenSSL, whose Camellia gives the
    // three RFC 3713 vectors.
    private static readonly byte[] CamelliaKey = Convert.FromHexString("0123456789abcdeffedcba9876543210");
    private static readonly byte[] CamelliaPlaintext = "the quick brown fox jumps over t"u8.ToArray();
    private static readonly byte[] CamelliaEcbCiphertext = Convert.FromHexString("441b8d9f7e922ff810a67582100599a7955a8efb2cf3780398f3e9f1caceabed");
    private static readonly byte[] CamelliaCbcCiphertext = Convert.FromHexString("caa77d1719b0f1b7b9bd801e637bad42b4968cd68fe4921065c87e393ff56873");

    // CKM_CAMELLIA_ECB_ENCRYPT_DATA and CKM_CAMELLIA_CBC_ENCRYPT_DATA (PKCS#11 v3.2) as the AES ones.
    internal static void Assert_CamelliaEncryptData_IsTheEncryptionOfTheData(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanisms(mechanism, CKM.CKM_SHA256_HMAC);
        byte[] expected = mechanism == CKM.CKM_CAMELLIA_ECB_ENCRYPT_DATA ? CamelliaEcbCiphertext : CamelliaCbcCiphertext;
        AssertDerivesByEncryption(backend, CKK.CKK_CAMELLIA, CamelliaKey, mechanism, expected, CamelliaPlaintext);
    }

    private static void AssertDerivesByEncryption(IPkcs11Backend backend, CKK keyType, byte[] key, CKM mechanism, byte[] expected, byte[]? data = null)
    {
        data ??= DerivationData;
        WithSession(backend, session =>
        {
            ObjectHandle baseKey = CreateSecret(session, keyType, key, CKA.CKA_DERIVE);
            try
            {
                using var buffers = new NativeBuffers();
                Mechanism derive = mechanism switch
                {
                    CKM.CKM_AES_CBC_ENCRYPT_DATA or CKM.CKM_CAMELLIA_CBC_ENCRYPT_DATA => CbcEncryptData(mechanism, buffers, data),
                    _ => StringData(mechanism, buffers, data),
                };
                byte[] mac = Taken(() => HmacOfDerived(session, derive, baseKey, (ulong)expected.Length), $"{mechanism}");
                Assert.Equal(HMACSHA256.HashData(expected, Message), mac);
            }
            finally { session.DestroyObject(baseKey); }
        });
    }

    // A CK_AES_CBC_ENCRYPT_DATA_PARAMS or CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS: the IV inline, then the data.
    private static Mechanism CbcEncryptData(CKM type, NativeBuffers buffers, byte[] data)
    {
        if (type == CKM.CKM_AES_CBC_ENCRYPT_DATA)
        {
            var aes = new CK_AES_CBC_ENCRYPT_DATA_PARAMS { Data = buffers.Of(data), Length = (NativeCULong)(ulong)data.Length };
            Iv16.CopyTo((Span<byte>)aes.Iv);
            return RawParameter.From(type, aes);
        }
        var camellia = new CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS { Data = buffers.Of(data), Length = (NativeCULong)(ulong)data.Length };
        Iv16.CopyTo((Span<byte>)camellia.Iv);
        return RawParameter.From(type, camellia);
    }

    // === Concatenation, XOR and extraction ======================================

    private static readonly byte[] SecondSecret = [.. Enumerable.Range(0, 16).Select(i => (byte)(0x55 ^ i))];
    private static readonly byte[] ShortData = [.. Enumerable.Range(0, 16).Select(i => (byte)(0x13 + 7 * i))];

    // CKM_CONCATENATE_BASE_AND_KEY takes the second key's handle and gives the base key's value followed by the
    // second key's (PKCS#11 v3.2, the miscellaneous simple key derivation mechanisms).
    internal static void Assert_ConcatenateBaseAndKey_IsBothValues(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_CONCATENATE_BASE_AND_KEY, CKM.CKM_SHA256_HMAC);
        WithSession(backend, session =>
        {
            ObjectHandle baseKey = CreateSecret(session, CKK.CKK_GENERIC_SECRET, BaseSecret, CKA.CKA_DERIVE);
            ObjectHandle second = CreateSecret(session, CKK.CKK_GENERIC_SECRET, SecondSecret, CKA.CKA_DERIVE);
            try
            {
                byte[] expected = [.. BaseSecret, .. SecondSecret];
                var mechanism = new Mechanism(CKM.CKM_CONCATENATE_BASE_AND_KEY, NativeULong(second.ObjectId));
                Assert.Equal(HMACSHA256.HashData(expected, Message),
                    Taken(() => HmacOfDerived(session, mechanism, baseKey, (ulong)expected.Length), "CKM_CONCATENATE_BASE_AND_KEY"));
            }
            finally
            {
                session.DestroyObject(second);
                session.DestroyObject(baseKey);
            }
        });
    }

    // CKM_CONCATENATE_BASE_AND_DATA, CKM_CONCATENATE_DATA_AND_BASE and CKM_XOR_BASE_AND_DATA take a
    // CK_KEY_DERIVATION_STRING_DATA (PKCS#11 v3.2). XOR gives as many bytes as the shorter of the
    // two, so its base key is in the clear (see CreateClearSecret).
    internal static void Assert_StringDataDerivation(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanisms(mechanism, CKM.CKM_SHA256_HMAC);
        byte[] expected = mechanism switch
        {
            CKM.CKM_CONCATENATE_BASE_AND_DATA => [.. BaseSecret, .. ShortData],
            CKM.CKM_CONCATENATE_DATA_AND_BASE => [.. ShortData, .. BaseSecret],
            CKM.CKM_XOR_BASE_AND_DATA => [.. BaseSecret.Zip(ShortData, (a, b) => (byte)(a ^ b))],
            _ => throw new ArgumentOutOfRangeException(nameof(mechanism)),
        };
        AssertDerivesFromGenericSecret(backend, BaseSecret, buffers => StringData(mechanism, buffers, ShortData), expected, $"{mechanism}",
            baseInTheClear: mechanism == CKM.CKM_XOR_BASE_AND_DATA);
    }

    // CKM_EXTRACT_KEY_FROM_KEY takes a CK_EXTRACT_PARAMS, the bit of the base key that is the derived key's first
    // bit, counting from the most significant bit of the first byte and wrapping around the end (PKCS#11
    // v3.2). The first row is the specification's own example: 0x329F84A9 from bit 21, two bytes, is 0x9526.
    // The base key is in the clear: three rows extract fewer bytes than it holds (see CreateClearSecret).
    public static TheoryData<string, int, int> Extractions => new()
    {
        { "329F84A9", 21, 2 },
        { "329F84A9", 0, 4 },
        { "329F84A9", 8, 4 },
        { "00112233445566778899AABBCCDDEEFF", 4, 8 },
    };

    // A backend whose wrapper says it does not wrap around skips the rows that need it.
    internal static void Assert_ExtractKeyFromKey_StartsAtTheBitGiven(IPkcs11Backend backend, string baseHex, int bit, int length,
        bool wrapsAround = true)
    {
        backend.RequireMechanisms(CKM.CKM_EXTRACT_KEY_FROM_KEY, CKM.CKM_SHA256_HMAC);
        byte[] baseValue = Convert.FromHexString(baseHex);
        int bits = baseValue.Length * 8;
        if (!wrapsAround && bit + length * 8 > bits)
            Assert.Skip($"The backend does not extract around the end of the base key (bit {bit}, {length} bytes of a {bits}-bit key).");
        byte[] expected = new byte[length];
        for (int i = 0; i < length * 8; i++)
        {
            int source = (bit + i) % bits;
            if ((baseValue[source / 8] & (0x80 >> (source % 8))) != 0)
                expected[i / 8] |= (byte)(0x80 >> (i % 8));
        }
        if (bit == 21 && baseHex == "329F84A9")
            Assert.Equal([0x95, 0x26], expected); // the reference reproduces the specification's example
        AssertDerivesFromGenericSecret(backend, baseValue, _ => new Mechanism(CKM.CKM_EXTRACT_KEY_FROM_KEY, NativeULong((ulong)bit)),
            expected, $"CKM_EXTRACT_KEY_FROM_KEY from bit {bit}", baseInTheClear: true);
    }

    // === DES parity =============================================================

    // A DES-family key a derivation makes has its parity bits set (PKCS#11 v3.2: the miscellaneous simple key
    // derivation mechanisms, and CKM_SHA1_KEY_DERIVATION, whose rule the SHA-2 derivations share): its value is the
    // bytes the mechanism gives, each with its low bit set so that it has an odd number of ones. The case reads the
    // value back and checks it, then checks the key by a DES or 3DES ECB known answer, which ignores the parity
    // bits. The input bytes have even parity, so a module that does not adjust them is seen. A digest makes no
    // DES3 key: 20 bytes cannot fill 24, and the case does not ask SHA-256 for one either.
    public static TheoryData<CKM, CKK> DesParityDerivations
    {
        get
        {
            var rows = new TheoryData<CKM, CKK>();
            foreach (CKM mechanism in new[] { CKM.CKM_CONCATENATE_BASE_AND_DATA, CKM.CKM_CONCATENATE_DATA_AND_BASE, CKM.CKM_XOR_BASE_AND_DATA, CKM.CKM_EXTRACT_KEY_FROM_KEY })
                foreach (CKK type in new[] { CKK.CKK_DES, CKK.CKK_DES2, CKK.CKK_DES3 })
                    rows.Add(mechanism, type);
            foreach (CKM mechanism in new[] { CKM.CKM_SHA1_KEY_DERIVATION, CKM.CKM_SHA256_KEY_DERIVATION })
                foreach (CKK type in new[] { CKK.CKK_DES, CKK.CKK_DES2 })
                    rows.Add(mechanism, type);
            return rows;
        }
    }

    // n bytes of even parity, distinct from one seed to another: (seed + 3i) with its low bit chosen to make the
    // count of ones even.
    private static byte[] EvenParityBytes(int n, int seed) =>
        [.. Enumerable.Range(0, n).Select(i => (byte)((seed + 3 * i) & 0xFE)).Select(b => (byte)(b | (OddParity(b) ? 1 : 0)))];

    private static bool OddParity(byte b) => (System.Numerics.BitOperations.PopCount(b) & 1) == 1;

    private static byte[] ParityAdjusted(byte[] value) => [.. value.Select(b => (byte)((b & 0xFE) | (OddParity((byte)(b & 0xFE)) ? 0 : 1)))];

    internal static void Assert_DerivedDesKey_IsParityAdjusted(IPkcs11Backend backend, CKM mechanism, CKK type)
    {
        int length = type switch { CKK.CKK_DES => 8, CKK.CKK_DES2 => 16, _ => 24 };
        CKM ecb = type == CKK.CKK_DES ? CKM.CKM_DES_ECB : CKM.CKM_DES3_ECB;
        backend.RequireMechanisms(mechanism, ecb);
        byte[] baseValue, raw;
        Func<NativeBuffers, ObjectHandle, Mechanism> derivation;
        switch (mechanism)
        {
            case CKM.CKM_CONCATENATE_BASE_AND_DATA or CKM.CKM_CONCATENATE_DATA_AND_BASE:
                {
                    baseValue = EvenParityBytes(length / 2, 0x10);
                    byte[] data = EvenParityBytes(length / 2, 0x81);
                    raw = mechanism == CKM.CKM_CONCATENATE_BASE_AND_DATA ? [.. baseValue, .. data] : [.. data, .. baseValue];
                    derivation = (buffers, _) => StringData(mechanism, buffers, data);
                    break;
                }
            case CKM.CKM_XOR_BASE_AND_DATA:
                {
                    baseValue = EvenParityBytes(length, 0x22);
                    byte[] data = EvenParityBytes(length, 0x47);
                    raw = [.. baseValue.Zip(data, (a, b) => (byte)(a ^ b))];
                    derivation = (buffers, _) => StringData(mechanism, buffers, data);
                    break;
                }
            case CKM.CKM_EXTRACT_KEY_FROM_KEY:
                // From bit 8: the base key's bytes after its first.
                baseValue = EvenParityBytes(length + 1, 0x35);
                raw = baseValue[1..];
                derivation = (_, _) => new Mechanism(mechanism, NativeULong(8));
                break;
            default:
                baseValue = EvenParityBytes(32, 0x50);
                raw = (mechanism == CKM.CKM_SHA1_KEY_DERIVATION ? SHA1.HashData(baseValue) : SHA256.HashData(baseValue))[..length];
                Assert.True(raw.Any(b => !OddParity(b)), "The digest has no byte of even parity to adjust; pick another base.");
                derivation = (_, _) => new Mechanism(mechanism);
                break;
        }
        byte[] expected = ParityAdjusted(raw);
        Assert.All(expected, b => Assert.True(OddParity(b)));

        WithSession(backend, session =>
        {
            ObjectHandle baseKey = CreateClearSecret(session, CKK.CKK_GENERIC_SECRET, baseValue, CKA.CKA_DERIVE);
            try
            {
                using var buffers = new NativeBuffers();
                using var template = new Template(
                [
                    new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, type), new(CKA.CKA_TOKEN, false),
                    new(CKA.CKA_SENSITIVE, false), new(CKA.CKA_EXTRACTABLE, true), new(CKA.CKA_ENCRYPT, true),
                ]);
                ObjectHandle derived = Taken(() => session.DeriveKey(derivation(buffers, baseKey), baseKey, template.Attributes), $"{mechanism} to a {type} key");
                try
                {
                    byte[] value = ReadAttribute(session, derived, CKA.CKA_VALUE);
                    Assert.True(value.All(OddParity), $"{mechanism} made a {type} key whose bytes are not all of odd parity: {Convert.ToHexString(value)}.");
                    Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(value));

                    byte[] block = Convert.FromHexString("0123456789abcdef");
                    byte[] kat;
                    if (type == CKK.CKK_DES)
                    {
                        using var des = DES.Create();
                        des.Key = expected;
                        kat = des.EncryptEcb(block, PaddingMode.None);
                    }
                    else
                    {
                        using var tdes = TripleDES.Create();
                        // A two-key 3DES key is K1 K2 K1; not every runtime takes the 16-byte form.
                        tdes.Key = type == CKK.CKK_DES2 ? [.. expected, .. expected[..8]] : expected;
                        kat = tdes.EncryptEcb(block, PaddingMode.None);
                    }
                    byte[] encrypted;
                    try
                    {
                        encrypted = session.Encrypt(new Mechanism(ecb), derived, block);
                    }
                    catch (Pkcs11Exception ex) when (type == CKK.CKK_DES && ex.ReturnValue == CKR.CKR_MECHANISM_INVALID)
                    {
                        // The parity is checked above; only the known answer needs the cipher. SoftHSM lists CKM_DES_ECB
                        // but runs it through OpenSSL 3's legacy provider, which its macOS and Windows builds don't load.
                        Assert.Skip($"The token derives the {type} key but refuses {ecb} at Init, so its known answer can't be checked.");
                        throw;
                    }
                    Assert.Equal(kat, encrypted);
                }
                finally { session.DestroyObject(derived); }
            }
            finally { session.DestroyObject(baseKey); }
        });
    }
}
