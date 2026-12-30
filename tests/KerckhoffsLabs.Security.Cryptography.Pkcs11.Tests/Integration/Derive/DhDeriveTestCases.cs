using System.Numerics;
using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>
/// Finite-field Diffie-Hellman on real backends: PKCS#3 (<c>CKM_DH_PKCS_KEY_PAIR_GEN</c>,
/// <c>CKM_DH_PKCS_DERIVE</c>) and ANSI X9.42 (<c>CKM_X9_42_DH_KEY_PAIR_GEN</c>, <c>CKM_X9_42_DH_DERIVE</c> with a
/// <c>CK_X9_42_DH1_DERIVE_PARAMS</c>), on the RFC 3526 2048-bit MODP group and the RFC 7919 ffdhe2048 group.
/// </summary>
/// <remarks>
/// The groups are constants here, not read from a platform API. The oracle is <see cref="BigInteger.ModPow"/>:
/// Z = y^x mod p as |p| big-endian bytes (PKCS#11 v3.2 §6.7). A derived secret is compared through an HMAC under it,
/// so a module that derives only sensitive keys runs the same cases. The peer cases mirror the ECDH ones in
/// <c>AlgorithmConformanceTestCases</c>: a value outside [2, p − 2] must be refused, make no key, and leave the
/// session able to derive. Every object is a session object, destroyed by the case. The mechanisms are outside the
/// default policy, so each case runs under a scoped <see cref="CryptoPolicy.AllowInsecure"/> lease.
/// </remarks>
internal static class DhDeriveTestCases
{
    private static readonly byte[] Message = "the quick brown fox jumps over the lazy dog"u8.ToArray();

    /// <summary>RFC 3526 §3, the 2048-bit MODP group (group 14); the generator is 2.</summary>
    internal static readonly BigInteger Modp2048 = Unsigned(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A43" +
        "1B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B" +
        "1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED5290770" +
        "96966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6" +
        "955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF");

    /// <summary>RFC 7919 Appendix A.1, ffdhe2048; the generator is 2.</summary>
    internal static readonly BigInteger Ffdhe2048 = Unsigned(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75" +
        "D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EF" +
        "E8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE763" +
        "72BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC" +
        "2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF");

    private const int Width = 256;
    private static readonly byte[] Generator = [0x02];

    // The private value the cases import, and the exponent of the peer values: fixed, so Z has an oracle.
    private static readonly BigInteger X = Unsigned(string.Concat(Enumerable.Range(0, 32).Select(i => $"{0x40 + i:X2}")));
    private static readonly BigInteger PeerExponent = Unsigned(string.Concat(Enumerable.Range(0, 32).Select(i => $"{0x80 + i:X2}")));

    // 2^PeerExponent mod p, a full-width peer whose 255-byte suffix is itself a peer in the prime-order subgroup;
    // and 2^(PeerExponent + 688) mod p, the first such power below 2^2040, so its full-width encoding leads with 0x00.
    // Both give a Z whose first byte is not zero, so no module's leading-zero handling of Z enters.
    private static BigInteger FullWidthPeer => BigInteger.ModPow(2, PeerExponent, Modp2048);
    private static BigInteger ShortPeer => BigInteger.ModPow(2, PeerExponent + 688, Modp2048);

    // 2^k mod p for the first k from PeerExponent on whose full-width encoding does not lead with 0x00 and whose
    // Z = (2^k)^X mod p does: the peer that makes the secret's leading zero byte part of the |p| bytes derived.
    private static readonly Lazy<BigInteger> LeadingZeroSecretPeerValue = new(() =>
    {
        for (BigInteger k = PeerExponent; ; k++)
        {
            BigInteger y = BigInteger.ModPow(2, k, Modp2048);
            if (BigEndian(y, Width)[0] != 0 && BigEndian(BigInteger.ModPow(y, X, Modp2048), Width)[0] == 0)
                return y;
        }
    });

    private static BigInteger LeadingZeroSecretPeer => LeadingZeroSecretPeerValue.Value;

    public static TheoryData<string> Groups => ["RFC 3526 2048-bit MODP", "RFC 7919 ffdhe2048"];

    private static BigInteger PrimeOf(string group) => group == "RFC 7919 ffdhe2048" ? Ffdhe2048 : Modp2048;

    private static BigInteger Unsigned(string hex) => new(Convert.FromHexString(hex), isUnsigned: true, isBigEndian: true);

    // v as big-endian bytes, left-padded with zeros to length bytes; with length 0, as few bytes as it takes.
    internal static byte[] BigEndian(BigInteger v, int length = 0)
    {
        byte[] minimal = v.IsZero ? [] : v.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (length == 0)
            return minimal;
        byte[] padded = new byte[length];
        minimal.CopyTo(padded, length - minimal.Length);
        return padded;
    }

    // The groups are what their RFCs say: 2048 bits, 64 leading and trailing one bits, p − 1 = 2q with 2 of order q
    // (2^q = 1, as p is 7 mod 8), and 3^(p−1) = 1. A typo in a constant fails here, not as a token's wrong answer.
    // The peers the cases send are what their comments say.
    internal static void Assert_References_AreTheRfcGroups()
    {
        foreach (BigInteger p in new[] { Modp2048, Ffdhe2048 })
        {
            Assert.Equal(2048, (int)p.GetBitLength());
            Assert.Equal(ulong.MaxValue, (ulong)(p >> 1984));
            Assert.Equal(ulong.MaxValue, (ulong)(p & ulong.MaxValue));
            BigInteger q = (p - 1) / 2;
            Assert.Equal(BigInteger.One, BigInteger.ModPow(2, q, p));
            Assert.Equal(BigInteger.One, BigInteger.ModPow(3, p - 1, p));
        }

        BigInteger p14 = Modp2048, q14 = (p14 - 1) / 2;
        BigInteger suffix = FullWidthPeer % (BigInteger.One << 2040);
        Assert.NotEqual(0, BigEndian(FullWidthPeer, Width)[0]);
        Assert.True(suffix > 1 && BigInteger.ModPow(suffix, q14, p14).IsOne, "The full-width peer's suffix is no peer in the subgroup.");
        Assert.Equal(0, BigEndian(ShortPeer, Width)[0]);
        Assert.Equal(Width - 1, BigEndian(ShortPeer).Length);
        Assert.NotEqual(0, BigEndian(BigInteger.ModPow(FullWidthPeer, X, p14), Width)[0]);
        Assert.NotEqual(0, BigEndian(BigInteger.ModPow(ShortPeer, X, p14), Width)[0]);
        Assert.NotEqual(0, BigEndian(LeadingZeroSecretPeer, Width)[0]);
        Assert.Equal(0, BigEndian(BigInteger.ModPow(LeadingZeroSecretPeer, X, p14), Width)[0]);
        Assert.True(BigInteger.ModPow(LeadingZeroSecretPeer, q14, p14).IsOne, "The leading-zero-secret peer is not in the subgroup.");
    }

    private static void WithSession(IPkcs11Backend backend, Action<Pkcs11SessionCore> body)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            body(session);
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    private sealed class Template(List<ObjectAttribute> attributes) : IDisposable
    {
        public List<ObjectAttribute> Attributes => attributes;

        public void Dispose()
        {
            foreach (ObjectAttribute attribute in attributes)
                attribute.Dispose();
        }
    }

    // The domain attributes of a key of the type given on p: X9.42 adds the subprime q = (p − 1) / 2.
    private static IEnumerable<ObjectAttribute> Domain(CKK type, BigInteger p)
    {
        yield return new(CKA.CKA_PRIME, BigEndian(p));
        yield return new(CKA.CKA_BASE, Generator);
        if (type == CKK.CKK_X9_42_DH)
            yield return new(CKA.CKA_SUBPRIME, BigEndian((p - 1) / 2));
    }

    // A DH key pair generated on p, and its public value y.
    private static (ObjectHandle Public, ObjectHandle Private, BigInteger Y) Generate(Pkcs11SessionCore session, CKK type, BigInteger p)
    {
        CKM generator = type == CKK.CKK_X9_42_DH ? CKM.CKM_X9_42_DH_KEY_PAIR_GEN : CKM.CKM_DH_PKCS_KEY_PAIR_GEN;
        using var publicTemplate = new Template([new(CKA.CKA_TOKEN, false), .. Domain(type, p)]);
        using var privateTemplate = new Template(
        [
            new(CKA.CKA_TOKEN, false), new(CKA.CKA_SENSITIVE, true), new(CKA.CKA_DERIVE, true),
        ]);
        session.GenerateKeyPair(new Mechanism(generator), publicTemplate.Attributes, privateTemplate.Attributes,
            out ObjectHandle pub, out ObjectHandle priv);
        using var read = session.GetAttributeValue(pub, [CKA.CKA_VALUE]);
        return (pub, priv, new BigInteger(read[0].GetValueAsByteArray(), isUnsigned: true, isBigEndian: true));
    }

    // The private key x on p, imported.
    private static ObjectHandle ImportPrivate(Pkcs11SessionCore session, CKK type, BigInteger p, BigInteger x)
    {
        using var template = new Template(
        [
            new(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY), new(CKA.CKA_KEY_TYPE, type), new(CKA.CKA_TOKEN, false),
            new(CKA.CKA_SENSITIVE, true), new(CKA.CKA_DERIVE, true), .. Domain(type, p), new(CKA.CKA_VALUE, BigEndian(x)),
        ]);
        return session.CreateObject(template.Attributes);
    }

    // The derivation from the peer value given, PKCS#3 or X9.42 with CKD_NULL.
    private static Mechanism Derivation(CKK type, NativeBuffers buffers, byte[] peer)
    {
        if (type == CKK.CKK_DH)
            return new Mechanism(CKM.CKM_DH_PKCS_DERIVE, peer);
        var parameter = new CK_X9_42_DH1_DERIVE_PARAMS
        {
            Kdf = (NativeCULong)(ulong)CKD.CKD_NULL,
            OtherInfoLen = (NativeCULong)0UL,
            OtherInfo = IntPtr.Zero,
            PublicDataLen = (NativeCULong)(ulong)peer.Length,
            PublicData = buffers.Of(peer),
        };
        return RawParameter.From(CKM.CKM_X9_42_DH_DERIVE, in parameter);
    }

    // Derives a |p|-byte generic secret that can only MAC, and returns the HMAC-SHA-256 of Message under it.
    private static byte[] HmacOfDerived(Pkcs11SessionCore session, Mechanism mechanism, ObjectHandle baseKey)
    {
        ObjectHandle derived;
        using (var template = new Template(
        [
            new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET),
            new(CKA.CKA_TOKEN, false), new(CKA.CKA_VALUE_LEN, (ulong)Width), new(CKA.CKA_SIGN, true),
        ]))
            derived = session.DeriveKey(mechanism, baseKey, template.Attributes);
        try { return session.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), derived, Message); }
        finally { session.DestroyObject(derived); }
    }

    private static byte[] HmacOfZ(BigInteger peer, BigInteger x, BigInteger p) =>
        HMACSHA256.HashData(BigEndian(BigInteger.ModPow(peer, x, p), Width), Message);

    // === Agreement ==============================================================

    // Two key pairs generated on the group each agree a secret with an imported key x whose public value g^x is known:
    // the generated private key derives from g^x, the imported one from the generated public value y, which lies in
    // [2, p − 2], and both secrets are the oracle's y^x mod p. A generated pair whose Z would lead with a zero byte is
    // generated again (each does with probability 1/256), so the case does not depend on a module's leading-zero
    // handling, which Assert_DhPkcs_SecretWithALeadingZero_KeepsIt tests with a fixed peer.
    internal static void Assert_DhPkcs_TwoKeyPairs_AgreeTheSameSecret(IPkcs11Backend backend, string group)
    {
        backend.RequireMechanisms(CKM.CKM_DH_PKCS_KEY_PAIR_GEN, CKM.CKM_DH_PKCS_DERIVE, CKM.CKM_SHA256_HMAC);
        AssertKeyPairsAgree(backend, CKK.CKK_DH, PrimeOf(group));
    }

    // As the PKCS#3 case, with X9.42 keys (CKA_SUBPRIME q = (p − 1) / 2) and a CK_X9_42_DH1_DERIVE_PARAMS with
    // CKD_NULL and no other info, so the secret is Z itself (PKCS#11 v3.2 §6.8).
    internal static void Assert_X942Dh_TwoKeyPairs_AgreeTheSameSecret(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_X9_42_DH_KEY_PAIR_GEN, CKM.CKM_X9_42_DH_DERIVE, CKM.CKM_SHA256_HMAC);
        AssertKeyPairsAgree(backend, CKK.CKK_X9_42_DH, Modp2048);
    }

    private static void AssertKeyPairsAgree(IPkcs11Backend backend, CKK type, BigInteger p)
    {
        WithSession(backend, session =>
        {
            ObjectHandle imported = ImportPrivate(session, type, p, X);
            byte[] importedPublic = BigEndian(BigInteger.ModPow(2, X, p));
            var pairs = new List<(ObjectHandle Public, ObjectHandle Private, BigInteger Y)>();
            try
            {
                for (int pair = 0; pair < 2; pair++)
                    pairs.Add(GenerateWithAFullWidthSecret(session, type, p));
                Assert.NotEqual(pairs[0].Y, pairs[1].Y);

                using var buffers = new NativeBuffers();
                foreach (var (_, priv, y) in pairs)
                {
                    Assert.True(y > 1 && y < p - 1, $"A generated public value is outside [2, p − 2]: {y:X}.");
                    byte[] expected = HmacOfZ(y, X, p);
                    Assert.Equal(expected, HmacOfDerived(session, Derivation(type, buffers, importedPublic), priv));
                    Assert.Equal(expected, HmacOfDerived(session, Derivation(type, buffers, BigEndian(y)), imported));
                }
            }
            finally
            {
                foreach (var (pub, priv, _) in pairs)
                {
                    session.DestroyObject(priv);
                    session.DestroyObject(pub);
                }
                session.DestroyObject(imported);
            }
        });
    }

    // A key pair generated on p whose Z with the imported key, y^X mod p, does not lead with a zero byte.
    private static (ObjectHandle Public, ObjectHandle Private, BigInteger Y) GenerateWithAFullWidthSecret(
        Pkcs11SessionCore session, CKK type, BigInteger p)
    {
        for (int attempt = 0; attempt < 32; attempt++)
        {
            var pair = Generate(session, type, p);
            if (BigEndian(BigInteger.ModPow(pair.Y, X, p), Width)[0] != 0)
                return pair;
            session.DestroyObject(pair.Private);
            session.DestroyObject(pair.Public);
        }
        throw new InvalidOperationException("32 generated key pairs in a row gave a secret that leads with a zero byte.");
    }

    // === A secret that leads with a zero byte ===================================

    // Z is y^x mod p as |p| bytes (PKCS#11 v3.2 §6.7), leading zeros kept: a peer whose Z leads with 0x00 derives a
    // |p|-byte secret, the oracle's. OpenSSL's EVP_PKEY_derive gives Z without them unless padding is asked for, so a
    // module that takes its output as is has one byte too few, and refuses the CKA_VALUE_LEN or makes another key.
    internal static void Assert_DhPkcs_SecretWithALeadingZero_KeepsIt(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_DH_PKCS_DERIVE, CKM.CKM_SHA256_HMAC);
        WithSession(backend, session =>
        {
            ObjectHandle priv = ImportPrivate(session, CKK.CKK_DH, Modp2048, X);
            try
            {
                Assert.Equal(HmacOfZ(LeadingZeroSecretPeer, X, Modp2048),
                    HmacOfDerived(session, new Mechanism(CKM.CKM_DH_PKCS_DERIVE, BigEndian(LeadingZeroSecretPeer, Width)), priv));
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // For the tripwires: the derivation of Assert_DhPkcs_SecretWithALeadingZero_KeepsIt, as DeriveDhWithPeer makes it.
    internal static (CKR Rv, byte[]? Value) DeriveDhWithALeadingZeroSecret(IPkcs11Backend backend) =>
        DeriveDhWithPeerValue(backend, BigEndian(LeadingZeroSecretPeer, Width));

    // How a case encodes the peer value of CKM_DH_PKCS_DERIVE, a big-endian integer (PKCS#11 v3.2 §6.7.6). A module
    // takes it at any length: a leading zero byte changes nothing. A full-width peer whose 255-byte suffix is itself a
    // peer catches a module that drops the first byte: it would derive another key, not refuse.
    public static TheoryData<string> PeerEncodings => ["a full-width peer", "a peer with a leading zero byte", "the same peer without it"];

    internal static void Assert_DhPkcs_ImportedKey_AgreesTheModPowSecret(IPkcs11Backend backend, string encoding)
    {
        backend.RequireMechanisms(CKM.CKM_DH_PKCS_DERIVE, CKM.CKM_SHA256_HMAC);
        (BigInteger peer, byte[] bytes) = encoding switch
        {
            "a full-width peer" => (FullWidthPeer, BigEndian(FullWidthPeer, Width)),
            "a peer with a leading zero byte" => (ShortPeer, BigEndian(ShortPeer, Width)),
            _ => (ShortPeer, BigEndian(ShortPeer)),
        };
        WithSession(backend, session =>
        {
            ObjectHandle priv = ImportPrivate(session, CKK.CKK_DH, Modp2048, X);
            try
            {
                byte[] mac = HmacOfDerived(session, new Mechanism(CKM.CKM_DH_PKCS_DERIVE, bytes), priv);
                if (encoding == "a full-width peer")
                    Assert.NotEqual(HmacOfZ(peer % (BigInteger.One << 2040), X, Modp2048), mac);
                Assert.Equal(HmacOfZ(peer, X, Modp2048), mac);
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // === Peer values outside [2, p − 2] =========================================

    // 0, 1 and p − 1 are the elements of order 1 and 2, whose Z is 0, 1 or ±1 whatever x is; p and p + 1 are not
    // below p; an empty value is no integer. Each must be refused: CKR_MECHANISM_PARAM_INVALID (§5.1.6) or
    // CKR_PUBLIC_KEY_INVALID, which C_DeriveKey may return "in preference to CKR_MECHANISM_PARAM_INVALID" for the
    // other party's public key. Through the raw dispatch, so the answer is the module's. None makes a key, and the
    // same session then derives the oracle's secret from a valid peer. answer is the code a backend's fixture records
    // for a module that refuses with another; the rest of the case holds as it is.
    public static TheoryData<string> OutOfRangePeers => ["0", "1", "p − 1", "p", "p + 1", "empty"];

    internal static byte[] PeerValue(string peer) => peer switch
    {
        "0" => [0x00],
        "1" => [0x01],
        "p − 1" => BigEndian(Modp2048 - 1),
        "p" => BigEndian(Modp2048),
        "p + 1" => BigEndian(Modp2048 + 1),
        "empty" => [],
        _ => throw new ArgumentOutOfRangeException(nameof(peer)),
    };

    internal static void Assert_DhPkcs_PeerOutOfRange_IsRefused(IPkcs11Backend backend, string peer, CKR? answer = null)
    {
        backend.RequireMechanisms(CKM.CKM_DH_PKCS_DERIVE);
        WithSession(backend, session =>
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            ObjectHandle priv = ImportPrivate(session, CKK.CKK_DH, Modp2048, X);
            try
            {
                string label = $"kl-dh-peer-{Guid.NewGuid():N}";
                CKR rv = RawDerive(lowLevel, session, PeerValue(peer), priv, label, out ObjectHandle refused);
                if (rv == CKR.CKR_OK)
                    session.DestroyObject(refused);
                Assert.True(answer is null ? rv is CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_PUBLIC_KEY_INVALID : rv == answer,
                    $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with the peer value {peer} returned {rv}" +
                    (answer is null ? "." : $"; its fixture records {answer}."));
                using (var labelAttribute = new ObjectAttribute(CKA.CKA_LABEL, label))
                    Assert.Empty(session.FindAllObjects([labelAttribute]));

                rv = RawDerive(lowLevel, session, BigEndian(FullWidthPeer, Width), priv, label, out ObjectHandle derived);
                Assert.True(rv == CKR.CKR_OK, $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with a valid peer after the refusal returned {rv}.");
                try
                {
                    if (backend.Supports(CKM.CKM_SHA256_HMAC))
                        Assert.Equal(HmacOfZ(FullWidthPeer, X, Modp2048), session.Sign(new Mechanism(CKM.CKM_SHA256_HMAC), derived, Message));
                }
                finally { session.DestroyObject(derived); }
            }
            finally { session.DestroyObject(priv); }
        });
    }

    // For the tripwires: the derivation of Assert_DhPkcs_PeerOutOfRange_IsRefused from the peer given, into an
    // extractable, non-sensitive generic secret whose value is read back when the module makes one.
    internal static (CKR Rv, byte[]? Value) DeriveDhWithPeer(IPkcs11Backend backend, string peer) =>
        DeriveDhWithPeerValue(backend, PeerValue(peer));

    private static (CKR Rv, byte[]? Value) DeriveDhWithPeerValue(IPkcs11Backend backend, byte[] peer)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        ObjectHandle priv = ImportPrivate(session, CKK.CKK_DH, Modp2048, X);
        try
        {
            using var scope = new MechanismParameterScope();
            CK_MECHANISM mech = new Mechanism(CKM.CKM_DH_PKCS_DERIVE, peer).Marshal(scope, out _);
            using var template = new Template(
            [
                new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET),
                new(CKA.CKA_TOKEN, false), new(CKA.CKA_VALUE_LEN, (ulong)Width),
                new(CKA.CKA_SENSITIVE, false), new(CKA.CKA_EXTRACTABLE, true),
            ]);
            CK_ATTRIBUTE[] attributes = [.. template.Attributes.Select(a => a.DangerousCkAttribute)];
            CKR rv = backend.Library.LowLevelLibrary!.C_DeriveKey((NativeCULong)session.SessionId, in mech,
                (NativeCULong)priv.ObjectId, attributes, out NativeCULong handle);
            if (rv != CKR.CKR_OK)
                return (rv, null);
            var derived = new ObjectHandle((ulong)handle);
            try
            {
                using var read = session.GetAttributeValue(derived, [CKA.CKA_VALUE]);
                return (rv, read[0].GetValueAsByteArray());
            }
            finally { session.DestroyObject(derived); }
        }
        finally
        {
            session.DestroyObject(priv);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // C_DeriveKey(CKM_DH_PKCS_DERIVE) of a |p|-byte session generic secret with the label and CKA_SIGN.
    private static CKR RawDerive(LowLevelPkcs11Library lowLevel, Pkcs11SessionCore session, byte[] peer, ObjectHandle baseKey,
        string label, out ObjectHandle derived)
    {
        using var template = new Template(
        [
            new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET),
            new(CKA.CKA_TOKEN, false), new(CKA.CKA_VALUE_LEN, (ulong)Width), new(CKA.CKA_SIGN, true),
            new(CKA.CKA_LABEL, label),
        ]);
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = new Mechanism(CKM.CKM_DH_PKCS_DERIVE, peer).Marshal(scope, out _);
        CK_ATTRIBUTE[] attributes = [.. template.Attributes.Select(a => a.DangerousCkAttribute)];
        CKR rv = lowLevel.C_DeriveKey((NativeCULong)session.SessionId, in mech, (NativeCULong)baseKey.ObjectId, attributes, out NativeCULong handle);
        derived = new ObjectHandle((ulong)handle);
        return rv;
    }
}
