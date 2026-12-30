using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests;

/// <summary>
/// Helpers for creating ephemeral session-only test keys without depending on
/// Session.GenerateKey* (Phase 4 work). Each helper returns an ObjectHandle;
/// the caller destroys it when done.
/// </summary>
internal static class TestKeys
{
    /// <summary>
    /// The <c>CKA_ID</c> for a test key labelled <paramref name="label"/>: the SHA-1 of the label, 20 bytes,
    /// the size a key identifier conventionally has (the SHA-1 of the public key). PKCS#11 sets no limit
    /// on the length, but tokens do: FreeHSM refuses an identifier over 32 bytes, which the label itself
    /// (a prefix and a GUID) exceeds.
    /// </summary>
    public static byte[] IdFor(string label) => System.Security.Cryptography.SHA1.HashData(System.Text.Encoding.UTF8.GetBytes(label));

    public static ObjectHandle CreateAes256Key(Pkcs11SessionCore session, byte[] rawKey)
    {
        if (rawKey.Length != 32)
            throw new ArgumentException("AES-256 key must be 32 bytes.", nameof(rawKey));

        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, rawKey);

        var template = new List<ObjectAttribute>
            { attrClass, attrKeyType, attrToken, attrEncrypt, attrDecrypt, attrValue };
        return session.CreateObject(template);
    }

    /// <summary>
    /// Generates a random 256-bit AES key with wrap/unwrap usage — a session-only KEK.
    /// </summary>
    public static ObjectHandle GenerateAes256WrappingKey(Pkcs11SessionCore session)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrValueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
        using var attrUnwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);

        var template = new List<ObjectAttribute>
            { attrClass, attrKeyType, attrValueLen, attrToken, attrWrap, attrUnwrap };
        var mechanism = new Mechanism(CKM.CKM_AES_KEY_GEN);
        return session.GenerateKey(mechanism, template);
    }

    public static ObjectHandle CreateChaCha20Key(Pkcs11SessionCore session, byte[] rawKey)
    {
        if (rawKey.Length != 32)
            throw new ArgumentException("ChaCha20 key must be 32 bytes.", nameof(rawKey));

        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_CHACHA20);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, rawKey);

        var template = new List<ObjectAttribute>
            { attrClass, attrKeyType, attrToken, attrEncrypt, attrDecrypt, attrValue };
        return session.CreateObject(template);
    }

    /// <summary>
    /// Imports a generic-secret key with a known value (e.g. for HMAC known-answer tests).
    /// </summary>
    public static ObjectHandle CreateGenericSecretKey(Pkcs11SessionCore session, byte[] rawKey)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, rawKey);

        var template = new List<ObjectAttribute>
            { attrClass, attrKeyType, attrToken, attrSign, attrVerify, attrValue };
        return session.CreateObject(template);
    }

    // DER-encoded ASN.1 OID for id-Ed25519 (1.3.101.112): 06 03 2B 65 70.
    private static readonly byte[] Ed25519Params = [0x06, 0x03, 0x2B, 0x65, 0x70];

    /// <summary>
    /// Imports an Ed25519 private key from its 32-byte seed (RFC 8032 secret scalar input).
    /// </summary>
    public static ObjectHandle CreateEd25519PrivateKey(Pkcs11SessionCore session, byte[] seed)
    {
        if (seed.Length != 32)
            throw new ArgumentException("Ed25519 seed must be 32 bytes.", nameof(seed));

        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var attrParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, Ed25519Params);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, seed);

        var template = new List<ObjectAttribute>
            { attrClass, attrKeyType, attrToken, attrSign, attrParams, attrValue };
        return session.CreateObject(template);
    }

    /// <summary>
    /// Imports an Ed25519 public key from its 32-byte encoded point (RFC 8032 public key). CKA_EC_POINT is
    /// the raw point, as PKCS#11 v3.1+ specifies, or the point in a DER OCTET STRING when
    /// <paramref name="derEncodedPoint"/> (<see cref="IPkcs11Backend.EcxPointIsDerEncoded"/>: SoftHSM).
    /// </summary>
    public static ObjectHandle CreateEd25519PublicKey(Pkcs11SessionCore session, byte[] point, bool derEncodedPoint)
    {
        if (point.Length != 32)
            throw new ArgumentException("Ed25519 public point must be 32 bytes.", nameof(point));
        byte[] ecPoint = derEncodedPoint ? [0x04, 0x20, .. point] : point;

        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var attrParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, Ed25519Params);
        using var attrPoint = new ObjectAttribute(CKA.CKA_EC_POINT, ecPoint);

        var template = new List<ObjectAttribute>
            { attrClass, attrKeyType, attrToken, attrVerify, attrParams, attrPoint };
        return session.CreateObject(template);
    }

    /// <summary>
    /// Opens a R/W session on the backend's slot, authenticated per the backend's model (a normal-user
    /// login on most backends; no login on a login-not-required token). Caller disposes.
    /// </summary>
    public static Pkcs11SessionCore OpenLoggedInSession(IPkcs11Backend backend)
    {
        var slot = backend.Library.GetSlotList()
            .First(s => (NativeCULong)s.SlotId.Value == backend.SlotId);
        var session = slot.OpenSessionCore();
        try
        {
            if (backend.RequiresUserLogin)
            {
                using var pin = new SecurePin(backend.UserPin.Span);
                session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
            }
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>
    /// <see cref="OpenLoggedInSession"/> for a <see langword="using"/>: the returned scope logs the session
    /// out (when the backend needed a login) and closes it on dispose, which <see cref="Pkcs11SessionCore.Dispose()"/>
    /// alone does not. The logout is best-effort, so a failing one cannot replace the test's own exception.
    /// </summary>
    public static LoggedInSessionScope OpenLoggedInSessionScope(IPkcs11Backend backend) =>
        new(backend, OpenLoggedInSession(backend));

    /// <summary>A session from <see cref="OpenLoggedInSessionScope"/>; see there.</summary>
    internal sealed class LoggedInSessionScope(IPkcs11Backend backend, Pkcs11SessionCore session) : IDisposable
    {
        public Pkcs11SessionCore Session => session;

        public void Dispose()
        {
            try
            {
                LogoutIfRequired(backend, session);
            }
            finally
            {
                session.Dispose();
            }
        }
    }

    /// <summary>
    /// Logs the session out, but only when the backend authenticates with a login. A
    /// login-not-required token (NSS softoken's public crypto services) was never logged in, so
    /// <c>C_Logout</c> would return <c>CKR_USER_NOT_LOGGED_IN</c>; this no-ops there. Lets the shared
    /// test cases tear down uniformly across both auth models.
    /// </summary>
    public static void LogoutIfRequired(IPkcs11Backend backend, Pkcs11SessionCore session)
    {
        if (backend.RequiresUserLogin)
            session.SendLogout();
    }

    /// <summary>
    /// Generates an RSA-2048 key pair as session objects.
    /// Returns (publicHandle, privateHandle).
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateRsa2048KeyPair(Pkcs11SessionCore session)
    {
        var mechanism = new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var pubKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var pubEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var pubWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
        using var pubModBits = new ObjectAttribute(CKA.CKA_MODULUS_BITS, (ulong)2048);
        using var pubExp = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, [0x01, 0x00, 0x01]);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var privKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var privDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
        using var privUnwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);

        var pubTemplate = new List<ObjectAttribute>
            { pubClass, pubKeyType, pubToken, pubEncrypt, pubWrap, pubModBits, pubExp };
        var privTemplate = new List<ObjectAttribute>
            { privClass, privKeyType, privToken, privSensitive, privDecrypt, privUnwrap };

        session.GenerateKeyPair(mechanism, pubTemplate, privTemplate, out var pub, out var priv);
        return (pub, priv);
    }

    /// <summary>
    /// Generates an RSA-2048 key pair configured for sign/verify (CKA_SIGN + CKA_VERIFY) as session objects.
    /// Returns (publicHandle, privateHandle).
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateRsa2048SigningKeyPair(Pkcs11SessionCore session)
    {
        var mechanism = new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var pubKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var pubVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var pubModBits = new ObjectAttribute(CKA.CKA_MODULUS_BITS, (ulong)2048);
        using var pubExp = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, [0x01, 0x00, 0x01]);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var privKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var privSign = new ObjectAttribute(CKA.CKA_SIGN, true);

        var pubTemplate = new List<ObjectAttribute> { pubClass, pubKeyType, pubToken, pubVerify, pubModBits, pubExp };
        var privTemplate = new List<ObjectAttribute> { privClass, privKeyType, privToken, privSensitive, privSign };

        session.GenerateKeyPair(mechanism, pubTemplate, privTemplate, out var pub, out var priv);
        return (pub, priv);
    }

    // DER-encoded ASN.1 OIDs for the NIST P-curves (the CKA_EC_PARAMS value).
    //   P-256 = 1.2.840.10045.3.1.7   P-384 = 1.3.132.0.34   P-521 = 1.3.132.0.35
    public static readonly byte[] EcP256Oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    public static readonly byte[] EcP384Oid = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    public static readonly byte[] EcP521Oid = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];

    // brainpoolP256r1/P384r1/P512r1 = 1.3.36.3.3.2.8.1.1.{7,11,13} (RFC 5639)   secp256k1 = 1.3.132.0.10 (SEC 2)
    public static readonly byte[] EcBrainpoolP256r1Oid = [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07];
    public static readonly byte[] EcBrainpoolP384r1Oid = [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B];
    public static readonly byte[] EcBrainpoolP512r1Oid = [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D];
    public static readonly byte[] EcSecp256k1Oid = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A];

    /// <summary>Maps a curve name ("P-256", "brainpoolP384r1", "secp256k1", ...) to its DER-encoded CKA_EC_PARAMS OID.</summary>
    public static byte[] EcParams(string curve) => curve switch
    {
        "P-256" => EcP256Oid,
        "P-384" => EcP384Oid,
        "P-521" => EcP521Oid,
        "brainpoolP256r1" => EcBrainpoolP256r1Oid,
        "brainpoolP384r1" => EcBrainpoolP384r1Oid,
        "brainpoolP512r1" => EcBrainpoolP512r1Oid,
        "secp256k1" => EcSecp256k1Oid,
        _ => throw new ArgumentOutOfRangeException(nameof(curve), curve, "Unknown EC curve."),
    };

    /// <summary>
    /// Generates an EC key pair on the P-256 (secp256r1) curve as session objects.
    /// Returns (publicHandle, privateHandle).
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateEcP256KeyPair(Pkcs11SessionCore session)
        => GenerateEcKeyPair(session, EcP256Oid);

    /// <summary>
    /// Generates an EC key pair on the curve identified by the DER-encoded
    /// <paramref name="ecParams"/> OID, as session objects. Returns (publicHandle, privateHandle).
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateEcKeyPair(Pkcs11SessionCore session, byte[] ecParams)
    {
        var mechanism = new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN);

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var pubKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var pubVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var pubParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ecParams);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var privKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var privSign = new ObjectAttribute(CKA.CKA_SIGN, true);

        var pubTemplate = new List<ObjectAttribute> { pubClass, pubKeyType, pubToken, pubVerify, pubParams };
        var privTemplate = new List<ObjectAttribute> { privClass, privKeyType, privToken, privSensitive, privSign };

        session.GenerateKeyPair(mechanism, pubTemplate, privTemplate, out var pub, out var priv);
        return (pub, priv);
    }

    /// <summary>
    /// Generates an Ed25519 key pair as session objects.
    /// Returns (publicHandle, privateHandle). Requires SoftHSM2 2.6+; not supported by pkcs11-mock.
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateEd25519KeyPair(Pkcs11SessionCore session)
    {
        var mechanism = new Mechanism(CKM.CKM_EC_EDWARDS_KEY_PAIR_GEN);

        // DER-encoded ASN.1 OID for id-Ed25519 (1.3.101.112):
        // 06 03 2B 65 70
        byte[] ed25519Params = [0x06, 0x03, 0x2B, 0x65, 0x70];

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var pubKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var pubVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var pubParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ed25519Params);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var privKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var privSign = new ObjectAttribute(CKA.CKA_SIGN, true);

        var pubTemplate = new List<ObjectAttribute> { pubClass, pubKeyType, pubToken, pubVerify, pubParams };
        var privTemplate = new List<ObjectAttribute> { privClass, privKeyType, privToken, privSensitive, privSign };

        session.GenerateKeyPair(mechanism, pubTemplate, privTemplate, out var pub, out var priv);
        return (pub, priv);
    }

    /// <summary>
    /// Generates an Ed448 key pair as session objects.
    /// Returns (publicHandle, privateHandle). Requires SoftHSM2 2.6+; not supported by pkcs11-mock.
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateEd448KeyPair(Pkcs11SessionCore session)
    {
        var mechanism = new Mechanism(CKM.CKM_EC_EDWARDS_KEY_PAIR_GEN);

        // DER-encoded ASN.1 OID for id-Ed448 (1.3.101.113):
        // 06 03 2B 65 71
        byte[] ed448Params = [0x06, 0x03, 0x2B, 0x65, 0x71];

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var pubKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var pubVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var pubParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ed448Params);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var privKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC_EDWARDS);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var privSign = new ObjectAttribute(CKA.CKA_SIGN, true);

        var pubTemplate = new List<ObjectAttribute> { pubClass, pubKeyType, pubToken, pubVerify, pubParams };
        var privTemplate = new List<ObjectAttribute> { privClass, privKeyType, privToken, privSensitive, privSign };

        session.GenerateKeyPair(mechanism, pubTemplate, privTemplate, out var pub, out var priv);
        return (pub, priv);
    }

    /// <summary>
    /// Generates an ML-DSA key pair of the given parameter set as session objects.
    /// Returns (publicHandle, privateHandle).
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) GenerateMlDsaKeyPair(Pkcs11SessionCore session, CkpMlDsa parameterSet)
    {
        var mechanism = new Mechanism(CKM.CKM_ML_DSA_KEY_PAIR_GEN);

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var pubKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_ML_DSA);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var pubVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var pubParameterSet = new ObjectAttribute(CKA.CKA_PARAMETER_SET, (ulong)parameterSet);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var privKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_ML_DSA);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var privSign = new ObjectAttribute(CKA.CKA_SIGN, true);

        var pubTemplate = new List<ObjectAttribute> { pubClass, pubKeyType, pubToken, pubVerify, pubParameterSet };
        var privTemplate = new List<ObjectAttribute> { privClass, privKeyType, privToken, privSensitive, privSign };

        session.GenerateKeyPair(mechanism, pubTemplate, privTemplate, out var pub, out var priv);
        return (pub, priv);
    }

    // === Fixed-key imports for known-answer tests =========================================

    /// <summary>Imports an RSA public key from its big-endian modulus and exponent (verify/encrypt).</summary>
    public static ObjectHandle ImportRsaPublicKey(Pkcs11SessionCore session, byte[] modulus, byte[] exponent)
    {
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var enc = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var n = new ObjectAttribute(CKA.CKA_MODULUS, modulus);
        using var e = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, exponent);
        return session.CreateObject([c, t, tok, verify, enc, n, e]);
    }

    /// <summary>Imports an RSA private key from its CRT components (big-endian), usable for decrypt.</summary>
    public static ObjectHandle ImportRsaPrivateKey(
        Pkcs11SessionCore session, byte[] modulus, byte[] publicExponent, byte[] privateExponent,
        byte[] prime1, byte[] prime2, byte[] exponent1, byte[] exponent2, byte[] coefficient)
    {
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var dec = new ObjectAttribute(CKA.CKA_DECRYPT, true);
        using var n = new ObjectAttribute(CKA.CKA_MODULUS, modulus);
        using var e = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, publicExponent);
        using var d = new ObjectAttribute(CKA.CKA_PRIVATE_EXPONENT, privateExponent);
        using var p = new ObjectAttribute(CKA.CKA_PRIME_1, prime1);
        using var q = new ObjectAttribute(CKA.CKA_PRIME_2, prime2);
        using var dp = new ObjectAttribute(CKA.CKA_EXPONENT_1, exponent1);
        using var dq = new ObjectAttribute(CKA.CKA_EXPONENT_2, exponent2);
        using var iq = new ObjectAttribute(CKA.CKA_COEFFICIENT, coefficient);
        return session.CreateObject([c, t, tok, dec, n, e, d, p, q, dp, dq, iq]);
    }

    /// <summary>
    /// Imports the BCL RSA key <paramref name="rsa"/> as a session key pair for signatures with message
    /// recovery: the public key has <c>CKA_VERIFY</c> and the private key <c>CKA_SIGN</c>, and both have
    /// <c>CKA_VERIFY_RECOVER</c> / <c>CKA_SIGN_RECOVER</c> set to <paramref name="recover"/>. An imported key, so
    /// that a C_SignRecover result can be checked against the BCL's deterministic PKCS#1 v1.5 signature.
    /// Returns (publicHandle, privateHandle).
    /// </summary>
    public static (ObjectHandle pub, ObjectHandle priv) ImportRsaRecoveryKeyPair(Pkcs11SessionCore session, System.Security.Cryptography.RSA rsa, bool recover = true)
    {
        System.Security.Cryptography.RSAParameters k = rsa.ExportParameters(includePrivateParameters: true);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var n = new ObjectAttribute(CKA.CKA_MODULUS, k.Modulus!);
        using var e = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, k.Exponent!);

        using var pubClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var verifyRecover = new ObjectAttribute(CKA.CKA_VERIFY_RECOVER, recover);
        ObjectHandle pub = session.CreateObject([pubClass, keyType, token, verify, verifyRecover, n, e]);

        using var privClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var signRecover = new ObjectAttribute(CKA.CKA_SIGN_RECOVER, recover);
        using var d = new ObjectAttribute(CKA.CKA_PRIVATE_EXPONENT, k.D!);
        using var p = new ObjectAttribute(CKA.CKA_PRIME_1, k.P!);
        using var q = new ObjectAttribute(CKA.CKA_PRIME_2, k.Q!);
        using var dp = new ObjectAttribute(CKA.CKA_EXPONENT_1, k.DP!);
        using var dq = new ObjectAttribute(CKA.CKA_EXPONENT_2, k.DQ!);
        using var iq = new ObjectAttribute(CKA.CKA_COEFFICIENT, k.InverseQ!);
        ObjectHandle priv;
        try
        {
            priv = session.CreateObject([privClass, keyType, token, sign, signRecover, n, e, d, p, q, dp, dq, iq]);
        }
        catch
        {
            session.DestroyObject(pub);
            throw;
        }
        return (pub, priv);
    }

    /// <summary>
    /// The input of a CKM_RSA_PKCS signature with message recovery that equals the BCL's PKCS#1 v1.5
    /// SHA-256 signature of <paramref name="message"/>: the DER DigestInfo of its SHA-256 hash (RFC 8017 §9.2).
    /// </summary>
    public static byte[] Sha256DigestInfo(ReadOnlySpan<byte> message) =>
        [0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
         .. System.Security.Cryptography.SHA256.HashData(message)];

    /// <summary>
    /// Encodes a NIST P-curve public point as the PKCS#11 CKA_EC_POINT / ECDH peer-point form:
    /// the uncompressed point (0x04 ‖ X ‖ Y) wrapped in a DER OCTET STRING. A P-521 point is 133 bytes, past the
    /// 127 a short-form length holds, so its length takes the long form (81 85).
    /// </summary>
    public static byte[] DerEcPoint(byte[] x, byte[] y)
    {
        byte[] raw = [0x04, .. x, .. y];
        return raw.Length < 0x80 ? [0x04, (byte)raw.Length, .. raw] : [0x04, 0x81, (byte)raw.Length, .. raw];
    }

    /// <summary>Imports a NIST P-256 public key from its affine coordinates (verify/derive peer).</summary>
    public static ObjectHandle ImportEcP256PublicKey(Pkcs11SessionCore session, byte[] x, byte[] y)
    {
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var verify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var prm = new ObjectAttribute(CKA.CKA_EC_PARAMS, EcP256Oid);
        using var pt = new ObjectAttribute(CKA.CKA_EC_POINT, DerEcPoint(x, y));
        return session.CreateObject([c, t, tok, verify, prm, pt]);
    }

    /// <summary>Imports a NIST P-256 private key from its scalar (big-endian), usable for ECDH derive.</summary>
    public static ObjectHandle ImportEcP256PrivateKey(Pkcs11SessionCore session, byte[] scalar)
    {
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var derive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var prm = new ObjectAttribute(CKA.CKA_EC_PARAMS, EcP256Oid);
        using var v = new ObjectAttribute(CKA.CKA_VALUE, scalar);
        return session.CreateObject([c, t, tok, derive, prm, v]);
    }

    /// <summary>Imports an AES key wrapping key (CKA_WRAP/CKA_UNWRAP) from raw bytes.</summary>
    public static ObjectHandle ImportAesWrappingKey(Pkcs11SessionCore session, byte[] rawKey)
    {
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var wrap = new ObjectAttribute(CKA.CKA_WRAP, true);
        using var unwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);
        using var v = new ObjectAttribute(CKA.CKA_VALUE, rawKey);
        return session.CreateObject([c, t, tok, wrap, unwrap, v]);
    }

    /// <summary>Imports an extractable AES key (a wrap target) from raw bytes.</summary>
    public static ObjectHandle ImportExtractableAesKey(Pkcs11SessionCore session, byte[] rawKey)
    {
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var extract = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var enc = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var v = new ObjectAttribute(CKA.CKA_VALUE, rawKey);
        return session.CreateObject([c, t, tok, extract, enc, v]);
    }
}
