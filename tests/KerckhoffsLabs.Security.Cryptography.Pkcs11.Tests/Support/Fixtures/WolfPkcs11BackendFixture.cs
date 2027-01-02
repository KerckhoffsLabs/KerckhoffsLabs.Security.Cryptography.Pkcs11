using System.Reflection;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture wrapping wolfPKCS11 — another fully independent real PKCS#11 implementation
/// alongside SoftHSM2, opencryptoki, NSS softoken, Kryoptic, BouncyHsm, Craton HSM and FreeHSM. A C
/// PKCS#11 v3.2 module on wolfCrypt, with ML-KEM and ML-DSA, used here with its own file-based software
/// token (not its wolfTPM backend).
///
/// Uses the library built from the vendor/wolfpkcs11 and vendor/wolfssl submodules and placed next to the
/// test assembly by the BuildWolfPkcs11 MSBuild target; <see cref="Settings.WolfPkcs11LibraryPath"/> may
/// override the path for local debugging. Linux-only for now (see build-wolfpkcs11.sh).
///
/// Like FreeHSM, wolfPKCS11 implements <c>C_InitToken</c>/<c>C_InitPIN</c>, so the token is provisioned
/// through the library under test. Its token store goes to a fresh owner-only temporary directory named by
/// <c>WOLFPKCS11_TOKEN_PATH</c>, so every run starts from a factory-state token, leaves nothing behind and
/// never touches the default <c>~/.wolfPKCS11</c>.
/// </summary>
public sealed class WolfPkcs11BackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.SoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.UserPin);
    public string TokenLabel { get; } = "phase1-test-token";

    /// <summary>The set of <see cref="CKM"/> mechanisms exposed by the token (from <c>C_GetMechanismList</c>).
    /// Populated at fixture construction. Empty when wolfPKCS11 is unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when <paramref name="mechanism"/> appears in the token's mechanism list.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    /// <summary>The directory named by <c>WOLFPKCS11_TOKEN_PATH</c>, where the module keeps its token.</summary>
    internal string TokenDirectory { get; } = string.Empty;

    public static bool WolfPkcs11Available =>
        (Settings.WolfPkcs11LibraryPath is { } p && File.Exists(p)) ||
        BuiltLibraryPath() is not null;

    // What wolfPKCS11 at the vendored commit (v2.2.0) does differently from PKCS#11 v3.2 that the shared
    // cases run into. Each flag is false while it stands, a gate or a wrapper check skips the cases it
    // breaks, and the matching WolfPkcs11QuirkTests tripwire fails once it is fixed: set the flag to true
    // then and delete the tripwire.

    /// <summary>
    /// False while <c>C_DeriveKey</c> overrides the template's <c>CKA_SENSITIVE</c> and <c>CKA_EXTRACTABLE</c> from the
    /// base key: a sensitive base gives a sensitive key and a non-extractable base a non-extractable one, whatever the
    /// template asks, so the value of an ECDH secret or an HKDF output cannot be read back. For <c>CKM_ECDH1_DERIVE</c>
    /// (§6.3.17) and <c>CKM_HKDF_DERIVE</c> (§6.62.3) the template may set either value; the base key decides only
    /// <c>CKA_ALWAYS_SENSITIVE</c> and <c>CKA_NEVER_EXTRACTABLE</c>. Reported upstream as wolfSSL/wolfPKCS11#271,
    /// closed by PR #286 another way: a template weaker than the base key is refused with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>, and the base key's protection is still inherited.
    /// </summary>
    public const bool WolfPkcs11DerivedKeysTakeTheTemplatesSensitivity = false;

    /// <summary>
    /// False while RSA-OAEP refuses an empty message: <c>C_Encrypt</c> of zero bytes gives <c>CKR_FUNCTION_FAILED</c>
    /// and <c>C_Decrypt</c> of another implementation's ciphertext of it <c>CKR_ENCRYPTED_DATA_INVALID</c>, though RFC
    /// 8017 §7.1 allows any length up to k - 2hLen - 2. Reported upstream as wolfSSL/wolfPKCS11#270 and declined: it
    /// would change wolfCrypt's RSA decryption for every caller, so PR #281 documents the limit instead.
    /// </summary>
    public const bool WolfPkcs11AcceptsEmptyOaepMessage = false;

    /// <summary>
    /// False while <c>C_Verify</c> answers a malformed or out-of-range signature with <c>CKR_FUNCTION_FAILED</c>
    /// instead of <c>CKR_SIGNATURE_INVALID</c>, so the caller cannot tell a bad signature from a failing token: every
    /// altered PKCS#1 v1.5 RSA signature, an RSA-PSS one at or above the modulus, an ECDSA P-521 one whose r or s has a
    /// bit above the 521st set, and an ML-DSA one whose hint encoding is malformed (FIPS 204 §7.3 rejects it like any
    /// other invalid signature). Correctly encoded wrong signatures get <c>CKR_SIGNATURE_INVALID</c>. Which one a
    /// one-bit flip gives depends on the bit and the signature, so the cases that alter a signature would fail at
    /// random. Fixed upstream in wolfSSL/wolfPKCS11 PR #284 (reported in #267), not yet in the pinned version.
    /// </summary>
    public const bool WolfPkcs11RejectsMalformedSignatures = false;

    /// <summary>
    /// False while <c>C_Verify</c> answers an RSA signature of the wrong length (empty, cut short or padded, PSS and
    /// PKCS#1 v1.5 alike) with <c>CKR_FUNCTION_FAILED</c> instead of <c>CKR_SIGNATURE_LEN_RANGE</c>. Fixed upstream in
    /// wolfSSL/wolfPKCS11 PR #284 (reported in #267), not yet in the pinned version.
    /// </summary>
    public const bool WolfPkcs11RejectsWrongLengthRsaSignatures = false;

    /// <summary>
    /// False while <c>CKM_RSA_PKCS_KEY_PAIR_GEN</c> advertises 1024 bits as its minimum (a constant in
    /// <c>src/slot.c</c>) but fails to make a 1024-bit key with <c>CKR_FUNCTION_FAILED</c>: wolfSSL's default
    /// <c>RSA_MIN_SIZE</c> is 2048. Fixed upstream in wolfSSL/wolfPKCS11 PR #285 (reported in #269), not yet in the
    /// pinned version.
    /// </summary>
    public const bool WolfPkcs11GeneratesItsMinimumRsaKeySize = false;

    /// <summary>
    /// False while <c>CKA_WRAP_TEMPLATE</c> and <c>CKA_UNWRAP_TEMPLATE</c> make <c>C_GenerateKey</c> fail with
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>: wolfPKCS11 lists them as byte arrays (<c>src/crypto.c</c>) rather than the
    /// attribute arrays PKCS#11 v3.2 §4.11 defines, so no key-encryption key with a template can be made, and <see
    /// cref="Pkcs11Session.GenerateAesKeyEncryptionKey"/> fails. Fixed upstream in wolfSSL/wolfPKCS11 PR #299 (reported
    /// in #272), not yet in the pinned version.
    /// </summary>
    public const bool WolfPkcs11AcceptsWrapTemplates = false;

    /// <summary>
    /// A capability, not a departure from PKCS#11: false while wolfPKCS11 wraps and unwraps only RSA private keys and
    /// AES, generic-secret and HKDF keys (<c>CHECK_WRAPPABLE</c> in <c>src/crypto.c</c>), so an EC private key cannot
    /// be unwrapped (<c>CKR_KEY_NOT_WRAPPABLE</c>). No mechanism flag says so. Fixed upstream in wolfSSL/wolfPKCS11 PR
    /// #297 (reported in #272), not yet in the pinned version.
    /// </summary>
    public const bool WolfPkcs11UnwrapsEcPrivateKeys = false;

    /// <summary>
    /// False while a session object is visible only to the session that made it: wolfPKCS11 keeps session objects per
    /// session, so another session of the application finds nothing and its handle is invalid there. PKCS#11 v3.2
    /// §5.6.2 (<c>C_CloseSession</c>) has a session object used by the application's other sessions until the session
    /// that made it closes. Fixed upstream in wolfSSL/wolfPKCS11 PR #290 (reported in #274), not yet in the pinned
    /// version.
    /// </summary>
    public const bool WolfPkcs11SharesSessionObjectsAcrossSessions = false;

    /// <summary>
    /// A capability, not a departure from PKCS#11: false while wolfPKCS11 has no context-specific login. Its
    /// <c>C_Login</c> answers <c>CKU_CONTEXT_SPECIFIC</c> with <c>CKR_OPERATION_NOT_INITIALIZED</c>
    /// (<c>src/slot.c</c>), and so that no key is marked for an authentication it cannot enforce, a template with
    /// <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c> is refused with <c>CKR_ATTRIBUTE_VALUE_INVALID</c> (<c>src/crypto.c</c>).
    /// Reported upstream: wolfSSL/wolfPKCS11#338.
    /// </summary>
    public const bool WolfPkcs11TakesAContextSpecificLogin = false;

    /// <summary>Gate for the <c>CKA_ALWAYS_AUTHENTICATE</c> cases: see <see cref="WolfPkcs11TakesAContextSpecificLogin"/>.</summary>
    public static bool ContextLoginAvailable => WolfPkcs11Available && WolfPkcs11TakesAContextSpecificLogin;

    /// <summary>
    /// False while the hash-and-sign mechanisms (every <c>CKM_SHA*_RSA_PKCS</c>, <c>CKM_SHA*_RSA_PKCS_PSS</c> and
    /// <c>CKM_ECDSA_SHA*</c>) and AES-ECB encryption work single-part only: <c>C_SignUpdate</c>, <c>C_VerifyUpdate</c>
    /// and <c>C_EncryptUpdate</c> return <c>CKR_MECHANISM_INVALID</c>, though PKCS#11 v3.2 defines them multi-part and
    /// the token advertises them for <c>CKF_SIGN</c>, <c>CKF_VERIFY</c> and <c>CKF_ENCRYPT</c>. AES-CBC, AES-GCM,
    /// AES-CTS, CMAC and the HMACs work multi-part. Fixed upstream in wolfSSL/wolfPKCS11 PR #288 (reported in #273),
    /// not yet in the pinned version.
    /// </summary>
    public const bool WolfPkcs11DoesMultipartSignAndEcb = false;

    /// <summary>
    /// False while <c>C_GetAttributeValue</c> with a buffer too small for the value returns <c>CKR_BUFFER_TOO_SMALL</c>
    /// but leaves the attribute's <c>ulValueLen</c> as the caller gave it, where PKCS#11 v3.2 §5.7.5 sets it to
    /// <c>CK_UNAVAILABLE_INFORMATION</c>: a caller cannot tell which attribute was short. Fixed upstream in
    /// wolfSSL/wolfPKCS11 PR #285 (reported in #276), not yet in the pinned version.
    /// </summary>
    public const bool WolfPkcs11MarksAShortBufferUnavailable = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> makes a <c>CKO_PRIVATE_KEY</c> of the secret key type <c>CKK_AES</c>: the
    /// template is taken with <c>CKR_OK</c>, where PKCS#11 v3.2 §4.1.1 point 5 refuses a set of values that cannot
    /// hold together (<c>CKR_TEMPLATE_INCONSISTENT</c>). A <c>CKO_SECRET_KEY</c> of type <c>CKK_EC</c> is refused.
    /// Fixed upstream after v2.2.0 (wolfSSL/wolfPKCS11#263 checks the class against the key type).
    /// WolfPkcs11QuirkTests.PrivateKeyOfASecretKeyType_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAPrivateKeyOfASecretKeyType = false;

    /// <summary>
    /// False while <c>C_VerifyRecover</c>, with another operation active and no verification with recovery, answers
    /// <c>CKR_MECHANISM_INVALID</c> where PKCS#11 v3.2 §5.15.6 and §5.2 give <c>CKR_OPERATION_NOT_INITIALIZED</c>: it
    /// reads the session's one active mechanism (an ECDSA <c>C_SignInit</c>'s, say) and refuses it before it asks
    /// whether a verify-recover was started (<c>wp11_C_VerifyRecover</c> in <c>src/crypto.c</c>). With nothing active
    /// it answers correctly. Fixed upstream in wolfSSL/wolfPKCS11 PR #283 (reported in #277), not yet in the pinned
    /// version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.VerifyRecoverUnderASign_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11ReportsAVerifyRecoverNeverStarted = false;

    /// <summary>
    /// False while a single-part <c>CKM_AES_CBC_PAD</c> <c>C_Decrypt</c> into a buffer too small for the plaintext
    /// answers <c>CKR_BUFFER_TOO_SMALL</c> with the length of the blocks before the last one only (32 for a 48-byte
    /// ciphertext of 43 bytes of plaintext): <c>WP11_AesCbcPad_Decrypt</c> in <c>src/internal.c</c> reports what its
    /// update step needs, before the final block. PKCS#11 v3.2 §5.2: "at least the number of bytes needed". It writes
    /// nothing past the buffer. Fixed upstream in wolfSSL/wolfPKCS11 PR #283 (reported in #275), not yet in the pinned
    /// version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.CbcPadDecryptShortBuffer_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11ReportsTheWholeCbcPadPlaintextLength = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a blob that is not a whole number of semiblocks (20 bytes)
    /// answers <c>CKR_WRAPPED_KEY_INVALID</c>: <c>C_UnwrapKey</c> in <c>src/crypto.c</c> maps the
    /// <c>CKR_ENCRYPTED_DATA_INVALID</c> its <c>C_Decrypt</c> gives (a code §5.10.2 allows there) to it. PKCS#11 v3.2
    /// §5.1.6: a wrapped key invalid by its length alone is <c>CKR_WRAPPED_KEY_LEN_RANGE</c>, which outranks
    /// <c>CKR_WRAPPED_KEY_INVALID</c>. An 8-byte blob is refused as it should be. Fixed upstream in wolfSSL/wolfPKCS11
    /// PR #285 (reported in #272), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.KeyWrapBlobOfAPartialSemiblock_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAKeyWrapBlobByItsLength = false;

    /// <summary>
    /// False while <c>C_Verify(CKM_RSA_X_509)</c> with more data than the modulus has bytes answers
    /// <c>CKR_FUNCTION_FAILED</c> (wolfPKCS11's own test expects it). PKCS#11 v3.2 §6.1.12 (Table 45: at most k bytes)
    /// and §5.1.6: <c>CKR_DATA_LEN_RANGE</c>. The token key verifies the right data afterwards. Fixed upstream in
    /// wolfSSL/wolfPKCS11 PRs #284 and #285 (reported in #268), not yet in the pinned version; the tripwire fails once
    /// the bump takes it. WolfPkcs11QuirkTests.OverlongRawRsaVerify_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesOverlongRawRsaDataByItsLength = false;

    /// <summary>
    /// False while <c>C_Sign(CKM_RSA_X_509)</c> with more data than the modulus has bytes answers
    /// <c>CKR_FUNCTION_FAILED</c>, as its <c>C_Verify</c> does (<see
    /// cref="WolfPkcs11RefusesOverlongRawRsaDataByItsLength"/>). PKCS#11 v3.2 §6.1.12 (Table 45: at most k bytes) and
    /// §5.1.6: <c>CKR_DATA_LEN_RANGE</c>. Fixed upstream in wolfSSL/wolfPKCS11 PR #309, not yet in the pinned version;
    /// the tripwire fails once the bump takes it. WolfPkcs11QuirkTests.OverlongRawRsaSign_QuirkStillPresent fails once
    /// it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesOverlongRawRsaSignDataByItsLength = false;

    /// <summary>Gate for cases that read back a derived key: see <see cref="WolfPkcs11DerivedKeysTakeTheTemplatesSensitivity"/>.</summary>
    public static bool DerivedKeyReadbackAvailable => WolfPkcs11Available && WolfPkcs11DerivedKeysTakeTheTemplatesSensitivity;

    /// <summary>Gate for cases that verify an altered signature: see <see cref="WolfPkcs11RejectsMalformedSignatures"/>.</summary>
    public static bool MalformedSignatureRejectionAvailable => WolfPkcs11Available && WolfPkcs11RejectsMalformedSignatures;

    /// <summary>Gate for cases that make a key with a wrap or unwrap template: see <see cref="WolfPkcs11AcceptsWrapTemplates"/>.</summary>
    public static bool WrapTemplateAvailable => WolfPkcs11Available && WolfPkcs11AcceptsWrapTemplates;

    /// <summary>Gate for cases that unwrap an EC private key: see <see cref="WolfPkcs11UnwrapsEcPrivateKeys"/>.</summary>
    public static bool EcPrivateKeyUnwrapAvailable => WolfPkcs11Available && WolfPkcs11UnwrapsEcPrivateKeys;

    /// <summary>Gate for cases that use a session object from another session: see <see cref="WolfPkcs11SharesSessionObjectsAcrossSessions"/>.</summary>
    public static bool SharedSessionObjectsAvailable => WolfPkcs11Available && WolfPkcs11SharesSessionObjectsAcrossSessions;

    /// <summary>Gate for the short-buffer attribute case: see <see cref="WolfPkcs11MarksAShortBufferUnavailable"/>.</summary>
    public static bool ShortBufferMarkingAvailable => WolfPkcs11Available && WolfPkcs11MarksAShortBufferUnavailable;

    /// <summary>Gate for cases that verify an RSA signature of the wrong length: see <see cref="WolfPkcs11RejectsWrongLengthRsaSignatures"/>.</summary>
    public static bool WrongLengthRsaSignatureRejectionAvailable => WolfPkcs11Available && WolfPkcs11RejectsWrongLengthRsaSignatures;

    /// <summary>Gate for the over-long raw RSA verify case: see <see cref="WolfPkcs11RefusesOverlongRawRsaDataByItsLength"/>.</summary>
    public static bool OverlongRawRsaVerifyAvailable => WolfPkcs11Available && WolfPkcs11RefusesOverlongRawRsaDataByItsLength;

    /// <summary>Gate for the over-long raw RSA sign case: see <see cref="WolfPkcs11RefusesOverlongRawRsaSignDataByItsLength"/>.</summary>
    public static bool OverlongRawRsaSignAvailable => WolfPkcs11Available && WolfPkcs11RefusesOverlongRawRsaSignDataByItsLength;

    /// <summary>
    /// False while <c>C_CreateObject</c> of a secret key refuses <c>CKA_CHECK_VALUE</c> in the template, even the value
    /// the token itself reads back for the key, with <c>CKR_ATTRIBUTE_VALUE_INVALID</c>: <c>WP11_Object_SetAttr</c>
    /// takes the attribute for a certificate only (<c>src/internal.c</c>, "Fields are allowed, but not saved yet"),
    /// while <c>WP11_Object_GetAttr</c> computes it for a secret key. PKCS#11 v3.2 "Secret key objects": a supplied
    /// value is "allowed but never necessary" and, if supported, must match what the library computes; only a mismatch
    /// is <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Reported upstream: wolfSSL/wolfPKCS11#340.
    /// </summary>
    public const bool WolfPkcs11TakesACheckValueInTheTemplate = false;

    /// <summary>Gate for the CKA_CHECK_VALUE case: see <see cref="WolfPkcs11TakesACheckValueInTheTemplate"/>.</summary>
    public static bool CheckValueAvailable => WolfPkcs11Available && WolfPkcs11TakesACheckValueInTheTemplate;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_AES_CBC_ENCRYPT_DATA)</c> of a key longer than its data answers
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>: the derived key takes the data's length and a template <c>CKA_VALUE_LEN</c>
    /// above it is refused afterwards (<c>src/crypto.c</c>, <c>C_DeriveKey</c>, <c>reqValueLen &gt; keyLen</c>).
    /// PKCS#11 v3.2 "Key derivation by data encryption": data shorter than the key is <c>CKR_DATA_LEN_RANGE</c>.
    /// <c>CKM_AES_ECB_ENCRYPT_DATA</c> is not offered. Reported upstream: wolfSSL/wolfPKCS11#339.
    /// </summary>
    public const bool WolfPkcs11RefusesShortEncryptDataAsDataLenRange = false;

    /// <summary>Gate for the short encrypt-data case: see <see cref="WolfPkcs11RefusesShortEncryptDataAsDataLenRange"/>.</summary>
    public static bool ShortEncryptDataRefusalAvailable => WolfPkcs11Available && WolfPkcs11RefusesShortEncryptDataAsDataLenRange;

    /// <summary>
    /// False while a public AES token key made with nobody logged in is lost to the user: other sessions that are not
    /// logged in find it, but after <c>C_Login(CKU_USER)</c> a search for it finds nothing. A public data object made
    /// the same way is kept. wolfPKCS11 encrypts every AES, generic secret and private key with a key derived from the
    /// user PIN (<c>wp11_Object_IsEncrypted</c>, <c>WP11_Slot_UserLogin</c> in <c>src/internal.c</c>), which a session
    /// that is not logged in does not have. PKCS#11 v3.2 §5.7.1 and "Sessions": a public token object may be made
    /// without a login and is seen by every session. Seen with a probe and the PublicTokenObjects case. Changed
    /// upstream in wolfSSL/wolfPKCS11 PR #319, not yet in the pinned version: such a key is refused there with
    /// <c>CKR_USER_NOT_LOGGED_IN</c> instead of being lost.
    /// </summary>
    public const bool WolfPkcs11KeepsPublicKeysMadeWithoutALogin = false;

    /// <summary>Gate for the public token objects case: see <see cref="WolfPkcs11KeepsPublicKeysMadeWithoutALogin"/>.</summary>
    public static bool PublicTokenKeysAvailable => WolfPkcs11Available && WolfPkcs11KeepsPublicKeysMadeWithoutALogin;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> with a peer value that is a DER OCTET STRING whose length byte
    /// promises 65 bytes and has 40 answers <c>CKR_FUNCTION_FAILED</c> (<c>src/crypto.c</c> hands the bytes to
    /// wolfCrypt, whose import failure it maps so); a 1 KiB peer value is refused as it should be. PKCS#11 v3.2 §6.3.16
    /// and §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Fixed upstream in wolfSSL/wolfPKCS11 PRs #284 and #285 (reported
    /// in #268), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.MalformedEcdhPeer_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAMalformedEcdhPeerAsInvalid = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_DH_PKCS_DERIVE)</c> answers <c>CKR_FUNCTION_FAILED</c> for a peer value of 0, 1,
    /// p − 1, p or p + 1 on the RFC 3526 2048-bit group; an empty one is refused as it should be. Each is refused and
    /// makes no key. PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>, or <c>CKR_PUBLIC_KEY_INVALID</c> for the
    /// other party's public key. Reported upstream: wolfSSL/wolfPKCS11#339.
    /// WolfPkcs11QuirkTests.DhPeerOutOfRange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAnOutOfRangeDhPeerAsInvalid = false;

    /// <summary>The code an out-of-range DH peer answers while <see cref="WolfPkcs11RefusesAnOutOfRangeDhPeerAsInvalid"/> is false, or null for the spec's.</summary>
    public static CKR? DhPeerAnswer(string peer) => WolfPkcs11RefusesAnOutOfRangeDhPeerAsInvalid || peer == "empty" ? null : CKR.CKR_FUNCTION_FAILED;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with SHA-256 and <c>CKA_VALUE_LEN</c> 8161 (255 x 32 + 1, past
    /// RFC 5869's limit) answers <c>CKR_FUNCTION_FAILED</c> (wolfCrypt's refusal, mapped so); 2^32 + 1 and a salt key
    /// that is no secret key are refused as they should be. PKCS#11 v3.2 §6.62.3 (RFC 5869), §4.1 and §5.1.6:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>. Fixed
    /// upstream in wolfSSL/wolfPKCS11 PRs #284 and #285 (reported in #268), not yet in the pinned version; the tripwire
    /// fails once the bump takes it. WolfPkcs11QuirkTests.HkdfOutputAboveTheRfcLimit_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAnHkdfOutputAboveTheRfcLimit = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with <c>prfHashMechanism</c> <c>CKM_SHA256_HMAC</c>, a MAC and
    /// not a digest, answers <c>CKR_OK</c> and makes a key; <c>CKM_AES_ECB</c> there is refused. PKCS#11 v3.2 §6.62.2
    /// makes prfHashMechanism "the base hash used for the HMAC", so §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>.
    /// Reported upstream: wolfSSL/wolfPKCS11#341. WolfPkcs11QuirkTests.HmacAsTheHkdfPrf_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAnHmacAsTheHkdfPrf = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> with a <c>CKA_PUBLIC_EXPONENT</c> of 2^64 +
    /// 65537 answers <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §6.1.4: <c>CKR_TEMPLATE_INCONSISTENT</c> "shall be
    /// returned if the implementation cannot use the supplied exponent value". 65539 is kept, as it should be. Fixed
    /// upstream in wolfSSL/wolfPKCS11 PRs #284 and #285 (reported in #268), not yet in the pinned version; the tripwire
    /// fails once the bump takes it. WolfPkcs11QuirkTests.RsaExponentAbove64Bits_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAnRsaExponentAsInconsistent = false;

    /// <summary>
    /// False while <c>C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN)</c> with a <c>CKA_VALUE_LEN</c> past its ulMaxKeySize
    /// (513 bytes for 4096 bits, and 2^32 + 16) answers <c>CKR_FUNCTION_FAILED</c>; it makes no key. PKCS#11 v3.2
    /// §6.8.3, §4.1, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or
    /// <c>CKR_KEY_SIZE_RANGE</c>. The in-range rows pass. Fixed upstream in wolfSSL/wolfPKCS11 PRs #284 and #285
    /// (reported in #268), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.GenericSecretPastItsMaximum_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAGenericSecretLengthAsInvalid = false;

    /// <summary>
    /// False while <c>CKM_HASH_ML_DSA</c> with a pre-hash of less collision strength than the parameter set's (SHA-256
    /// under ML-DSA-65 or ML-DSA-87, SHA-384 under ML-DSA-87) passes <c>C_SignInit</c> and is refused by <c>C_Sign</c>
    /// with <c>CKR_FUNCTION_FAILED</c>. wolfSSL 5.9.6 enforces FIPS 204 §5.4 there (<c>mldsa_check_hash_strength</c>,
    /// <c>BAD_FUNC_ARG</c>; 5.9.4 signed it), which the token may; wolfPKCS11 maps the refusal so. PKCS#11 v3.2 §5.1.6:
    /// a parameter the token does not take is <c>CKR_MECHANISM_PARAM_INVALID</c>. Reported upstream:
    /// wolfSSL/wolfPKCS11#339. WolfPkcs11QuirkTests.WeakHashMlDsaPrehash_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAWeakHashMlDsaPrehashAsAParameter = false;

    /// <summary>Gate for the weaker HashML-DSA pre-hash case: see <see cref="WolfPkcs11RefusesAWeakHashMlDsaPrehashAsAParameter"/>.</summary>
    public static bool WeakHashMlDsaPrehashRefusalAvailable => WolfPkcs11Available && WolfPkcs11RefusesAWeakHashMlDsaPrehashAsAParameter;

    /// <summary>
    /// False while <c>C_GetOperationState</c> of a <c>CKM_SHA256</c> (or <c>CKM_SHA224</c>) digest answers
    /// <c>CKR_OK</c> without saving the state when the caller's buffer, 8 bytes in (past the <c>CK_MECHANISM_TYPE</c>
    /// it writes first), is not 16-byte aligned: <c>WP11_GetOperationState</c> (<c>src/internal.c</c>) hands that
    /// address to <c>wc_Sha256Copy</c> as the destination and ignores its result, and wolfSSL 5.9.6 refuses a
    /// misaligned destination there with <c>BAD_ALIGN_E</c> (wolfSSL 43cd1723f, x86-64). The buffer keeps what the
    /// caller had in it, which <c>C_SetOperationState</c> takes as the state, and the restored digest is wrong. A
    /// managed buffer lands either way, so about half the runs failed. PKCS#11 v3.2 §5.6 (<c>C_GetOperationState</c>)
    /// puts no alignment on <c>pOperationState</c>. Fixed upstream in wolfSSL/wolfPKCS11 PR #300, not yet in the pinned
    /// version; the tripwire fails once the bump takes it. WolfPkcs11QuirkTests.UnalignedDigestState_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11SavesADigestStateIntoAnyBuffer = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> takes a salt key (CKF_HKDF_SALT_KEY) whose <c>CKA_DERIVE</c> is
    /// FALSE: only the base key's flag is checked. The salt key keys HKDF's extract step (PKCS#11 v3.2 §6.62); §6.62.3
    /// does not bind its CKA_DERIVE in so many words, so this is our reading of Table 26
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused). Fixed upstream in wolfSSL/wolfPKCS11
    /// PR #296, not yet in the pinned version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.SaltKeyWithDeriveFalse_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11ChecksTheSaltKeysDerive = false;

    /// <summary>
    /// False while <c>C_SetAttributeValue</c> clears a key's <c>CKA_WRAP_WITH_TRUSTED</c>: the flag can be set but not
    /// cleared (PKCS#11 v3.2 §4.8 Table 30 footnote 11), so the user can take off the guard that keeps the key from an
    /// untrusted KEK, which the module does honour while the flag is set
    /// (ObjectConformanceTestCases.Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey, which then stops after
    /// the wrap). Fixed upstream in wolfSSL/wolfPKCS11 PR #308, not yet in the pinned version; the tripwire fails once
    /// the bump takes it. WolfPkcs11QuirkTests.WrapWithTrustedCleared_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11KeepsWrapWithTrustedSet = false;

    /// <summary>
    /// False while a destroyed key's handle answers <c>CKR_OBJECT_HANDLE_INVALID</c> as the key C_WrapKey wraps,
    /// C_DeriveKey's base key and the key of C_EncapsulateKey or C_DecapsulateKey; the wrapping and unwrapping keys get
    /// their own codes. PKCS#11 v3.2 §5.1.6 and §5.18 give <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> for C_WrapKey's
    /// wrapping key, <c>CKR_UNWRAPPING_KEY_HANDLE_INVALID</c> for C_UnwrapKey's and <c>CKR_KEY_HANDLE_INVALID</c> for
    /// the key wrapped and the derive base key; nothing is made either way, and the library raises
    /// <c>Pkcs11ObjectException</c> for all of them. Fixed upstream in wolfSSL/wolfPKCS11 PR #285, not yet in the
    /// pinned version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11NamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="WolfPkcs11NamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => WolfPkcs11NamesADestroyedKeysRole ? null : role switch
    {
        "C_WrapKey wrapped key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_DeriveKey base key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_EncapsulateKey public key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_DecapsulateKey private key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        _ => null,
    };

    /// <summary>Gate for the saved digest state case: see <see cref="WolfPkcs11SavesADigestStateIntoAnyBuffer"/>.</summary>
    public static bool UnalignedDigestStateAvailable => WolfPkcs11Available && WolfPkcs11SavesADigestStateIntoAnyBuffer;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_RSA_PKCS)</c> tells a block that is no PKCS#1 v1.5 encryption block from one that
    /// is but holds no AES key: the first is refused with <c>CKR_WRAPPED_KEY_INVALID</c>, a well-formed block around a
    /// 15-byte value with <c>CKR_FUNCTION_FAILED</c>. That difference is a Bleichenbacher oracle on the RSA key.
    /// Reported upstream: wolfSSL/wolfPKCS11#343. WolfPkcs11QuirkTests.RsaPkcs1UnwrapOracle_QuirkStillPresent fails
    /// once it is fixed.
    /// </summary>
    public const bool WolfPkcs11UnwrapsEveryRsaPkcs1FaultAlike = false;

    /// <summary>Gate for the CKM_RSA_PKCS unwrap oracle case: see <see cref="WolfPkcs11UnwrapsEveryRsaPkcs1FaultAlike"/>.</summary>
    public static bool UniformRsaPkcs1UnwrapAvailable => WolfPkcs11Available && WolfPkcs11UnwrapsEveryRsaPkcs1FaultAlike;

    /// <summary>
    /// False while <c>C_Verify(CKM_AES_CMAC)</c> of a MAC of another length than 16 bytes answers
    /// <c>CKR_FUNCTION_FAILED</c>: <c>WP11_Aes_Cmac_Verify</c> in <c>src/internal.c</c> returns <c>BUFFER_E</c> for it,
    /// which maps so. PKCS#11 v3.2 §5.15.2: <c>CKR_SIGNATURE_LEN_RANGE</c>. The MAC is refused either way. Fixed
    /// upstream in wolfSSL/wolfPKCS11 PR #284, not yet in the pinned version; the tripwire fails once the bump takes
    /// it. WolfPkcs11QuirkTests.CmacOfAnotherLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesACmacOfAnotherLengthByLength = false;

    /// <summary>
    /// False: wolfPKCS11 refuses <c>C_SetAttributeValue</c> of a value narrower or wider than the attribute's type (a
    /// 1-byte <c>CKA_CLASS</c>, a 4-byte <c>CKA_SIGN</c>) with <c>CKR_BUFFER_TOO_SMALL</c>, a code for output buffers,
    /// where §4.1.1 has <c>CKR_ATTRIBUTE_VALUE_INVALID</c> (or, for <c>CKA_CLASS</c>, <c>CKR_ATTRIBUTE_READ_ONLY</c>).
    /// The value is kept. Fixed upstream after v2.2.0: master 684f512 answers <c>CKR_ATTRIBUTE_VALUE_INVALID</c> for
    /// both, so this goes with the next wolfPKCS11 bump.
    /// </summary>
    public const bool WolfPkcs11RefusesAWrongWidthValueAsInvalid = false;

    public WolfPkcs11BackendFixture()
    {
        string? libPath = Settings.WolfPkcs11LibraryPath ?? BuiltLibraryPath();

        if (libPath is null)
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = libPath;

        // Owner-only by construction (CreateTempSubdirectory makes it 0700).
        TokenDirectory = Directory.CreateTempSubdirectory("kl-wolfpkcs11-").FullName;

        // libwolfpkcs11.so reads it through getenv() when it opens its store; as for Kryoptic, .NET's
        // Environment.SetEnvironmentVariable does not reach native getenv() on Linux, so setenv() too.
        SetEnv("WOLFPKCS11_TOKEN_PATH", TokenDirectory);

        Library = Pkcs11Library.Load(LibraryPath);
        try
        {
            Pkcs11Slot slot = Library.GetSlotList(tokenPresent: false)
                .FirstOrDefault(s => !s.GetTokenInfo().TokenFlags.TokenInitialized)
                ?? throw new InvalidOperationException("wolfPKCS11 listed no slot with an uninitialized token.");

            slot.InitTokenWithPin(new SecurePin(SoPin.Span), TokenLabel);

            // The SO sets the user PIN (C_InitPIN on its login's own read/write session); disposing the login logs out.
            using (var soPin = new SecurePin(SoPin.Span))
            using (Pkcs11Login so = slot.Login(TokenUser.SecurityOfficer, soPin))
            using (var userPin = new SecurePin(UserPin.Span))
            {
                so.InitUserPinWithPin(userPin);
            }

            SlotId = (NativeCULong)slot.SlotId.Value;
            SupportedMechanisms = new HashSet<CKM>(slot.GetMechanismList());
        }
        catch (Exception e) when (e is Pkcs11Exception or InvalidOperationException)
        {
            Library.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        Library?.Dispose();
        try
        {
            if (TokenDirectory.Length > 0)
                Directory.Delete(TokenDirectory, recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Best effort: a leftover directory under the temp path holds only throwaway test state.
        }
    }

    private static void SetEnv(string name, string value)
    {
        Environment.SetEnvironmentVariable(name, value);
        KryopticBackendFixture.SetNativeEnv(name, value);
    }

    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        string candidate = Path.Join(asmDir, "runtimes", KryopticBackendFixture.GetRid(), "native", "libwolfpkcs11.so");
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>
    /// False while <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> with a <c>CKA_VALUE_LEN</c> of CK_ULONG_MAX, or of
    /// CK_ULONG_MAX / 8 + 1, and <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> of a modulus below the
    /// ulMinKeySize it reports, answer <c>CKR_FUNCTION_FAILED</c>; they make no key. PKCS#11 v3.2 §4.1, §5.1.6:
    /// <c>CKR_KEY_SIZE_RANGE</c>, <c>CKR_ATTRIBUTE_VALUE_INVALID</c> or <c>CKR_TEMPLATE_INCONSISTENT</c>.
    /// WolfPkcs11QuirkTests.KeySizeOutOfRange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAKeySizeOutOfRangeAsInvalid = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a 16-byte AES key's blob with a template naming
    /// <c>CKA_VALUE_LEN</c> 32 answers <c>CKR_OK</c> and makes a 16-byte AES key. PKCS#11 v3.2 §5.18.4, §4.1:
    /// <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or a template code, making nothing (BL-219). Reported upstream:
    /// wolfSSL/wolfPKCS11#342. WolfPkcs11QuirkTests.UnwrapAsAnotherLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11ChecksAnUnwrappedKeysLength = false;

    // === Updates in one buffer, and another process ===

    /// <summary>
    /// False while a <c>CKM_AES_CBC_PAD</c> <c>C_EncryptUpdate</c> whose output is its input buffer, as PKCS#11 v3.2
    /// §5.8 allows, writes a wrong ciphertext and answers <c>CKR_OK</c> once the parts are not whole blocks: the same
    /// parts through separate buffers give the right one. AES-CBC in whole blocks is right. The data encrypted that way
    /// cannot be recovered. Fixed upstream in b497ff2 (PR #288), not yet in the pinned version; the tripwire fails once
    /// the bump takes it.
    /// </summary>
    public const bool WolfPkcs11EncryptsACbcPadPartInPlace = false;

    /// <summary>
    /// False while a token object another process makes, on the same token store, is not found here, and one it
    /// destroys still is: the module reads the store when it starts and does not read it again. PKCS#11 v3.2 §4.4: a
    /// token object is visible to every application with the token open. Reported upstream: wolfSSL/wolfPKCS11#348.
    /// </summary>
    public const bool WolfPkcs11SeesAnotherProcessesTokenObjects = false;

    /// <summary>Gate for the two-process cases: see <see cref="WolfPkcs11SeesAnotherProcessesTokenObjects"/>.</summary>
    public static bool SharedTokenAvailable => WolfPkcs11Available && WolfPkcs11SeesAnotherProcessesTokenObjects;

    /// <summary>
    /// False while <c>C_GetAttributeValue</c> of an EC public key's <c>CKA_VALUE</c> answers
    /// <c>CKR_ATTRIBUTE_SENSITIVE</c>. The EC public key table (PKCS#11 v3.2 §6.3.3) defines no <c>CKA_VALUE</c>, so
    /// §5.7.5 case 2 gives <c>CKR_ATTRIBUTE_TYPE_INVALID</c>; nothing about a public key is sensitive. Not yet reported
    /// upstream. WolfPkcs11QuirkTests.EcPublicKeyValue_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11AnswersAnUndefinedCkaValueAsTypeInvalid = false;

    /// <summary>
    /// False while <c>C_DecapsulateKey(CKM_ML_KEM)</c> of an ML-KEM-768 ciphertext one byte short or long answers
    /// <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §5.18.9: <c>CKR_WRAPPED_KEY_LEN_RANGE</c>. Reported upstream by others,
    /// and fixed in wolfSSL/wolfPKCS11 PR #336, not yet in the pinned version; the tripwire fails once the bump takes
    /// it. WolfPkcs11QuirkTests.MlKemCiphertextLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11RefusesAWrongLengthMlKemCiphertextAsLenRange = false;

    /// <summary>
    /// False while a key made by <c>C_EncapsulateKey</c> or <c>C_DecapsulateKey</c> (ML-KEM-768) with a sensitive
    /// template reads <c>CKA_ALWAYS_SENSITIVE</c> TRUE. PKCS#11 v3.2 §5.18.8 and §5.18.9 set
    /// <c>CKA_ALWAYS_SENSITIVE</c> and <c>CKA_NEVER_EXTRACTABLE</c> FALSE on such a key, as on an unwrapped one: the
    /// shared secret exists outside the token. Reported upstream by others, and fixed in wolfSSL/wolfPKCS11 PR #336,
    /// not yet in the pinned version; the tripwire fails once the bump takes it.
    /// WolfPkcs11QuirkTests.EncapsulatedKeyHistory_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool WolfPkcs11GivesAnEncapsulatedKeyNoHistory = false;

    /// <summary>Gate for the encapsulated key history case: see <see cref="WolfPkcs11GivesAnEncapsulatedKeyNoHistory"/>.</summary>
    public static bool EncapsulatedKeyHistoryAvailable => WolfPkcs11Available && WolfPkcs11GivesAnEncapsulatedKeyNoHistory;

    /// <summary>Gate for the ciphertext rows of the malformed ML-KEM input case: see <see cref="WolfPkcs11RefusesAWrongLengthMlKemCiphertextAsLenRange"/>.</summary>
    public static bool MlKemCiphertextLengthRefusalAvailable => WolfPkcs11Available && WolfPkcs11RefusesAWrongLengthMlKemCiphertextAsLenRange;

    /// <summary>Gate for the EC row of the public key CKA_VALUE case: see <see cref="WolfPkcs11AnswersAnUndefinedCkaValueAsTypeInvalid"/>.</summary>
    public static bool EcPublicValueTypeInvalidAvailable => WolfPkcs11Available && WolfPkcs11AnswersAnUndefinedCkaValueAsTypeInvalid;
}

/// <summary>xUnit collection definition for the wolfPKCS11 backend.</summary>
[CollectionDefinition("WolfPkcs11")]
public sealed class WolfPkcs11BackendCollection : ICollectionFixture<WolfPkcs11BackendFixture>
{ }
