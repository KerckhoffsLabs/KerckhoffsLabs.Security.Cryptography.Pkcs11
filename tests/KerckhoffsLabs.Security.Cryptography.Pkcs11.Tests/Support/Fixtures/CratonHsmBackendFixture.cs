using System.Reflection;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture wrapping Craton HSM (craton-hsm-core) — another fully independent real
/// PKCS#11 implementation alongside SoftHSM2, opencryptoki, NSS softoken, Kryoptic and BouncyHsm. Pure Rust on the
/// RustCrypto crates (no OpenSSL), PKCS#11 v3.0, with ML-KEM, ML-DSA and SLH-DSA: a second real backend
/// for the post-quantum families that does not share Kryoptic's or SoftHSM's OpenSSL code.
///
/// Uses the library built from the vendor/craton-hsm-core submodule and placed next to the test
/// assembly by the BuildCratonHsm MSBuild target; <see cref="Settings.CratonHsmLibraryPath"/> may
/// override the path for local debugging. Linux-only for now (see build-craton-hsm.sh).
///
/// Like Kryoptic, Craton HSM implements <c>C_InitToken</c>/<c>C_InitPIN</c> directly, so the token is
/// provisioned through the library under test. Its configuration is a TOML file named by
/// <c>CRATON_HSM_CONFIG</c>, written next to the library with owner-only permissions (the module
/// refuses a group-writable one): objects are kept in memory only
/// (<c>persist_objects = false</c>), so every run starts from a factory-state token and leaves no store
/// behind, and three slots can be had (since 0.11.6 the module refuses persistence with more than one slot,
/// and keeps each slot's objects and lockout counters apart); the audit log is off, so no log file lands in the working directory; and PBKDF2 runs at the
/// minimum the module accepts (100,000 iterations, SP 800-132) rather than its 600,000 default, since
/// the fixture PINs protect nothing.
/// </summary>
public sealed class CratonHsmBackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    // Craton HSM rejects a PIN with fewer than 3 distinct bytes or 2 character classes
    // (CKR_PIN_INVALID), so the shared 11111111 default can't be used; like opencryptoki, this
    // backend has PINs of its own.
    public ReadOnlyMemory<byte> SoPin { get; } = "craton-so-1234"u8.ToArray();
    public ReadOnlyMemory<byte> UserPin { get; } = "craton-user-1234"u8.ToArray();
    public string TokenLabel { get; } = "phase1-test-token";

    /// <summary>The set of <see cref="CKM"/> mechanisms exposed by the token (from <c>C_GetMechanismList</c>).
    /// Populated at fixture construction. Empty when Craton HSM is unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when <paramref name="mechanism"/> appears in the token's mechanism list.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    /// <inheritdoc/>
    // "AES-GCM and RSA-OAEP are single-shot only" (src/pkcs11_abi/functions.rs): C_EncryptUpdate
    // answers CKR_MECHANISM_INVALID.
    public bool SupportsMultipartAesGcm => false;

    /// <inheritdoc/>
    // Signing is deterministic with an empty context, and resolve_pqc_sign_mechanism
    // (src/pkcs11_abi/functions.rs) refuses a non-empty one rather than ignore it.
    public bool SupportsPqcSignContext => false;

    /// <inheritdoc/>
    // C_DigestEncryptUpdate, C_DecryptDigestUpdate, C_SignEncryptUpdate and C_DecryptVerifyUpdate arrived in
    // 0.11.0 (upstream 3f217bf; streaming IV fixed in b4c9145).
    public bool SupportsDualFunctionCrypto => true;

    /// <inheritdoc/>
    // Only SHA2-128s and SHA2-256s (CKP 1 and 9); its CKM_SLH_DSA_KEY_PAIR_GEN key-size range of 32..64
    // public key bytes (PKCS#11 v3.2, since 0.11.3) spans those two and SHAKE/f sets it does not have.
    public CkpSlhDsa SlhDsaTestParameterSet => CkpSlhDsa.CKP_SLH_DSA_SHA2_128S;

    private const int SlotNumber = 0;

    // The second of the three slots the configuration asks for: TokenAdministrationTestCases' to initialize at will.
    private const int ScratchSlotNumber = 1;

    /// <inheritdoc/>
    public NativeCULong? ScratchSlotId { get; }

    // The third slot, whose token nothing initializes but TokenAdministrationTestCases' first-C_InitToken case, once
    // per fixture.
    private const int FreshSlotNumber = 2;

    /// <summary>A slot whose token was never initialized, for the case that initializes it the first time; null when
    /// the module offers no such slot.</summary>
    public NativeCULong? FreshSlotId { get; }

    private readonly string _configPath = string.Empty;

    public static bool CratonHsmAvailable =>
        (Settings.CratonHsmLibraryPath is { } p && File.Exists(p)) ||
        BuiltLibraryPath() is not null;

    /// <summary>
    /// False while Craton HSM refuses an object without a login only by its class: <c>C_CreateObject</c> checks for
    /// <c>CKO_PRIVATE_KEY</c> or <c>CKO_SECRET_KEY</c> (<c>src/pkcs11_abi/functions.rs</c>) and nothing looks at
    /// <c>CKA_PRIVATE</c>, so with nobody logged in <c>C_CreateObject</c> of a data object, <c>C_CopyObject</c>,
    /// <c>C_GenerateKey</c>, <c>C_GenerateKeyPair</c> and <c>C_UnwrapKey</c> make a <c>CKA_PRIVATE = TRUE</c> session
    /// object, and the SO makes one with <c>C_CreateObject</c>. PKCS#11 v3.2 §5.1.6 (<c>CKR_USER_NOT_LOGGED_IN</c>) and
    /// §5.7.1: only public objects can be created unless the normal user is logged in. Reported upstream:
    /// craton-sec/craton-hsm-core#132. CratonHsmQuirkTests.PrivateObjectWithoutALogin_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool CratonHsmRefusesPrivateObjectsWithoutALogin = false;

    /// <summary>Gate for the private-object cases (nobody, or the SO, logged in): see <see cref="CratonHsmRefusesPrivateObjectsWithoutALogin"/>.</summary>
    public static bool PrivateObjectLoginCheckAvailable => CratonHsmAvailable && CratonHsmRefusesPrivateObjectsWithoutALogin;

    /// <summary>
    /// False while <c>C_CreateObject</c> of a key with nobody logged in answers <c>CKR_USER_NOT_LOGGED_IN</c> though
    /// the key is public (<c>CKA_PRIVATE = FALSE</c>): the same class check as <see
    /// cref="CratonHsmRefusesPrivateObjectsWithoutALogin"/> refuses every <c>CKO_SECRET_KEY</c> and
    /// <c>CKO_PRIVATE_KEY</c>, token or session object. A public data object is made. PKCS#11 v3.2 §5.7.1: "Only public
    /// objects can be created unless the normal user is logged in", and §5.6 gives a R/W public session read/write
    /// access to all public objects. Reported upstream: craton-sec/craton-hsm-core#118.
    /// CratonHsmQuirkTests.PublicKeyWithoutALogin_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmMakesPublicKeysWithoutALogin = false;

    /// <summary>Gate for the public token object case: see <see cref="CratonHsmMakesPublicKeysWithoutALogin"/>.</summary>
    public static bool PublicKeysWithoutALoginAvailable => CratonHsmAvailable && CratonHsmMakesPublicKeysWithoutALogin;

    /// <summary>
    /// False while <c>C_CopyObject</c> changes <c>CKA_ALLOWED_MECHANISMS</c>, wider or narrower, with <c>CKR_OK</c>.
    /// PKCS#11 v3.2 §4.1.3: <c>CKA_ALLOWED_MECHANISMS</c> has no footnote 8, so a copy cannot change it. Reported
    /// upstream: craton-sec/craton-hsm-core#130. CratonHsmQuirkTests.AllowedMechanismsCopy_QuirkStillPresent fails once
    /// it is fixed.
    /// </summary>
    public const bool CratonHsmKeepsAllowedMechanismsOnACopy = false;

    /// <summary>Gate for the copy cases that change <c>CKA_ALLOWED_MECHANISMS</c>: see <see cref="CratonHsmKeepsAllowedMechanismsOnACopy"/>.</summary>
    public static bool AllowedMechanismsCopyAvailable => CratonHsmAvailable && CratonHsmKeepsAllowedMechanismsOnACopy;

    /// <summary>
    /// False while <c>C_Logout</c> leaves the application's private session objects in place: a new login finds them
    /// again under their old handles, where PKCS#11 v3.2 §5.6.10 destroys them. While nobody is logged in, the handle
    /// of a private object (session or token) answers <c>C_GetAttributeValue</c> with <c>CKR_USER_NOT_LOGGED_IN</c>, a
    /// code §5.7.5 does not list for it, rather than <c>CKR_OBJECT_HANDLE_INVALID</c>. Reported upstream:
    /// craton-sec/craton-hsm-core#119. CratonHsmQuirkTests.PrivateSessionObjectAfterLogout_QuirkStillPresent fails once
    /// it is fixed.
    /// </summary>
    public const bool CratonHsmDestroysPrivateSessionObjectsOnLogout = false;

    /// <summary>
    /// False while a read-only session cannot make even a session object: <c>C_CreateObject</c> with <c>CKA_TOKEN =
    /// FALSE</c> answers <c>CKR_SESSION_READ_ONLY</c>, where PKCS#11 v3.2 §5.7.1 refuses only token objects there.
    /// Reported upstream: craton-sec/craton-hsm-core#118.
    /// CratonHsmQuirkTests.SessionObjectInReadOnlySession_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmMakesSessionObjectsInReadOnlySessions = false;

    /// <summary>Gate for the read-only session cases: see <see cref="CratonHsmMakesSessionObjectsInReadOnlySessions"/>.</summary>
    public static bool ReadOnlySessionObjectsAvailable => CratonHsmAvailable && CratonHsmMakesSessionObjectsInReadOnlySessions;

    /// <summary>
    /// False while any refused <c>C_Login</c> locks the right PIN out for a while: <c>C_Login</c> does not check a
    /// PIN's length, so one shorter than <c>ulMinPinLen</c> counts as a failed login, which opens a backoff window
    /// (<c>check_rate_limit</c> in <c>src/token/token.rs</c>) during which the right PIN is refused with
    /// <c>CKR_PIN_LOCKED</c>, though the PIN is not locked. Every case that logs in after a refused PIN fails, and so
    /// does the rest of the collection, so the cases that present one do not run here, and there is no tripwire:
    /// reproducing it would lock the collection out. Reported upstream: craton-sec/craton-hsm-core#126.
    /// </summary>
    public const bool CratonHsmTakesTheRightPinRightAfterARefusedOne = false;

    /// <summary>Gate for the cases that present a refused PIN: see <see cref="CratonHsmTakesTheRightPinRightAfterARefusedOne"/>.</summary>
    public static bool RefusedPinRecoveryAvailable => CratonHsmAvailable && CratonHsmTakesTheRightPinRightAfterARefusedOne;

    /// <summary>Gate for the C_Logout handle case: see <see cref="CratonHsmDestroysPrivateSessionObjectsOnLogout"/>.</summary>
    public static bool LogoutInvalidationAvailable => CratonHsmAvailable && CratonHsmDestroysPrivateSessionObjectsOnLogout;

    /// <summary>
    /// False while a template without an attribute PKCS#11 v3.2 says must be given still makes an object:
    /// <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> without <c>CKA_MODULUS_BITS</c> (§6.1.2, footnote 3), and
    /// <c>C_CreateObject</c> of an RSA public key without <c>CKA_MODULUS</c>, an EC public or private key without
    /// <c>CKA_EC_PARAMS</c> (§6.1.2, §6.3.3, §6.3.4, footnote 1) and a secret key without <c>CKA_KEY_TYPE</c> (§4.8,
    /// footnote 1) answer <c>CKR_OK</c>; an RSA private key without <c>CKA_MODULUS</c> is refused with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>. §4.1.1 point 4: <c>CKR_TEMPLATE_INCOMPLETE</c>.
    /// <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> without <c>CKA_EC_PARAMS</c> is refused with
    /// <c>CKR_TEMPLATE_INCOMPLETE</c>, so that row runs. Reported upstream: craton-sec/craton-hsm-core#121.
    /// </summary>
    public const bool CratonHsmRequiresTheKeyAttributes = false;

    /// <summary>Gate for the incomplete-template case: see <see cref="CratonHsmRequiresTheKeyAttributes"/>.</summary>
    public static bool IncompleteTemplateRefusalAvailable => CratonHsmAvailable && CratonHsmRequiresTheKeyAttributes;

    /// <summary>
    /// False while a template's <c>CKA_CLASS</c> and <c>CKA_KEY_TYPE</c> are not checked against the mechanism or each
    /// other: <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> with <c>CKK_GENERIC_SECRET</c> or <c>CKO_DATA</c>,
    /// <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> with <c>CKK_RSA</c> for the private key or <c>CKO_PRIVATE_KEY</c>
    /// for the public one, and <c>C_CreateObject</c> of a <c>CKO_SECRET_KEY</c> of type <c>CKK_EC</c> or a
    /// <c>CKO_PRIVATE_KEY</c> of type <c>CKK_AES</c> all answer <c>CKR_OK</c>. PKCS#11 v3.2 §5.18.1, §5.18.2 and §4.1.1
    /// point 5: <c>CKR_TEMPLATE_INCONSISTENT</c>. Reported upstream: craton-sec/craton-hsm-core#135.
    /// </summary>
    public const bool CratonHsmChecksTheTemplatesClassAndKeyType = false;

    /// <summary>Gate for the inconsistent-template case: see <see cref="CratonHsmChecksTheTemplatesClassAndKeyType"/>.</summary>
    public static bool InconsistentTemplateRefusalAvailable => CratonHsmAvailable && CratonHsmChecksTheTemplatesClassAndKeyType;

    /// <summary>
    /// False while <c>CKA_ALWAYS_SENSITIVE</c> and <c>CKA_NEVER_EXTRACTABLE</c> in the template of <c>C_GenerateKey</c>
    /// are taken with <c>CKR_OK</c>. PKCS#11 v3.2 §4.11 footnotes 2 and 4 (MUST NOT be specified) and §4.1.1 point 3:
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>. <c>C_CreateObject</c> refuses them since 0.11.3, so those rows run. Reported
    /// upstream: craton-sec/craton-hsm-core#121.
    /// </summary>
    public const bool CratonHsmRefusesProvenanceAttributesInATemplate = false;

    /// <summary>
    /// False while a key made by <c>C_DeriveKey</c> reports <c>CKA_ALWAYS_SENSITIVE</c> and
    /// <c>CKA_NEVER_EXTRACTABLE</c> FALSE whatever its base: 0.11.3 records them for generated keys only
    /// (<c>StoredObject::mark_generated</c>), and a derived, imported or unwrapped key keeps the absent (FALSE) values.
    /// The key derivation mechanisms (CKM_ECDH1_DERIVE, PKCS#11 v3.2 §6.3.17) take them from the base: a derived key is
    /// CKA_ALWAYS_SENSITIVE when its base is and it is sensitive itself, and CKA_NEVER_EXTRACTABLE when its base is and
    /// it is unextractable. Reported upstream: craton-sec/craton-hsm-core#123.
    /// CratonHsmQuirkTests.DerivedKeyHistory_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmGivesADerivedKeyItsBasesHistory = false;

    /// <summary>
    /// False while <c>C_WrapKey</c> with a data object as the wrapping key, and <c>C_UnwrapKey</c> with a certificate
    /// as the unwrapping key, answer <c>CKR_KEY_TYPE_INCONSISTENT</c>: 0.11.4's key type check
    /// (<c>check_key_for_mechanism</c> in <c>src/pkcs11_abi/functions.rs</c>) answers with the code of an Init. PKCS#11
    /// v3.2 §5.1.6 names the wrapping (unwrapping) key's own codes: <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> or
    /// <c>CKR_WRAPPING_KEY_TYPE_INCONSISTENT</c> (the unwrapping ones), or <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. Up to
    /// 0.11.3 the refusal was one of these. Reported upstream: craton-sec/craton-hsm-core#128.
    /// CratonHsmQuirkTests.WrappingKeyRefusal_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmNamesTheWrappingKeyInARefusal = false;

    /// <summary>
    /// False while <c>CKM_AES_CTR</c> takes its parameter as a bare 16-byte counter block rather than a
    /// <c>CK_AES_CTR_PARAMS</c> (<c>ulCounterBits</c> and <c>cb[16]</c>, PKCS#11 v3.2 §6.11.2): <c>aes_ctr_validate</c>
    /// in <c>src/crypto/encrypt.rs</c> refuses any other length, so <c>C_Encrypt</c> with a real
    /// <c>CK_AES_CTR_PARAMS</c> answers <c>CKR_MECHANISM_PARAM_INVALID</c> (<c>C_EncryptInit</c> takes it). Reported
    /// upstream: craton-sec/craton-hsm-core#124.
    /// </summary>
    public const bool CratonHsmTakesAesCtrParams = false;

    /// <summary>
    /// False while <c>C_EncryptInit</c> refuses an IV or nonce of all zero bytes for AES-CBC, AES-CBC-PAD, AES-CTR and
    /// AES-GCM with <c>CKR_MECHANISM_PARAM_INVALID</c> (<c>src/pkcs11_abi/functions.rs</c>, "all-zero IV rejected"), as
    /// hardening against an uninitialized buffer. PKCS#11 v3.2 sets no such rule, and the McGrew &amp; Viega GCM
    /// vectors use one. Not yet reported upstream. CratonHsmQuirkTests.AllZeroIv_QuirkStillPresent fails once it is
    /// taken.
    /// </summary>
    public const bool CratonHsmTakesAnAllZeroIv = false;

    /// <summary>Gate for the AES-CTR cases: see <see cref="CratonHsmTakesAesCtrParams"/>.</summary>
    public static bool AesCtrParamsAvailable => CratonHsmAvailable && CratonHsmTakesAesCtrParams;

    /// <summary>
    /// False while malformed attribute values are taken: <c>C_CreateObject</c> of a data object with a 4-byte
    /// <c>CKA_TOKEN</c>, a <c>{NULL, 1}</c> <c>CKA_TOKEN</c> or a <c>{NULL, 16}</c> <c>CKA_VALUE</c> answers
    /// <c>CKR_OK</c>, and a search with a 4-byte <c>CKA_TOKEN</c> of zeros finds a session object. PKCS#11 v3.2 §4.1.1
    /// point 2: <c>CKR_ATTRIBUTE_VALUE_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>); §5.7.7: a search matches only objects
    /// whose attributes match the template. A search with a <c>{NULL, 4}</c> <c>CKA_LABEL</c> is refused or matches
    /// nothing, as it should, so that row runs. Reported upstream: craton-sec/craton-hsm-core#122.
    /// </summary>
    public const bool CratonHsmRefusesMalformedAttributeValues = false;

    /// <summary>Gate for the malformed attribute case: see <see cref="CratonHsmRefusesMalformedAttributeValues"/>.</summary>
    public static bool MalformedAttributeRefusalAvailable => CratonHsmAvailable && CratonHsmRefusesMalformedAttributeValues;

    /// <summary>
    /// False while <c>CKA_COPYABLE</c> is ignored: an object created with <c>CKA_COPYABLE = FALSE</c> reads it back
    /// TRUE and <c>C_CopyObject</c> copies it. PKCS#11 v3.2 §4.1.3 and Table 19: <c>C_CopyObject</c> of such an object
    /// answers <c>CKR_ACTION_PROHIBITED</c>. Reported upstream: craton-sec/craton-hsm-core#134.
    /// </summary>
    public const bool CratonHsmKeepsCkaCopyable = false;

    /// <summary>Gate for the CKA_COPYABLE cases: see <see cref="CratonHsmKeepsCkaCopyable"/>.</summary>
    public static bool CopyableAvailable => CratonHsmAvailable && CratonHsmKeepsCkaCopyable;

    /// <summary>
    /// False while <c>C_GenerateKeyPair</c> with a <c>CKA_UNIQUE_ID</c> in the private key's template makes the key
    /// pair, though the token does not report <c>CKA_UNIQUE_ID</c> at all. PKCS#11 v3.2 §4.4.1: a <c>CKA_UNIQUE_ID</c>
    /// in the template of an operation that creates objects "MUST fail" (<c>CKR_ATTRIBUTE_READ_ONLY</c>; a token
    /// without the attribute answers <c>CKR_ATTRIBUTE_TYPE_INVALID</c>, §4.1.1 point 1), and §5.18.2 makes nothing
    /// then. Reported upstream: craton-sec/craton-hsm-core#121.
    /// </summary>
    public const bool CratonHsmRefusesAUniqueIdInATemplate = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> refuses a blob that fails RFC 3394's integrity check with
    /// <c>CKR_ENCRYPTED_DATA_INVALID</c>, and one of 8 or 20 bytes with <c>CKR_DATA_LEN_RANGE</c>: the codes of
    /// <c>C_Decrypt</c> and <c>C_Encrypt</c>, which §5.18.4 does not list. PKCS#11 v3.2 §5.1.6:
    /// <c>CKR_WRAPPED_KEY_INVALID</c>, and <c>CKR_WRAPPED_KEY_LEN_RANGE</c> for a blob invalid by its length alone.
    /// Reported upstream: craton-sec/craton-hsm-core#128.
    /// </summary>
    public const bool CratonHsmReportsATamperedKeyWrapBlobAsInvalid = false;

    /// <summary>Gate for the tampered AES key wrap case: see <see cref="CratonHsmReportsATamperedKeyWrapBlobAsInvalid"/>.</summary>
    public static bool TamperedKeyWrapRefusalAvailable => CratonHsmAvailable && CratonHsmReportsATamperedKeyWrapBlobAsInvalid;

    /// <summary>
    /// False while <c>C_SetOperationState</c> of a saved SHA-256 digest state with an encryption or authentication key
    /// handle, which a digest does not use, answers <c>CKR_OK</c>. PKCS#11 v3.2 §5.1.6 and §5.6.7:
    /// <c>CKR_KEY_NOT_NEEDED</c> ("an attempt was made to restore a session that had been performing a message
    /// digesting operation, and an encryption key was supplied"). Reported upstream: craton-sec/craton-hsm-core#128.
    /// </summary>
    public const bool CratonHsmRefusesAKeyNotNeeded = false;

    /// <summary>
    /// False while a signing operation restored with <c>C_SetOperationState</c> cannot go on: an ECDSA-with-SHA-256
    /// signature saved after its first part and restored with its own key (<c>CKR_OK</c>) answers the next
    /// <c>C_SignUpdate</c> with <c>CKR_GENERAL_ERROR</c>, on 0.11.2 and 0.11.5 alike. PKCS#11 v3.2 §5.6.7: the restored
    /// session continues the operation it saved. Reported upstream: craton-sec/craton-hsm-core#128.
    /// CratonHsmQuirkTests.RestoredSignature_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmContinuesARestoredSignature = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> with <c>CKA_MODULUS_BITS</c> 2^32 + 2048 makes a
    /// 2048-bit key (ulMaxKeySize 4096): the length is cut to its low 32 bits. PKCS#11 v3.2 §6.1.4, §4.1, §5.1.6:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>. ulMaxKeySize
    /// + 8 is refused. Reported upstream: craton-sec/craton-hsm-core#121.
    /// </summary>
    public const bool CratonHsmRefusesAModulusAbove32Bits = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> with a <c>CKA_PUBLIC_EXPONENT</c> of 65539 (01
    /// 00 03) or 2^64 + 65537 answers <c>CKR_OK</c> with a key whose exponent is 65537. PKCS#11 v3.2 §6.1.4: the
    /// exponent "will be copied from the template if supplied", and <c>CKR_TEMPLATE_INCONSISTENT</c> "shall be returned
    /// if the implementation cannot use the supplied exponent value". Reported upstream:
    /// craton-sec/craton-hsm-core#121.
    /// </summary>
    public const bool CratonHsmKeepsThePublicExponentAsked = false;

    /// <summary>
    /// False while <c>CKM_EDDSA</c> ignores its <c>CK_EDDSA_PARAMS</c>: an Ed25519ctx signature verifies under another
    /// context, and an Ed25519ph signature verifies as plain Ed25519, because both are plain Ed25519 (RFC 8032 §5.1).
    /// Reported upstream: craton-sec/craton-hsm-core#133.
    /// </summary>
    public const bool CratonHsmTakesEdDsaParams = false;

    /// <summary>
    /// False while <c>C_Verify(CKM_SHA256_RSA_PKCS_PSS)</c> ignores the salt length in <c>CK_RSA_PKCS_PSS_PARAMS</c>
    /// and verifies with the hash's length: under <c>sLen</c> 0 it refuses every valid signature of Wycheproof's
    /// <c>rsa_pss_2048_sha256_mgf1_0_test.json</c> and verifies tcId 69 ("s_len changed to 32"), which a verifier must
    /// refuse. PKCS#11 v3.2 CK_RSA_PKCS_PSS_PARAMS: <c>sLen</c> is the length of the salt. Reported upstream:
    /// craton-sec/craton-hsm-core#120. CratonHsmQuirkTests.PssSaltLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmVerifiesThePssSaltLengthAsked = false;

    /// <summary>The Wycheproof vectors <see cref="CratonHsmVerifiesThePssSaltLengthAsked"/> gets wrong: a valid one under another
    /// salt length than the hash's, or tcId 69 of the <c>sLen</c> 0 file, a signature with a 32-byte salt.</summary>
    internal static bool PssSaltLengthIgnoredOn(WycheproofVectors.RsaPssVerification v) =>
        !CratonHsmVerifiesThePssSaltLengthAsked && v.File == "rsa_pss_2048_sha256_mgf1_0_test" && (v.Valid || v.TcId == 69);

    /// <summary>Gate for the Ed25519ctx and Ed25519ph cases: see <see cref="CratonHsmTakesEdDsaParams"/>.</summary>
    public static bool EdDsaParamsAvailable => CratonHsmAvailable && CratonHsmTakesEdDsaParams;

    /// <summary>Gate for the RSA public exponent case: see <see cref="CratonHsmKeepsThePublicExponentAsked"/>.</summary>
    public static bool PublicExponentAvailable => CratonHsmAvailable && CratonHsmKeepsThePublicExponentAsked;

    /// <summary>
    /// False while <c>C_GetTokenInfo</c> reports only <c>CKF_USER_PIN_LOCKED</c> and <c>CKF_SO_PIN_LOCKED</c> of the
    /// PIN flags (<c>Token::flags</c>, <c>src/token/token.rs</c>): the token counts wrong PINs and locks a PIN after
    /// <c>max_failed_logins</c> of them (10 by default with a configuration file, as the fixture's), but a wrong PIN
    /// raises no <c>CKF_*_PIN_COUNT_LOW</c>, and the last try left no <c>CKF_USER_PIN_FINAL_TRY</c>. PKCS#11 v3.2
    /// CK_TOKEN_INFO: <c>CKF_USER_PIN_COUNT_LOW</c> is set once a wrong PIN has been entered since the last successful
    /// login, <c>CKF_USER_PIN_FINAL_TRY</c> when one more would lock the PIN. Reported upstream:
    /// craton-sec/craton-hsm-core#126. CratonHsmQuirkTests.PinCountFlags_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmReportsThePinCountFlags = false;

    /// <summary>
    /// False while a key's own <c>CKA_ALLOWED_MECHANISMS</c> is not enforced: a key whose list names another mechanism,
    /// or is empty, still encrypts with <c>CKM_AES_CBC_PAD</c> and wraps and unwraps with <c>CKM_AES_KEY_WRAP</c>.
    /// PKCS#11 v3.2 §4.8 Table 26 (KeyCapabilityEnforcementTestCases.Assert_AllowedMechanisms_AreEnforced). Reported
    /// upstream: craton-sec/craton-hsm-core#130. CratonHsmQuirkTests.KeysAllowedMechanisms_QuirkStillPresent fails once
    /// it is fixed.
    /// </summary>
    public const bool CratonHsmEnforcesTheKeysAllowedMechanisms = false;

    /// <summary>
    /// False while a destroyed key's handle answers <c>CKR_OBJECT_HANDLE_INVALID</c> as C_WrapKey's wrapping key, the
    /// key it wraps and C_UnwrapKey's unwrapping key (C_DeriveKey and ML-KEM are not offered). PKCS#11 v3.2 §5.1.6 and
    /// §5.18 give <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> for C_WrapKey's wrapping key,
    /// <c>CKR_UNWRAPPING_KEY_HANDLE_INVALID</c> for C_UnwrapKey's and <c>CKR_KEY_HANDLE_INVALID</c> for the key wrapped
    /// and the derive base key; nothing is made either way, and the library raises <c>Pkcs11ObjectException</c> for all
    /// of them. Reported upstream: craton-sec/craton-hsm-core#128.
    /// CratonHsmQuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmNamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="CratonHsmNamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => CratonHsmNamesADestroyedKeysRole ? null : role switch
    {
        "C_WrapKey wrapping key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_WrapKey wrapped key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_UnwrapKey unwrapping key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        _ => null,
    };

    /// <summary>
    /// False while <c>C_CreateObject</c> stores a P-256, P-521 or Ed25519 public key whose <c>CKA_EC_POINT</c> is off
    /// the curve, one byte short, the point at infinity, an OCTET STRING whose length lies, or Ed25519's identity; a
    /// bad OID it refuses. PKCS#11 v3.2 §4.1.1 and §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. The key is refused at
    /// first use. Reported upstream: craton-sec/craton-hsm-core#127.
    /// CratonHsmQuirkTests.MalformedEcPoint_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmValidatesAnImportedEcPoint = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an ML-DSA-65 or SLH-DSA-SHA2-128s public or private key whose
    /// <c>CKA_VALUE</c> is one byte short or long, or is labelled with another parameter set's
    /// <c>CKA_PARAMETER_SET</c>. FIPS 204 §4 and FIPS 205 §11 fix the lengths; PKCS#11 v3.2 §5.7:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Reported upstream: craton-sec/craton-hsm-core#127.
    /// CratonHsmQuirkTests.PqcKeyOfTheWrongLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmChecksTheLengthOfAPqcKey = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an ML-DSA private key whose <c>CKA_SEED</c> is 31 or 33 bytes, or is
    /// the seed of another key than its <c>CKA_VALUE</c>. FIPS 204 §6.1: ξ is 32 bytes; PKCS#11 v3.2 §5.7:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c> or <c>CKR_TEMPLATE_INCONSISTENT</c>. Craton HSM cannot sign with an imported
    /// ML-DSA key, so the stored key is never used. Reported upstream: craton-sec/craton-hsm-core#127.
    /// CratonHsmQuirkTests.MlDsaBadSeed_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmChecksTheSeedOfAnImportedMlDsaKey = false;

    /// <summary>Gate for the PIN retry flags case: see <see cref="CratonHsmReportsThePinCountFlags"/>.</summary>
    public static bool PinCountFlagsAvailable => CratonHsmAvailable && CratonHsmReportsThePinCountFlags;

    public CratonHsmBackendFixture()
    {
        string? libPath = Settings.CratonHsmLibraryPath ?? BuiltLibraryPath();

        if (libPath is null)
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = libPath;

        _configPath = Path.Join(Path.GetDirectoryName(libPath)!, "craton_hsm.toml");
        File.WriteAllText(_configPath,
            "[token]\n" +
            "persist_objects = false\n" +
            "slot_count = 3\n" +
            "\n" +
            "[security]\n" +
            "pbkdf2_iterations = 100000\n" +
            "\n" +
            "[audit]\n" +
            "enabled = false\n");

        // C_Initialize refuses a config file that is group- or world-writable, and the default umask
        // leaves it 664. Owner-only is what the module asks for. (Linux only, like the whole fixture.)
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_configPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        // libcraton_hsm.so reads CRATON_HSM_CONFIG at C_Initialize time; as for Kryoptic, .NET's
        // Environment.SetEnvironmentVariable does not reach native getenv() on Linux, so setenv() too.
        Environment.SetEnvironmentVariable("CRATON_HSM_CONFIG", _configPath);
        KryopticBackendFixture.SetNativeEnv("CRATON_HSM_CONFIG", _configPath);

        // The power-on self-test verifies the library's signature against a key embedded at build time
        // (CRATON_HSM_INTEGRITY_PUBLIC_KEY); a build from source has only the all-zeros placeholder, so
        // C_Initialize fails with CKR_GENERAL_ERROR. Upstream's switch for local and test use skips that
        // one check; the algorithm known-answer tests still run.
        Environment.SetEnvironmentVariable("CRATON_HSM_INTEGRITY_BYPASS", "unsafe-dev-only");
        KryopticBackendFixture.SetNativeEnv("CRATON_HSM_INTEGRITY_BYPASS", "unsafe-dev-only");

        Library = Pkcs11Library.Load(LibraryPath);
        try
        {
            Pkcs11Slot slot = Library.GetSlotList().FirstOrDefault(s => s.SlotId.Value == SlotNumber)
                ?? throw new InvalidOperationException($"Craton HSM slot {SlotNumber} did not appear in the slot list.");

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
            if (Library.GetSlotList(tokenPresent: false).Any(s => s.SlotId.Value == ScratchSlotNumber))
                ScratchSlotId = (NativeCULong)ScratchSlotNumber;
            if (Library.GetSlotList(tokenPresent: false).Any(s => s.SlotId.Value == FreshSlotNumber))
                FreshSlotId = (NativeCULong)FreshSlotNumber;
        }
        catch
        {
            Library.Dispose();
            throw;
        }
    }

    /// <summary>
    /// A private instance of the module, for a case that restarts the module (<see cref="IsolatedModule"/>): one slot,
    /// whose token state persists (<c>persist_objects</c>) in a store of its own, unlike the fixture's, which keeps its
    /// tokens in memory, and which locks a PIN after 5 wrong ones (<c>max_failed_logins</c>; 10 by default once a
    /// configuration file is read). The slot holds no token until the case initializes one.
    /// </summary>
    internal IsolatedModule CreateIsolatedModule() => new(LibraryPath, directory =>
    {
        string config = Path.Join(directory, "craton_hsm.toml");
        File.WriteAllText(config,
            "[token]\n" +
            "persist_objects = true\n" +
            "slot_count = 1\n" +
            $"storage_path = \"{Path.Join(directory, "store").Replace("\\", "\\\\")}\"\n" +
            "\n" +
            "[security]\n" +
            "pbkdf2_iterations = 100000\n" +
            "max_failed_logins = 5\n" +
            "\n" +
            "[audit]\n" +
            "enabled = false\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(config, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return new Dictionary<string, string> { ["CRATON_HSM_CONFIG"] = config };
    });

    public void Dispose()
    {
        Library?.Dispose();
        try
        {
            if (_configPath.Length > 0)
                File.Delete(_configPath);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Best effort: a config left next to the library is rewritten by the next run.
        }
    }

    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        string candidate = Path.Join(asmDir, "runtimes", KryopticBackendFixture.GetRid(), "native", "libcraton_hsm.so");
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>
    /// False while <c>C_EncryptInit</c> with <c>CKM_AES_CBC</c>, <c>CKM_AES_GCM</c> or <c>CKM_RSA_PKCS_OAEP</c>, and
    /// <c>C_SignInit</c> with <c>CKM_RSA_PKCS_PSS</c> or <c>CKM_SHA256_RSA_PKCS_PSS</c>, given no parameter (a NULL
    /// <c>pParameter</c>, an <c>ulParameterLen</c> of 0), answer <c>CKR_OK</c>. Each mechanism takes a parameter block
    /// (PKCS#11 v3.2 §6.1.8, §6.1.10, §6.13 and the AES-CBC IV): <c>CKR_MECHANISM_PARAM_INVALID</c> or
    /// <c>CKR_ARGUMENTS_BAD</c> (§5.1.6). Not yet reported upstream (BL-220). Reported upstream:
    /// craton-sec/craton-hsm-core#129. CratonHsmQuirkTests.MissingMechanismParameter_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool CratonHsmRefusesAMissingMechanismParameter = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a 16-byte AES key's blob answers <c>CKR_OK</c> with a
    /// <c>CKK_DES3</c> or <c>CKK_DES</c> template, and with an AES template naming <c>CKA_VALUE_LEN</c> 32, making a
    /// key of those 16 bytes each time. PKCS#11 v3.2 §5.18.4, §4.1: <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or a template
    /// code, making nothing. Not yet reported upstream (BL-219). Reported upstream: craton-sec/craton-hsm-core#131.
    /// CratonHsmQuirkTests.UnwrapAsAnotherShape_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmChecksAnUnwrappedKeysShape = false;

    /// <summary>
    /// False while <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> takes a one-byte <c>CKA_VALUE_LEN</c>, a CK_ULONG, and makes
    /// the key. PKCS#11 v3.2 §4.1.1 point 2: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Reported upstream:
    /// craton-sec/craton-hsm-core#121. CratonHsmQuirkTests.ShortKeyGenValueLen_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool CratonHsmRefusesAShortKeyGenValueLen = false;

    // === Nested template read-back ===

    /// <summary>
    /// False while <c>C_GetAttributeValue</c> of <c>CKA_WRAP_TEMPLATE</c> or <c>CKA_UNWRAP_TEMPLATE</c> answers
    /// Craton's own encoding of the template (<c>encode_nested_template</c> in <c>src/pkcs11_abi/functions.rs</c>: a
    /// count, then type, length and value per member) rather than a <c>CK_ATTRIBUTE</c> array, so the length is no
    /// whole number of <c>CK_ATTRIBUTE</c>s and the read refuses it. PKCS#11 v3.2 §5.7.5 and §4.1.3: the value is an
    /// array of <c>CK_ATTRIBUTE</c>s. Reported upstream: craton-sec/craton-hsm-core#125.
    /// </summary>
    public const bool CratonHsmReadsBackANestedTemplate = false;

    /// <summary>
    /// False while <c>C_GenerateKey</c> takes <c>CKA_DERIVE_TEMPLATE</c> and keeps nothing of it: the attribute has no
    /// case in the template parser, so it is dropped, and a read answers <c>CKR_ATTRIBUTE_TYPE_INVALID</c>. PKCS#11
    /// v3.2 §5.1.6: an attribute the token does not take is refused (<c>CKR_ATTRIBUTE_TYPE_INVALID</c>) rather than
    /// ignored. Reported upstream: craton-sec/craton-hsm-core#121.
    /// </summary>
    public const bool CratonHsmKeepsADeriveTemplate = false;

    /// <summary>
    /// False while <c>C_WrapKey</c> refuses a key whose <c>CKA_EXTRACTABLE</c> is FALSE with
    /// <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. PKCS#11 v3.2 §5.1.6 and §5.18.6: <c>CKR_KEY_UNEXTRACTABLE</c>.
    /// CratonHsmQuirkTests.UnextractableWrapCode_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool CratonHsmReportsAnUnextractableKeyAsUnextractable = false;

    /// <summary>Gate for the unextractable wrap case: see <see cref="CratonHsmReportsAnUnextractableKeyAsUnextractable"/>.</summary>
    public static bool UnextractableWrapRefusalAvailable => CratonHsmAvailable && CratonHsmReportsAnUnextractableKeyAsUnextractable;

    /// <summary>Gate for the KEK template read-back case: see <see cref="CratonHsmReadsBackANestedTemplate"/>.</summary>
    public static bool NestedTemplateReadBackAvailable => CratonHsmAvailable && CratonHsmReadsBackANestedTemplate;

    /// <summary>Gate for the derive template read-back case: see <see cref="CratonHsmKeepsADeriveTemplate"/>.</summary>
    public static bool DeriveTemplateReadBackAvailable => CratonHsmAvailable && CratonHsmKeepsADeriveTemplate;

    // === An unwrapped private key ===

    /// <summary>
    /// A capability, not a departure from PKCS#11: false while <c>C_UnwrapKey</c> makes secret keys only, and answers
    /// <c>CKR_TEMPLATE_INCONSISTENT</c> to a template of any other class, a <c>CKO_PRIVATE_KEY</c> one included
    /// (<c>C_UnwrapKey</c> in <c>src/pkcs11_abi/functions.rs</c>). No mechanism flag says so.
    /// </summary>
    public const bool CratonHsmUnwrapsPrivateKeys = false;

    /// <summary>Gate for the cases that unwrap a private key: see <see cref="CratonHsmUnwrapsPrivateKeys"/>.</summary>
    public static bool PrivateKeyUnwrapAvailable => CratonHsmAvailable && CratonHsmUnwrapsPrivateKeys;
}

/// <summary>xUnit collection definition for the Craton HSM backend.</summary>
[CollectionDefinition("CratonHsm")]
public sealed class CratonHsmBackendCollection : ICollectionFixture<CratonHsmBackendFixture>
{ }
