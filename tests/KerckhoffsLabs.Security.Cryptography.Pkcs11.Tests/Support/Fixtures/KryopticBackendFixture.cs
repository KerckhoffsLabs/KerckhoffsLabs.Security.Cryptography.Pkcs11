using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture wrapping Kryoptic — a fourth, fully independent real PKCS#11
/// implementation (Rust, OpenSSL-backed) alongside SoftHSM2, opencryptoki, and NSS softoken.
/// NSS already covers ChaCha20-Poly1305 and the SP800-108 counter KDF on a real token, but
/// AES-CCM and SLH-DSA still had zero real-backend coverage — Kryoptic implements both (confirmed
/// via its own <c>C_GetMechanismList</c>: <see cref="CKM.CKM_AES_CCM"/> and <see cref="CKM.CKM_SLH_DSA"/>
/// are both advertised), closing the remaining gap instead of leaving those two families'
/// <c>CK_*_PARAMS</c> marshalling verified only by the in-process <c>ManagedSoftToken</c> fake.
/// Kryoptic also now implements <c>CKM_CHACHA20_POLY1305</c>, giving that family a second real
/// backend alongside NSS.
///
/// Uses the library built from the vendor/kryoptic submodule and placed next to the test assembly
/// by the BuildKryoptic MSBuild target; <see cref="Settings.KryopticLibraryPath"/> may override the
/// path for local debugging. Linux-only for now (see build-kryoptic.sh).
///
/// Unlike SoftHSM2 (which needs the external softhsm2-util to create/init a token), Kryoptic
/// implements standard <c>C_InitToken</c>/<c>C_InitPIN</c> directly, so this fixture provisions
/// its token entirely through the library under test — no companion process. Token storage is a
/// SQLite file described by a TOML config (KRYOPTIC_CONF), written next to the library alongside
/// a fresh, empty database so each test run starts from a factory-state token.
/// </summary>
public sealed partial class KryopticBackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.SoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.UserPin);
    public string TokenLabel { get; } = "phase1-test-token";

    /// <summary>The set of <see cref="CKM"/> mechanisms exposed by the token (from <c>C_GetMechanismList</c>).
    /// Populated at fixture construction. Empty when Kryoptic is unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when <paramref name="mechanism"/> appears in the token's mechanism list.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    // SupportsMlDsa/MlKem/SlhDsa intentionally use IPkcs11Backend's default implementations (the
    // advertised C_GetMechanismList): no SoftHSM-style build-marker override is needed because this
    // backend is built with `pqc` on every leg that runs it (see build-kryoptic.sh) — the mechanism
    // list already tells the truth.

    /// <inheritdoc/>
    // The AEAD adapters decrypt through the v2.40 single-part C_Decrypt first. There Kryoptic reports a
    // failed AES-CCM or AES-GCM tag check as CKR_ENCRYPTED_DATA_INVALID; through the v3.0 C_DecryptMessage it
    // reports CKR_AEAD_DECRYPT_FAILED (since v1.5.5, latchset/kryoptic d01ea71; AES-CCM answered CKR_DEVICE_ERROR
    // there before). Both are tag-failure codes. ChaCha20-Poly1305 reports another one, which is left unpinned.
    public CKR? AeadAuthFailureCode(CKM mechanism) =>
        mechanism is CKM.CKM_AES_CCM or CKM.CKM_AES_GCM ? CKR.CKR_ENCRYPTED_DATA_INVALID : null;

    private const int SlotNumber = 0;

    // A second slot, with a token store of its own, which TokenAdministrationTestCases initialize at will.
    private const int ScratchSlotNumber = 1;

    private readonly string _configPath = string.Empty;
    private readonly string _dbPath = string.Empty;
    private readonly string _scratchDbPath = string.Empty;

    // A third slot, with a token store of its own, whose token nothing initializes but TokenAdministrationTestCases'
    // first-C_InitToken case, once per fixture.
    private const int FreshSlotNumber = 2;

    private readonly string _freshDbPath = string.Empty;

    /// <inheritdoc/>
    public NativeCULong? ScratchSlotId => _scratchDbPath.Length > 0 ? (NativeCULong)ScratchSlotNumber : null;

    /// <summary>A slot whose token was never initialized, for the case that initializes it the first time; null when
    /// the fixture has no backend.</summary>
    public NativeCULong? FreshSlotId => _freshDbPath.Length > 0 ? (NativeCULong)FreshSlotNumber : null;

    public static bool KryopticAvailable =>
        (Settings.KryopticLibraryPath is { } p && File.Exists(p)) ||
        BuiltLibraryPath() is not null;

    /// <summary>
    /// False while Kryoptic checks the login only for token objects (<c>create_object</c> and <c>insert_object</c> in
    /// <c>src/token.rs</c>): with nobody logged in, <c>C_CreateObject</c>, <c>C_CopyObject</c>, <c>C_GenerateKey</c>,
    /// <c>C_GenerateKeyPair</c>, <c>C_DeriveKey</c>, <c>C_UnwrapKey</c>, <c>C_EncapsulateKey</c> and
    /// <c>C_DecapsulateKey</c> all make a <c>CKA_PRIVATE = TRUE</c> session object; and any login counts, so the SO
    /// makes one too. PKCS#11 v3.2 §5.1.6 (<c>CKR_USER_NOT_LOGGED_IN</c>) and §5.7.1: only public objects can be
    /// created unless the normal user is logged in. Fixed upstream in latchset/kryoptic PR #606, not yet in the pinned
    /// version.
    /// </summary>
    public const bool KryopticRefusesPrivateObjectsWithoutALogin = false;

    /// <summary>Gate for the private-object cases (nobody, or the SO, logged in): see <see cref="KryopticRefusesPrivateObjectsWithoutALogin"/>.</summary>
    public static bool PrivateObjectLoginCheckAvailable => KryopticAvailable && KryopticRefusesPrivateObjectsWithoutALogin;

    /// <summary>
    /// False while <c>C_EncryptInit</c> with the handle of a private token key after <c>C_Logout</c> answers
    /// <c>CKR_GENERAL_ERROR</c>, a code that says the token failed rather than that the key may not be used. PKCS#11
    /// v3.2 §5.6.10 makes every handle to a private object invalid on <c>C_Logout</c>; §5.8.1 refuses it with
    /// <c>CKR_KEY_HANDLE_INVALID</c> or <c>CKR_USER_NOT_LOGGED_IN</c>. Fixed upstream in latchset/kryoptic PR #625
    /// (reported in #618), not yet in the pinned version.
    /// </summary>
    public const bool KryopticRefusesAPrivateKeyAfterLogout = false;

    /// <summary>
    /// False while a read-only session copies and refuses to destroy token objects off the spec: <c>C_CopyObject</c> of
    /// a token object whose template does not name <c>CKA_TOKEN</c> makes a token object (<c>copy_object</c> in
    /// <c>src/fns/objmgmt.rs</c> checks only the template), and <c>C_DestroyObject</c> of a token object answers
    /// <c>CKR_ACTION_PROHIBITED</c>, which says the object is not destroyable. PKCS#11 v3.2 §5.7.2 and §5.7.3: only
    /// session objects can be created or destroyed in a read-only session (<c>CKR_SESSION_READ_ONLY</c>). Reported
    /// upstream: latchset/kryoptic#657.
    /// </summary>
    public const bool KryopticRefusesTokenObjectWritesInReadOnlySessions = false;

    /// <summary>
    /// False while <c>C_SetPIN</c> takes a PIN shorter than the token's own <c>ulMinPinLen</c>: <c>C_GetTokenInfo</c>
    /// reports 8 (<c>src/token.rs</c>), but only the NSS database storage checks a PIN's length, so a 7-byte PIN is
    /// set. PKCS#11 v3.2 §5.5.9 and §5.1.6: a PIN of a length outside the range is <c>CKR_PIN_LEN_RANGE</c>. A slot's
    /// first <c>C_InitToken</c> takes a 7-byte SO PIN the same way, and the SO's <c>C_InitPIN</c> a 7-byte user PIN.
    /// Reported upstream: latchset/kryoptic#650.
    /// </summary>
    public const bool KryopticEnforcesItsMinimumPinLength = false;

    /// <summary>Gate for the PIN length case: see <see cref="KryopticEnforcesItsMinimumPinLength"/>.</summary>
    public static bool PinLengthRangeAvailable => KryopticAvailable && KryopticEnforcesItsMinimumPinLength;

    /// <summary>
    /// False while <c>C_GetTokenInfo</c> still reports <c>CKF_USER_PIN_LOCKED</c> after the SO's <c>C_InitPIN</c> has
    /// set a new user PIN: <c>Token::set_pin</c> (<c>src/token.rs</c>) stores the PIN and its fresh retry count but
    /// leaves the flags as the last login computed them, so the flag clears only once the new PIN logs in, which it
    /// does. PKCS#11 v3.2 CK_TOKEN_INFO: <c>CKF_USER_PIN_LOCKED</c> is set while the user PIN is locked. Fixed upstream
    /// in latchset/kryoptic PR #665 (reported in #648), not yet in the pinned version; the tripwire fails once the bump
    /// takes it. KryopticQuirkTests.LockFlagAfterInitPin_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticClearsTheLockFlagOnInitPin = false;

    /// <summary>
    /// False while a <c>CKA_UNIQUE_ID</c> from the caller is refused with other codes than
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>: <c>C_CreateObject</c> with one answers <c>CKR_ATTRIBUTE_TYPE_INVALID</c> and
    /// <c>C_SetAttributeValue</c> of one <c>CKR_ACTION_PROHIBITED</c>, and <c>C_GenerateKeyPair</c> with one in the
    /// private key's template makes the key pair; <c>C_CopyObject</c> answers <c>CKR_ATTRIBUTE_READ_ONLY</c>. PKCS#11
    /// v3.2 §4.4.1: such operations "MUST fail" with <c>CKR_ATTRIBUTE_READ_ONLY</c>. Reported upstream:
    /// latchset/kryoptic#656.
    /// </summary>
    public const bool KryopticRefusesAUniqueIdWithReadOnly = false;

    /// <summary>
    /// False while <c>CKA_ALWAYS_SENSITIVE</c> and <c>CKA_NEVER_EXTRACTABLE</c> in a template are not refused with
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>: <c>C_GenerateKey</c> takes either (with the opposite of what it would record)
    /// and <c>C_CreateObject</c> answers <c>CKR_ATTRIBUTE_TYPE_INVALID</c>. PKCS#11 v3.2 §4.11 footnotes 2 and 4 (MUST
    /// NOT be specified) and §4.1.1 point 3. Not yet reported upstream.
    /// </summary>
    public const bool KryopticRefusesProvenanceAttributesInATemplate = false;

    /// <summary>Gate for the CKA_UNIQUE_ID case: see <see cref="KryopticRefusesAUniqueIdWithReadOnly"/>.</summary>
    public static bool UniqueIdRefusalAvailable => KryopticAvailable && KryopticRefusesAUniqueIdWithReadOnly;

    /// <summary>Gate for the provenance-in-a-template case: see <see cref="KryopticRefusesProvenanceAttributesInATemplate"/>.</summary>
    public static bool ProvenanceTemplateRefusalAvailable => KryopticAvailable && KryopticRefusesProvenanceAttributesInATemplate;

    /// <summary>
    /// False while an HMAC key whose <c>CKA_SIGN</c> (<c>CKA_VERIFY</c>) is FALSE is refused by <c>C_SignInit</c>
    /// (<c>C_VerifyInit</c>) with <c>CKR_KEY_TYPE_INCONSISTENT</c> (<c>check_and_fetch_key</c> in <c>src/hmac.rs</c>),
    /// where PKCS#11 v3.2 §5.1.6 has <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c> for a key of the right type whose attributes
    /// do not allow the use. AES keys with <c>CKA_ENCRYPT</c> or <c>CKA_DECRYPT</c> FALSE, and derivation and ML-KEM
    /// keys, get <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. Reported upstream: latchset/kryoptic#656.
    /// </summary>
    public const bool KryopticRefusesAnUnpermittedMacKeyAsNotPermitted = false;

    /// <summary>Gate for the HMAC key-usage cases: see <see cref="KryopticRefusesAnUnpermittedMacKeyAsNotPermitted"/>.</summary>
    public static bool MacKeyUsageRefusalAvailable => KryopticAvailable && KryopticRefusesAnUnpermittedMacKeyAsNotPermitted;

    /// <summary>
    /// False while a data object or certificate given as the wrapping key of <c>C_WrapKey</c> or the unwrapping key of
    /// <c>C_UnwrapKey</c> is refused with <c>CKR_GENERAL_ERROR</c>: <c>wrap_key</c> and <c>unwrap_key</c> in
    /// <c>src/fns/keymgmt.rs</c> read its <c>CKA_WRAP</c> (<c>CKA_UNWRAP</c>), which the object does not have, and pass
    /// the lookup's error on. PKCS#11 v3.2 §5.18.3 and §5.18.4: <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c>
    /// (<c>CKR_UNWRAPPING_KEY_HANDLE_INVALID</c>) or a key-type or key-function code. Reported upstream:
    /// latchset/kryoptic#656.
    /// </summary>
    public const bool KryopticRefusesANonKeyObjectAsAWrappingKey = false;

    /// <summary>
    /// False while <c>CKM_HKDF_DERIVE</c> from an EC private key answers <c>CKR_KEY_HANDLE_INVALID</c>
    /// (<c>src/ossl/hkdf.rs</c> refuses every class but a secret key or a data object that way). The handle names a
    /// valid key of the wrong type: PKCS#11 v3.2 §5.1.6 <c>CKR_KEY_TYPE_INCONSISTENT</c> (§6.62.3 takes a generic
    /// secret or HKDF key). Reported upstream: latchset/kryoptic#656.
    /// </summary>
    public const bool KryopticReportsAnHkdfBaseKeyOfTheWrongTypeAsInconsistent = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_RSA_PKCS_OAEP)</c> of a blob one byte short of the modulus answers
    /// <c>CKR_ENCRYPTED_DATA_INVALID</c> (<c>CKR_DEVICE_ERROR</c> before v1.5.5). PKCS#11 v3.2 §5.1.6 and §5.18.4:
    /// <c>CKR_WRAPPED_KEY_LEN_RANGE</c>. Reported upstream: latchset/kryoptic#656.
    /// </summary>
    public const bool KryopticRefusesAnOaepBlobByItsLength = false;

    /// <summary>Gate for the RSA-OAEP wrapped-key length case: see <see cref="KryopticRefusesAnOaepBlobByItsLength"/>.</summary>
    public static bool OaepBlobLengthRefusalAvailable => KryopticAvailable && KryopticRefusesAnOaepBlobByItsLength;

    /// <summary>
    /// False while <c>C_DigestKey</c> of a key that is not a secret key (an EC private key) answers
    /// <c>CKR_KEY_HANDLE_INVALID</c>: <c>digest_key</c> in <c>src/fns/digest.rs</c>. PKCS#11 v3.2 §5.1.6:
    /// <c>CKR_KEY_INDIGESTIBLE</c> ("perhaps the key isn't a secret key"); the handle is a valid key's. Reported
    /// upstream: latchset/kryoptic#656.
    /// </summary>
    public const bool KryopticReportsAPrivateKeyAsIndigestible = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_AES_ECB_ENCRYPT_DATA)</c> and <c>C_DeriveKey(CKM_AES_CBC_ENCRYPT_DATA)</c> of a
    /// 32-byte AES key from 16 bytes of data answer <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, and make no key. PKCS#11 v3.2,
    /// "Key derivation by data encryption": "If the data is too short to make the requested key then the mechanism
    /// returns CKR_DATA_LEN_RANGE". Fixed upstream in latchset/kryoptic PR #663 (reported in #654), not yet in the
    /// pinned version.
    /// </summary>
    public const bool KryopticRefusesShortEncryptDataAsDataLenRange = false;

    /// <summary>Gate for the short encrypt-data derivation case: see <see cref="KryopticRefusesShortEncryptDataAsDataLenRange"/>.</summary>
    public static bool ShortEncryptDataRefusalAvailable => KryopticAvailable && KryopticRefusesShortEncryptDataAsDataLenRange;

    /// <summary>
    /// False while <c>C_CreateObject</c> of a public token object (<c>CKA_TOKEN = TRUE</c>, <c>CKA_PRIVATE = FALSE</c>)
    /// with nobody logged in answers <c>CKR_USER_NOT_LOGGED_IN</c>: <c>insert_object</c> in <c>src/token.rs</c> asks
    /// for a login before it stores any token object. PKCS#11 v3.2 §5.7.1: "Only public objects can be created unless
    /// the normal user is logged in", and §5.6 gives a R/W public session read/write access to all public objects.
    /// Reported upstream: latchset/kryoptic#651.
    /// </summary>
    public const bool KryopticMakesPublicTokenObjectsWithoutALogin = false;

    /// <summary>Gate for the public token object case: see <see cref="KryopticMakesPublicTokenObjectsWithoutALogin"/>.</summary>

    /// <summary>
    /// False while the normal user makes an AES key <c>CKA_TRUSTED</c>: <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> with
    /// <c>CKA_TRUSTED = TRUE</c> answers <c>CKR_OK</c> and the key reads it back TRUE, so it may wrap the keys marked
    /// <c>CKA_WRAP_WITH_TRUSTED</c> (<c>src/fns/keymgmt.rs</c>). <c>C_CreateObject</c> refuses the same attribute with
    /// <c>CKR_ATTRIBUTE_TYPE_INVALID</c>, as <c>src/object/key.rs</c> marks it never settable. PKCS#11 v3.2, secret key
    /// attributes, footnote 10: only the SO can set it to TRUE; §4.1.1 point 3: <c>CKR_ATTRIBUTE_READ_ONLY</c>. Fixed
    /// upstream in latchset/kryoptic PR #623, not yet in the pinned version, which refuses the attribute with
    /// <c>CKR_ATTRIBUTE_TYPE_INVALID</c>.
    /// </summary>
    public const bool KryopticRefusesATrustedKeyFromTheUser = false;

    /// <summary>Gate for the user's CKA_TRUSTED key case: see <see cref="KryopticRefusesATrustedKeyFromTheUser"/>.</summary>
    public static bool TrustedKeyRefusalAvailable => KryopticAvailable && KryopticRefusesATrustedKeyFromTheUser;
    public static bool PublicTokenObjectsAvailable => KryopticAvailable && KryopticMakesPublicTokenObjectsWithoutALogin;

    /// <summary>Gate for the private-key <c>C_DigestKey</c> case: see <see cref="KryopticReportsAPrivateKeyAsIndigestible"/>.</summary>
    public static bool PrivateKeyDigestRefusalAvailable => KryopticAvailable && KryopticReportsAPrivateKeyAsIndigestible;

    /// <summary>
    /// False while <c>C_Encrypt(CKM_AES_CTR)</c> of three blocks under <c>ulCounterBits</c> 2, the counter bits
    /// starting at 1, answers <c>CKR_DATA_LEN_RANGE</c>: the final step in <c>src/ossl/aes.rs</c> refuses once the
    /// blocks used reach <c>maxblocks</c> (<c>blockctr &gt;= maxblocks</c>), so the last counter value is never used.
    /// PKCS#11 v3.2 §6.11.3: with that counter "only 3 blocks of data can be processed", and the fourth is
    /// <c>CKR_DATA_LEN_RANGE</c>. The out-of-range <c>ulCounterBits</c> rows pass. Fixed upstream in latchset/kryoptic
    /// PR #620 (reported in #617), not yet in the pinned version.
    /// </summary>
    public const bool KryopticEncryptsTheLastCounterValue = false;

    /// <summary>Gate for the AES-CTR counter overflow case: see <see cref="KryopticEncryptsTheLastCounterValue"/>.</summary>
    public static bool AesCtrCounterOverflowAvailable => KryopticAvailable && KryopticEncryptsTheLastCounterValue;

    /// <summary>
    /// False while <c>CKM_AES_CTR</c> with <c>ulCounterBits</c> 128 has no block limit: <c>src/ossl/aes.rs</c> computes
    /// <c>maxblocks</c> only for a narrower counter and leaves it 0 (no limit) at 128, so OpenSSL's CTR carries the
    /// whole 16-byte block from FF..FF to 00..00 and reuses the keystream of a zero counter. Two blocks from FF..FF
    /// encrypt and decrypt with <c>CKR_OK</c>. PKCS#11 v3.2 §6.11.3: an overflow of the counter bits is
    /// <c>CKR_DATA_LEN_RANGE</c>. Found by pkcs11-check 0.3.2's test_ctr_counter_overflow. Reported as latchset/kryoptic#617.
    /// </summary>
    public const bool KryopticRefusesAFullWidthCounterOverflow = false;

    /// <summary>Gate for the full-width AES-CTR counter overflow case: see <see cref="KryopticRefusesAFullWidthCounterOverflow"/>.</summary>
    public static bool AesCtrFullWidthCounterOverflowAvailable => KryopticAvailable && KryopticRefusesAFullWidthCounterOverflow;

    /// <summary>
    /// False while <c>C_SignInit(CKM_SHA256_RSA_PKCS_PSS)</c> with an <c>sLen</c> of 2^32 + 32 answers
    /// <c>CKR_GENERAL_ERROR</c>; a <c>hashAlg</c> other than the mechanism's is refused as it should be. PKCS#11 v3.2
    /// §6.1.15 (sLen at most k* - 2 - hLen) and §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Fixed upstream in
    /// latchset/kryoptic PR #615, not yet in the pinned version.
    /// </summary>
    public const bool KryopticRefusesAnOverlongPssSaltAsInvalid = false;

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_RSA_PKCS_OAEP)</c> with a NULL <c>pSourceData</c> behind <c>ulSourceDataLen</c>
    /// 8 answers <c>CKR_OK</c> and encrypts with the empty label (a probe's ciphertext decrypted under the default
    /// label): the NULL pointer becomes an empty vector. PKCS#11 v3.2 §6.1.7: the length "must be 0" when
    /// <c>pSourceData</c> is NULL; §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>). Fixed
    /// upstream in latchset/kryoptic PR #615, not yet in the pinned version.
    /// </summary>
    public const bool KryopticRefusesANullOaepLabel = false;

    /// <summary>Gate for the NULL OAEP label case: see <see cref="KryopticRefusesANullOaepLabel"/>.</summary>
    public static bool NullOaepLabelRefusalAvailable => KryopticAvailable && KryopticRefusesANullOaepLabel;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY)</c> ignores the second key's
    /// <c>CKA_ALLOWED_MECHANISMS</c>: a second key whose list leaves the mechanism out is concatenated anyway, and only
    /// the base key's list is checked. PKCS#11 v3.2 §4.8 Table 26: the list names the mechanisms "allowed to be used
    /// with this key", which we read as covering both keys of the derivation
    /// (BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced). The same holds for the other keys a
    /// derivation's parameter names that the module takes, HKDF's salt key and the keys of the four IKE derivations
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeysAllowedMechanisms_AreEnforced): only the base key's list is
    /// read. Fixed upstream in latchset/kryoptic PR #612 (reported in #609), not yet in the pinned version.
    /// </summary>
    public const bool KryopticChecksTheSecondKeysAllowedMechanisms = false;

    /// <summary>
    /// False while a one-byte key made from a sensitive, unextractable key can be digested:
    /// <c>CKM_EXTRACT_KEY_FROM_KEY</c> and <c>CKM_XOR_BASE_AND_DATA</c> with <c>CKA_VALUE_LEN</c> 1 make a sensitive
    /// key, as §6.43 requires, but <c>C_DigestKey</c> takes it, and its SHA-256 gives the byte away among 256
    /// candidates: a byte of the protected key per call. Refusing the one-byte derivation from a protected key, or the
    /// digest of a key made from one, would close it. After pkcs11-check's 1-byte recovery oracle
    /// (https://github.com/mingulov/pkcs11-check, test_misc_kdf.py, 0.3.1). Fixed upstream in latchset/kryoptic PR #612
    /// (reported in #608), not yet in the pinned version.
    /// </summary>
    public const bool KryopticKeepsAProtectedKeysBytesFromADigest = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with SHA-256 and <c>CKA_VALUE_LEN</c> 8161 (255 x 32 + 1, past
    /// RFC 5869's limit) answers <c>CKR_DEVICE_ERROR</c>; 2^32 + 1 and a salt key that is no secret key are refused as
    /// they should be. PKCS#11 v3.2 §6.62.3 (RFC 5869), §4.1 and §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>,
    /// <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>. Fixed upstream in latchset/kryoptic PR #663
    /// (reported in #654), not yet in the pinned version.
    /// </summary>
    public const bool KryopticRefusesAnHkdfOutputAboveTheRfcLimit = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with <c>prfHashMechanism</c> <c>CKM_SHA256_HMAC</c>, a MAC and
    /// not a digest, answers <c>CKR_OK</c> and makes a key; <c>CKM_AES_ECB</c> there is refused. PKCS#11 v3.2 §6.62.2
    /// makes prfHashMechanism "the base hash used for the HMAC", so §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Fixed
    /// upstream in latchset/kryoptic PR #663 (reported in #654), not yet in the pinned version; the tripwire fails once
    /// the bump takes it. KryopticQuirkTests.HmacAsTheHkdfPrf_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticRefusesAnHmacAsTheHkdfPrf = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_DH_PKCS_DERIVE)</c> answers <c>CKR_KEY_INDIGESTIBLE</c> for a peer value of 0, 1,
    /// p − 1, p or p + 1 on the RFC 3526 2048-bit group; an empty one is refused as it should be. Each is refused and
    /// makes no key. PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>, or <c>CKR_PUBLIC_KEY_INVALID</c> for the
    /// other party's public key. Reported upstream: latchset/kryoptic#656.
    /// KryopticQuirkTests.DhPeerOutOfRange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticRefusesAnOutOfRangeDhPeerAsInvalid = false;

    /// <summary>The code an out-of-range DH peer answers while <see cref="KryopticRefusesAnOutOfRangeDhPeerAsInvalid"/> is false, or null for the spec's.</summary>
    public static CKR? DhPeerAnswer(string peer) => KryopticRefusesAnOutOfRangeDhPeerAsInvalid || peer == "empty" ? null : CKR.CKR_KEY_INDIGESTIBLE;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_DH_PKCS_DERIVE)</c> with <c>CKA_VALUE_LEN</c> = |p| answers
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c> when Z = y^x mod p leads with a zero byte, and makes no key:
    /// <c>src/ossl/ffdh.rs</c> takes the unpadded output of <c>EVP_PKEY_derive</c>, |p| − 1 bytes, and creates the key
    /// with that value and the template's |p|. A key pair generated at random hits it once in 256 agreements. PKCS#11
    /// v3.2 §6.7: the secret is Z as |p| bytes. Reported upstream: latchset/kryoptic#668.
    /// KryopticQuirkTests.FfdhSecretWithALeadingZero_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticKeepsTheLeadingZeroOfAnFfdhSecret = false;

    /// <summary>Gate for the FFDH leading-zero secret case: see <see cref="KryopticKeepsTheLeadingZeroOfAnFfdhSecret"/>.</summary>
    public static bool FfdhLeadingZeroSecretAvailable => KryopticAvailable && KryopticKeepsTheLeadingZeroOfAnFfdhSecret;

    /// <summary>
    /// False while <c>CKF_*_PIN_COUNT_LOW</c> is set only when two or three tries are left, and cleared with one left
    /// (<c>user_flags</c>, <c>src/storage/format.rs</c>, of the 10 tries <c>MAX_LOGIN_ATTEMPTS</c> gives a PIN): the
    /// first seven wrong user PINs, and a wrong SO PIN, raise no flag, and the ninth gives
    /// <c>CKF_USER_PIN_FINAL_TRY</c> without <c>CKF_USER_PIN_COUNT_LOW</c>. PKCS#11 v3.2 CK_TOKEN_INFO:
    /// <c>CKF_USER_PIN_COUNT_LOW</c> is set once a wrong PIN has been entered since the last successful login. Fixed
    /// upstream in latchset/kryoptic PR #665 (reported in #649), not yet in the pinned version.
    /// </summary>
    public const bool KryopticRaisesThePinCountLowFlagOnAWrongPin = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY)</c> takes an EC private key as the second key: the
    /// derived key holds the private scalar after the base key's bytes. The mechanism concatenates "two existing secret
    /// keys" (PKCS#11 v3.2 §6.43.4), so a readable result gives the private key away
    /// (BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused). An RSA private key is refused. After
    /// pkcs11-check's test_private_key_as_second_key_is_refused (0.3.1). Fixed upstream in latchset/kryoptic PR #612
    /// (reported in #609), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// KryopticQuirkTests.PrivateSecondKey_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticRefusesAPrivateSecondKey = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY)</c> concatenates a second key whose <c>CKA_DERIVE</c>
    /// is FALSE: only the base key's flag is checked. CKA_DERIVE is "CK_TRUE if key supports key derivation" (PKCS#11
    /// v3.2 §4.8, Table 26), and the second key is as much the source of the derived key as the base
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused). Fixed upstream in latchset/kryoptic
    /// PR #612 (reported in #609), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// KryopticQuirkTests.SecondKeyWithDeriveFalse_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticChecksTheSecondKeysDerive = false;

    /// <summary>
    /// False while a destroyed key's handle answers <c>CKR_OBJECT_HANDLE_INVALID</c> in every role of C_WrapKey,
    /// C_UnwrapKey, C_DeriveKey, C_EncapsulateKey and C_DecapsulateKey. PKCS#11 v3.2 §5.1.6 and §5.18 give
    /// <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> for C_WrapKey's wrapping key, <c>CKR_UNWRAPPING_KEY_HANDLE_INVALID</c>
    /// for C_UnwrapKey's and <c>CKR_KEY_HANDLE_INVALID</c> for the key wrapped and the derive base key; nothing is made
    /// either way, and the library raises <c>Pkcs11ObjectException</c> for all of them. Reported upstream:
    /// latchset/kryoptic#656. KryopticQuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticNamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="KryopticNamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => KryopticNamesADestroyedKeysRole ? null : role switch
    {
        "C_WrapKey wrapping key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_WrapKey wrapped key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_UnwrapKey unwrapping key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_DeriveKey base key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_EncapsulateKey public key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_DecapsulateKey private key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        _ => null,
    };

    /// <summary>
    /// False while <c>C_CreateObject</c> stores a P-256, P-521 or Ed25519 public key whose <c>CKA_EC_POINT</c> is not
    /// on the curve, or is Ed25519's small-order identity; a point of the wrong length or a bad OID it refuses. PKCS#11
    /// v3.2 §4.1.1 and §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. The key is refused at first use.
    /// ObjectConformanceTests_Kryoptic.MalformedEcPublicKey_IsRefused fails once it is fixed. Reported upstream:
    /// latchset/kryoptic#655.
    /// </summary>
    public const bool KryopticChecksAnImportedEcPointIsOnTheCurve = false;

    /// <summary>Gate for the PIN retry flags case: see <see cref="KryopticRaisesThePinCountLowFlagOnAWrongPin"/>.</summary>
    public static bool PinCountFlagsAvailable => KryopticAvailable && KryopticRaisesThePinCountLowFlagOnAWrongPin;

    /// <summary>
    /// False while a single-part <c>C_Encrypt(CKM_AES_CBC_PAD)</c> into a buffer too small answers
    /// <c>CKR_BUFFER_TOO_SMALL</c> with the length of the whole blocks of the input (48 for 56 bytes), not of the
    /// padded ciphertext (64): <c>AesOperation::encrypt</c> in <c>src/ossl/aes.rs</c> runs <c>encrypt_update</c>, whose
    /// <c>buf_too_small</c> reports the update's output only. A caller that allocates what it was told is refused
    /// again. PKCS#11 v3.2 §5.2: the length needed to hold the output. The <c>NULL</c> length query reports 64. Fixed
    /// upstream in latchset/kryoptic PR #659 (reported in #652), not yet in the pinned version; the tripwire fails once
    /// the bump takes it. KryopticQuirkTests.CbcPadEncryptShortBufferLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticReportsTheCbcPadCiphertextLengthOnAShortBuffer = false;

    public KryopticBackendFixture()
    {
        string? libPath = Settings.KryopticLibraryPath ?? BuiltLibraryPath();

        if (libPath is null)
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = libPath;

        // Config and token store live next to the library, mirroring SoftHsmBackendFixture. A
        // fresh sqlite file each run guarantees factory state without needing a delete/reinit
        // dance through an external tool.
        string nativeDir = Path.GetDirectoryName(libPath)!;
        _configPath = Path.Join(nativeDir, "kryoptic.conf");
        _dbPath = Path.Join(nativeDir, "kryoptic-token.sql");
        try { File.Delete(_dbPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }
        _scratchDbPath = Path.Join(nativeDir, "kryoptic-scratch-token.sql");
        try { File.Delete(_scratchDbPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }
        _freshDbPath = Path.Join(nativeDir, "kryoptic-fresh-token.sql");
        try { File.Delete(_freshDbPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }

        File.WriteAllText(_configPath,
            "[[slots]]\n" +
            $"slot = {SlotNumber}\n" +
            "dbtype = \"sqlite\"\n" +
            $"dbargs = \"{_dbPath.Replace("\\", "\\\\")}\"\n" +
            "\n[[slots]]\n" +
            $"slot = {ScratchSlotNumber}\n" +
            "dbtype = \"sqlite\"\n" +
            $"dbargs = \"{_scratchDbPath.Replace("\\", "\\\\")}\"\n" +
            "\n[[slots]]\n" +
            $"slot = {FreshSlotNumber}\n" +
            "dbtype = \"sqlite\"\n" +
            $"dbargs = \"{_freshDbPath.Replace("\\", "\\\\")}\"\n");

        // libkryoptic_pkcs11.so reads KRYOPTIC_CONF via getenv() at C_Initialize time, same
        // caveat as SoftHSM2_CONF: .NET's Environment.SetEnvironmentVariable does not propagate
        // to native getenv() on Linux, so call setenv() directly too.
        Environment.SetEnvironmentVariable("KRYOPTIC_CONF", _configPath);
        SetNativeEnv("KRYOPTIC_CONF", _configPath);

        Library = Pkcs11Library.Load(LibraryPath);
        try
        {
            Pkcs11Slot slot = Library.GetSlotList().FirstOrDefault(s => s.SlotId.Value == SlotNumber)
                ?? throw new InvalidOperationException($"Kryoptic slot {SlotNumber} did not appear in the slot list.");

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
        catch
        {
            Library.Dispose();
            throw;
        }
    }

    /// <summary>
    /// A private instance of the module with a one-slot token store of its own, for a case that restarts the module
    /// (<see cref="IsolatedModule"/>); its slot 0 holds no token until the case initializes one.
    /// </summary>
    internal IsolatedModule CreateIsolatedModule() => new(LibraryPath, directory =>
    {
        string config = Path.Join(directory, "kryoptic.conf");
        File.WriteAllText(config,
            "[[slots]]\n" +
            "slot = 0\n" +
            "dbtype = \"sqlite\"\n" +
            $"dbargs = \"{Path.Join(directory, "token.sql").Replace("\\", "\\\\")}\"\n");
        return new Dictionary<string, string> { ["KRYOPTIC_CONF"] = config };
    });

    public void Dispose()
    {
        try { Library?.Dispose(); } catch { /* best-effort */ }
        try { if (_configPath.Length > 0) File.Delete(_configPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }
        try { if (_dbPath.Length > 0) File.Delete(_dbPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }
        try { if (_scratchDbPath.Length > 0) File.Delete(_scratchDbPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }
        try { if (_freshDbPath.Length > 0) File.Delete(_freshDbPath); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort */ }
    }

    // -----------------------------------------------------------------------
    // Path resolution
    // -----------------------------------------------------------------------

    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        string candidate = Path.Join(asmDir, "runtimes", GetRid(), "native", "libkryoptic_pkcs11.so");
        return File.Exists(candidate) ? candidate : null;
    }

    internal static string GetRid() =>
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "linux-arm64" : "linux-x64";

    // -----------------------------------------------------------------------
    // libc setenv shim — Environment.SetEnvironmentVariable does not propagate
    // to native getenv() on Linux.
    // -----------------------------------------------------------------------

    [LibraryImport("libc", EntryPoint = "setenv", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LinuxSetEnv(string name, string value, int overwrite);

    internal static void SetNativeEnv(string name, string value)
    {
        int rc = LinuxSetEnv(name, value, 1);
        if (rc != 0)
            throw new InvalidOperationException($"setenv({name}) failed with errno {Marshal.GetLastPInvokeError()}.");
    }

    // === Nested template read-back ===

    /// <summary>
    /// False while the <c>C_GetAttributeValue</c> call that asks for an attribute array's members (the array given a
    /// buffer, each member's <c>pValue</c> NULL) reads the members' types: <c>get_template_attribute</c> in
    /// <c>src/object/factory.rs</c> answers it only when every type is <c>CK_UNAVAILABLE_INFORMATION</c>, and refuses a
    /// zero-filled array (every type <c>CKA_CLASS</c>, so duplicates) with <c>CKR_TEMPLATE_INCONSISTENT</c>. PKCS#11
    /// v3.2 §5.7.5: a member's type is ignored on input and set on output. The library sends
    /// <c>CK_UNAVAILABLE_INFORMATION</c>, so the read-back cases run; this records what a zero-filled call gets.
    /// Reported upstream as latchset/kryoptic#653, closed: the maintainer follows the v3.3 draft, which has the caller
    /// set every member's type to <c>CK_UNAVAILABLE_INFORMATION</c> in that call.
    /// </summary>
    public const bool KryopticIgnoresANestedMembersTypeOnInput = false;

    // === Updates in one buffer ===

    /// <summary>
    /// False while a <c>CKM_AES_CBC_PAD</c> <c>C_EncryptUpdate</c> whose output is its input buffer, as PKCS#11 v3.2
    /// §5.8 allows, writes a wrong ciphertext and answers <c>CKR_OK</c> once the parts are not whole blocks: the same
    /// parts through separate buffers give the right one. Whole-block parts in one buffer, AES-ECB and AES-CBC are
    /// right. The data encrypted that way cannot be recovered. Reported upstream: latchset/kryoptic#671.
    /// </summary>
    public const bool KryopticEncryptsACbcPadPartInPlace = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> of a private key with <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c>, with the template
    /// <c>{ CKA_PRIVATE = FALSE }</c>, answers <c>CKR_OK</c> and makes a public, always-authenticate copy:
    /// <c>ObjectFactory::default_copy</c> (<c>src/object/factory.rs</c>) applies <c>CKA_PRIVATE</c>, an
    /// attribute flagged <c>ChangeOnCopy</c>, without weighing it against the key's <c>CKA_ALWAYS_AUTHENTICATE</c>.
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> "may only be set to CK_TRUE when CKA_PRIVATE is also CK_TRUE" (PKCS#11 v3.2 §4.10), and a
    /// copy template value "incompatible with other existing attributes of the object" fails with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>, creating nothing (§5.7.2)
    /// (ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused). Reported upstream:
    /// latchset/kryoptic#674, which also reports that <c>C_SetAttributeValue</c> and <c>C_CopyObject</c> can clear
    /// <c>CKA_ALWAYS_AUTHENTICATE</c>.
    /// KryopticQuirkTests.PublicAlwaysAuthenticateCopy_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticRefusesAPublicAlwaysAuthenticateCopy = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> with <c>CKA_EXTRACTABLE = FALSE</c> in its template answers
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>. PKCS#11 v3.2 §4.10: <c>CKA_EXTRACTABLE</c> can be changed from TRUE to FALSE,
    /// and §5.7.2 lets a copy change such an attribute. Not yet reported upstream.
    /// KryopticQuirkTests.UnextractableCopy_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool KryopticMakesAnUnextractableCopy = false;

    /// <summary>Gate for the unextractable wrap case's CopyObject row: see <see cref="KryopticMakesAnUnextractableCopy"/>.</summary>
    public static bool UnextractableCopyAvailable => KryopticAvailable && KryopticMakesAnUnextractableCopy;
}

/// <summary>xUnit collection definition for the Kryoptic backend.</summary>
[CollectionDefinition("Kryoptic")]
public sealed class KryopticBackendCollection : ICollectionFixture<KryopticBackendFixture>
{ }
