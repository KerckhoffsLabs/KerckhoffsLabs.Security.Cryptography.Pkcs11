using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// Backend fixture for a system-installed opencryptoki soft token — a second, independent real
/// PKCS#11 implementation alongside SoftHSM2. Running the same operations against two unrelated
/// modules catches a bug that SoftHSM and the wrapper happen to share (a mis-encoding that survives
/// a SoftHSM-only round-trip).
///
/// opencryptoki is not built from a submodule: it is system-installed and its token is provisioned
/// out-of-band (daemon + <c>pkcsconf</c>, done in CI), so this fixture only opens an already-
/// initialized token. It is inert — every dependent test skips — unless
/// <see cref="Settings.OpenCryptokiLibraryPath"/> points at a loadable library.
/// </summary>
public sealed class OpenCryptokiBackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.OpenCryptokiSoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.OpenCryptokiUserPin);
    public string TokenLabel { get; } = Settings.OpenCryptokiTokenLabel;

    /// <summary>Mechanisms the opencryptoki token reports via <c>C_GetMechanismList</c>; empty when unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when the opencryptoki token's mechanism list includes <paramref name="mechanism"/>.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    /// <summary>True when an opencryptoki library has been configured and is loadable.</summary>
    public static bool OpenCryptokiAvailable =>
        Settings.OpenCryptokiLibraryPath is { } p && File.Exists(p);

    // The departures below are opencryptoki's (vendor/opencryptoki at 1cf361530d, the soft token over OpenSSL). The
    // token runs only in CI (it needs pkcsslotd), so each is tied to the source lines that show it and to the return
    // code CI run 41050102152 gave; there is no tripwire.

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_AES_CTR)</c> refuses a counter that is not a whole number of bytes:
    /// <c>ulCounterBits</c> 2 answers <c>CKR_MECHANISM_PARAM_INVALID</c> (<c>usr/lib/common/encr_mgr.c:528-533</c>, and
    /// <c>decr_mgr.c:537-542</c>, refuse <c>ulCounterBits % 8 != 0</c>; <c>mech_aes.c:4219</c> again). PKCS#11 v3.2
    /// §6.11.2 takes any <c>0 &lt; ulCounterBits ≤ 128</c>, and §6.11.3 uses a 2-bit counter as its example. Confirmed
    /// by CI run 41050102152 (<c>CKR_MECHANISM_PARAM_INVALID</c>). Fixed upstream in opencryptoki/opencryptoki PR #995,
    /// not yet in the pinned version.
    /// </summary>
    public const bool OpenCryptokiTakesACounterOfAnyWidth = false;

    /// <summary>Gate for the AES-CTR counter overflow case: see <see cref="OpenCryptokiTakesACounterOfAnyWidth"/>.</summary>
    public static bool AesCtrCounterOverflowAvailable => OpenCryptokiAvailable && OpenCryptokiTakesACounterOfAnyWidth;

    /// <summary>
    /// False while <c>CKM_AES_CTR</c> with <c>ulCounterBits</c> 128 carries the counter past FF..FF into 00..00:
    /// <c>openssl_specific_aes_ctr</c> (<c>usr/lib/common/mech_openssl.c</c>) checks <c>ulCounterBits</c> only, then hands
    /// the counter to OpenSSL's CTR, which counts the whole 16-byte block, without limiting the blocks processed. Two
    /// blocks from FF..FF encrypt and decrypt with <c>CKR_OK</c>, reusing the keystream of a zero counter. PKCS#11 v3.2
    /// §6.11.3: an overflow of the counter bits is <c>CKR_DATA_LEN_RANGE</c>. Seen in CI (PR #445). Reported as
    /// opencryptoki/opencryptoki#1007, which also covers master's deliberate wrap within ulCounterBits.
    /// </summary>
    public const bool OpenCryptokiRefusesAFullWidthCounterOverflow = false;

    /// <summary>Gate for the full-width AES-CTR counter overflow case: see <see cref="OpenCryptokiRefusesAFullWidthCounterOverflow"/>.</summary>
    public static bool AesCtrFullWidthCounterOverflowAvailable => OpenCryptokiAvailable && OpenCryptokiRefusesAFullWidthCounterOverflow;

    /// <summary>
    /// False while a single-part <c>C_Encrypt</c> or <c>C_Decrypt(CKM_AES_CTR)</c> of a length that is not a whole
    /// number of blocks, its length query included, answers <c>CKR_DATA_LEN_RANGE</c>
    /// (<c>usr/lib/common/mech_aes.c:427-430</c> in <c>aes_ctr_encrypt</c>, and the same in <c>aes_ctr_decrypt</c>).
    /// PKCS#11 v3.2 §6.11.3 runs counter mode as SP 800-38A and RFC 3686 define it, a stream cipher whose last block
    /// may be partial, and sets no input length. Confirmed by CI run 41050102152 (<c>CKR_DATA_LEN_RANGE</c> for 56
    /// bytes). Fixed upstream in opencryptoki/opencryptoki PR #995, not yet in the pinned version.
    /// </summary>
    public const bool OpenCryptokiTakesAPartialCtrBlock = false;

    /// <summary>Gate for the AES-CTR length query case: see <see cref="OpenCryptokiTakesAPartialCtrBlock"/>.</summary>
    public static bool AesCtrPartialBlockAvailable => OpenCryptokiAvailable && OpenCryptokiTakesAPartialCtrBlock;

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_AES_GCM)</c> takes a NULL <c>pIv</c> behind <c>ulIvLen</c> 12 or a NULL
    /// <c>pAAD</c> behind a non-zero <c>ulAADLen</c> with <c>CKR_OK</c>: <c>openssl_specific_aes_gcm_init</c>
    /// (<c>usr/lib/common/mech_openssl.c:4818-4836</c>) hands both pointers to OpenSSL unchecked, and
    /// <c>aes_gcm_dup_param</c> (<c>mech_aes.c:3841, 3856</c>) copies each only when it is not NULL. PKCS#11 v3.2
    /// §6.13.2, §6.13.4 and §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>). Confirmed by CI
    /// run 41050102152 (<c>CKR_OK</c> for both). Reported privately to the opencryptoki maintainers.
    /// </summary>
    public const bool OpenCryptokiRefusesANullGcmPointer = false;

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_AES_GCM)</c> answers <c>CKR_FUNCTION_FAILED</c> for a parameter out of range:
    /// <c>ulTagBits</c> 136 is refused as <c>CKR_MECHANISM_PARAM_INVALID</c>
    /// (<c>usr/lib/common/mech_openssl.c:4784-4788</c>) and <c>ulIvLen</c> 0 as <c>CKR_GENERAL_ERROR</c> (OpenSSL's
    /// <c>EVP_CTRL_AEAD_SET_IVLEN</c>, <c>mech_openssl.c:4818-4826</c>), and <c>encr_mgr.c:604-608</c> turns every
    /// failure of <c>aes_gcm_init</c> into <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §6.13.7 and §5.1.6:
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>. Confirmed by CI run 41050102152 (<c>CKR_FUNCTION_FAILED</c> for both).
    /// Reported upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiRefusesAGcmParameterAsInvalid = false;

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_RSA_PKCS_OAEP)</c> with <c>CKZ_DATA_SPECIFIED</c>, a NULL <c>pSourceData</c>
    /// and <c>ulSourceDataLen</c> 8 answers <c>CKR_OK</c>: <c>encr_mgr.c:315-339</c> checks only the parameter's size,
    /// and <c>rsa_oaep_crypt</c> (<c>usr/lib/common/mech_rsa.c:686, 731-733</c>) refuses source data only with no
    /// source and hashes the empty label when the pointer is NULL. PKCS#11 v3.2 §6.1.7: the length "must be 0" when
    /// <c>pSourceData</c> is NULL; §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>). Confirmed
    /// by CI run 41050102152 (<c>CKR_OK</c>). Reported privately to the opencryptoki maintainers.
    /// </summary>
    public const bool OpenCryptokiRefusesANullOaepLabel = false;

    /// <summary>Gate for the NULL OAEP label case: see <see cref="OpenCryptokiRefusesANullOaepLabel"/>.</summary>
    public static bool NullOaepLabelRefusalAvailable => OpenCryptokiAvailable && OpenCryptokiRefusesANullOaepLabel;

    /// <summary>
    /// False while a single-part <c>C_Encrypt</c> or <c>C_Decrypt</c> with <c>CKM_AES_OFB</c>, <c>CKM_AES_CFB8</c>,
    /// <c>CKM_AES_CFB64</c> or <c>CKM_AES_CFB128</c> leaves <c>*pulEncryptedDataLen</c> / <c>*pulDataLen</c> as the
    /// caller passed it: <c>aes_ofb_encrypt</c>, <c>aes_ofb_decrypt</c>, <c>aes_cfb_encrypt</c> and
    /// <c>aes_cfb_decrypt</c> (<c>usr/lib/common/mech_aes.c</c>, vendor/opencryptoki at fd0753b8) set it only on the
    /// length query. The output itself is right; the caller is told its buffer's size, so 32 bytes come back as 48 with
    /// zeros after them. CI run 43527188047. Reported upstream: opencryptoki/opencryptoki#1017.
    /// </summary>
    public const bool OpenCryptokiReportsTheFeedbackModeOutputLength = false;

    /// <summary>
    /// False while opencryptoki gives <c>CKM_AES_CMAC_GENERAL</c> the value 0x1089 (<c>usr/include/pkcs11types.h</c>),
    /// which PKCS#11 assigns to <c>CKM_AES_CTS</c> (0x108B is <c>CKM_AES_CMAC_GENERAL</c>; see
    /// vendor/pkcs11/published). The soft token lists 0x1089 with <c>CKF_SIGN | CKF_VERIFY</c>, so a standard caller
    /// sees <c>CKM_AES_CTS</c> advertised and refused (<c>CKR_MECHANISM_INVALID</c> from <c>C_EncryptInit</c>), and
    /// cannot reach opencryptoki's CMAC-general by its standard value. Still so on opencryptoki master (4f4eb76c). CI
    /// run 43527188047. Reported upstream: opencryptoki/opencryptoki#1018.
    /// </summary>
    public const bool OpenCryptokiUsesTheStandardAesCtsValue = false;

    /// <summary>Gate for the CKM_AES_CTS cases: see <see cref="OpenCryptokiUsesTheStandardAesCtsValue"/>.</summary>
    public static bool AesCtsAvailable => OpenCryptokiAvailable && OpenCryptokiUsesTheStandardAesCtsValue;

    /// <summary>
    /// False while a key derived with <c>CKM_ECDH1_DERIVE</c> from a generated, sensitive base reads
    /// <c>CKA_ALWAYS_SENSITIVE</c> FALSE: <c>ecdh_pkcs_derive</c> (<c>usr/lib/common/mech_ec.c:1073-1300</c>) never
    /// calls <c>key_mgr_derive_always_sensitive_never_extractable_attrs</c> (<c>key_mgr.c:139</c>, which only the SHA
    /// and SSL3 derivations call), so the secret key keeps the FALSE default of
    /// <c>secret_key_set_default_attributes</c> (<c>key.c:1853-1861</c>). PKCS#11 v3.2 §6.3.17: the derived key's
    /// <c>CKA_ALWAYS_SENSITIVE</c> follows the base key's (TRUE when the base key's was and the derived key is
    /// <c>CKA_SENSITIVE</c>). Confirmed by CI run 41050102152 (CKA_ALWAYS_SENSITIVE FALSE). Reported upstream:
    /// opencryptoki/opencryptoki#1021.
    /// </summary>
    public const bool OpenCryptokiDerivesAnEcdhKeysHistoryFromTheBase = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> refuses a malformed peer value with a code other than
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>: a DER OCTET STRING whose length lies is read as a bare point, which OpenSSL
    /// then rejects (<c>usr/lib/common/mech_ec.c:1655-1735</c>, <c>mech_openssl.c:2010-2014, 2031-2035</c>):
    /// <c>CKR_FUNCTION_FAILED</c>; a 1 KiB value is <c>CKR_PUBLIC_KEY_INVALID</c> (<c>mech_ec.c:1708-1711</c>). And
    /// with <c>CKD_NULL</c>, a <c>CKA_VALUE_LEN</c> of 33 on P-256 is <c>CKR_ARGUMENTS_BAD</c>
    /// (<c>mech_ec.c:1061-1068</c>). PKCS#11 v3.2 §6.3.16 and §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> for the peer;
    /// §4.1 and §5.18.5: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or
    /// <c>CKR_KEY_SIZE_RANGE</c> for the length. Confirmed by CI run 41050102152 (<c>CKR_FUNCTION_FAILED</c>,
    /// <c>CKR_PUBLIC_KEY_INVALID</c>, <c>CKR_ARGUMENTS_BAD</c>). Reported upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiRefusesAnEcdhParameterAsInvalid = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> from an AES key answers <c>CKR_TEMPLATE_INCOMPLETE</c>:
    /// <c>ckm_ecdh_pkcs_derive</c> looks up the base key's <c>CKA_ECDSA_PARAMS</c>
    /// (<c>usr/lib/common/mech_ec.c:897-903</c>, <c>template.c:388-391</c>) before it checks the key's class and type
    /// (<c>mech_ec.c:908-918</c>). PKCS#11 v3.2 §6.3.17 takes an EC private key; §5.1.6:
    /// <c>CKR_KEY_TYPE_INCONSISTENT</c>. Confirmed by CI run 41050102152 (<c>CKR_TEMPLATE_INCOMPLETE</c>). Reported
    /// upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiChecksTheDeriveBaseKeyType = false;

    /// <summary>
    /// False while <c>C_Decrypt(CKM_AES_KEY_WRAP)</c> and <c>CKM_AES_KEY_WRAP_KWP</c> refuse a ciphertext of the wrong
    /// length with other codes: 20 bytes, not a whole number of semiblocks, is <c>CKR_DATA_LEN_RANGE</c> at the length
    /// query (<c>usr/lib/common/mech_aes.c:5076-5080</c>), and 8 bytes passes it, so the call into a buffer reaches
    /// OpenSSL, whose refusal is <c>CKR_GENERAL_ERROR</c> (<c>mech_openssl.c:4401-4406</c>). PKCS#11 v3.2 §5.10.2:
    /// <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c> or <c>CKR_ENCRYPTED_DATA_INVALID</c>. Confirmed by CI run 41050102152
    /// (<c>CKR_DATA_LEN_RANGE</c>, and <c>CKR_GENERAL_ERROR</c> after a length query of <c>CKR_OK</c>). Reported
    /// upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiRefusesAShortKeyWrapCiphertextAsEncryptedDataLenRange = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> of a secret key without <c>CKA_KEY_TYPE</c> answers
    /// <c>CKR_TEMPLATE_INCONSISTENT</c> (<c>usr/lib/common/object.c:111-115</c>: no subclass given). PKCS#11 v3.2
    /// §4.1.1 point 4, §4.8 footnote 1: <c>CKR_TEMPLATE_INCOMPLETE</c>. Confirmed by CI run 41050102152
    /// (<c>CKR_TEMPLATE_INCONSISTENT</c>). The other incomplete templates are refused as they should be. Reported
    /// upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiReportsAMissingKeyTypeAsIncomplete = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> with <c>CKK_RSA</c> in the private key's template only
    /// answers <c>CKR_TEMPLATE_INCOMPLETE</c>: <c>key_mgr_generate_key_pair</c> compares the private key's type with
    /// the public one's, 0 when the public template gives none (<c>usr/lib/common/key_mgr.c:576-602</c>), and CKK_RSA
    /// is 0, so the contradiction passes; the pair is made, and the private key, still typed CKK_RSA, fails the
    /// policy's strength check for want of <c>CKA_MODULUS</c> (<c>obj_mgr.c:499</c>,
    /// <c>usr/lib/api/policy.c:296-301</c>). PKCS#11 v3.2 §5.18.2 and §4.1.1 point 5: <c>CKR_TEMPLATE_INCONSISTENT</c>.
    /// Confirmed by CI run 41050102152 (<c>CKR_TEMPLATE_INCOMPLETE</c>). The other inconsistent templates are refused
    /// as they should be. Fixed upstream in opencryptoki/opencryptoki PR #1005 (reported in #1004), not yet in the
    /// pinned version.
    /// </summary>
    public const bool OpenCryptokiChecksAPrivateKeyTypeOfZero = false;

    /// <summary>
    /// False while <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> with <c>CKA_KEY_TYPE = CKK_RSA</c> in the template makes a
    /// key. CKK_RSA is 0; the same template with <c>CKK_EC</c> or <c>CKK_ML_DSA</c> is refused with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>, as PKCS#11 v3.2 §5.18.1 asks for a key type the mechanism does not make. Seen
    /// on v3.28.0 in CI (PR #406). Fixed upstream in opencryptoki/opencryptoki PR #1005 (reported in #1004), not yet in
    /// the pinned version.
    /// </summary>
    public const bool OpenCryptokiRefusesAnAesKeyGeneratedAsRsa = false;

    /// <summary>
    /// False while <c>CKA_CHECK_VALUE</c> of an imported AES key reads back empty (<c>CKR_OK</c>, length 0): a secret
    /// key's default is an empty byte array (<c>usr/lib/common/key.c</c>, <c>secret_key_set_default_attributes</c>),
    /// and <c>secret_key_validate_attribute</c> takes one a <c>C_CreateObject</c> template gives without checking it
    /// (read in the source; the case stops at the empty value). PKCS#11 v3.2 §4.10: the attribute is optional, "but if
    /// supported, regardless of how the key object is created or derived, the value of the attribute is always
    /// supplied"; the AES key's is the first three bytes of the ECB encryption of a zero block. Reported upstream:
    /// opencryptoki/opencryptoki#1021. OpenCryptokiQuirkTests.CheckValue_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiComputesTheCheckValue = false;

    /// <summary>Gate for the CKA_CHECK_VALUE case: see <see cref="OpenCryptokiComputesTheCheckValue"/>.</summary>
    public static bool CheckValueAvailable => OpenCryptokiAvailable && OpenCryptokiComputesTheCheckValue;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> with a <c>CKA_PUBLIC_EXPONENT</c> longer than a
    /// <c>CK_ULONG</c> (2^64 + 65537, nine bytes) answers <c>CKR_ATTRIBUTE_VALUE_INVALID</c>
    /// (<c>usr/lib/common/mech_openssl.c:188-191</c>). The value is a valid big integer (§4, Table 12), so §4.1.1 point
    /// 2 does not apply, and §6.1.4 names the code for an exponent the implementation cannot use:
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>. Confirmed by CI run 41050102152 (<c>CKR_ATTRIBUTE_VALUE_INVALID</c>). Reported
    /// upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiRefusesALongRsaExponentAsInconsistent = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> refuses a blob that fails the RFC 3394 integrity check (a byte
    /// flipped, truncated, all <c>0xFF</c>) with <c>CKR_GENERAL_ERROR</c>, and a blob of the wrong length with
    /// <c>CKR_GENERAL_ERROR</c> (8 bytes) or <c>CKR_DATA_LEN_RANGE</c> (20 bytes). PKCS#11 v3.2 §5.18.6:
    /// <c>CKR_WRAPPED_KEY_INVALID</c> and <c>CKR_WRAPPED_KEY_LEN_RANGE</c>. The untouched blob unwraps. Seen on v3.28.0
    /// and on the master commit pinned before it. Reported upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiReportsATamperedKeyWrapBlobAsInvalid = false;

    /// <summary>Gate for the tampered key wrap case: see <see cref="OpenCryptokiReportsATamperedKeyWrapBlobAsInvalid"/>.</summary>
    public static bool TamperedKeyWrapRefusalAvailable => OpenCryptokiAvailable && OpenCryptokiReportsATamperedKeyWrapBlobAsInvalid;

    /// <summary>
    /// False while <c>C_Verify(CKM_ECDSA)</c> on P-256 answers <c>CKR_FUNCTION_FAILED</c> for the Wycheproof signatures
    /// whose verification reaches the point at infinity (tcId 169 and 208), where an invalid signature is
    /// <c>CKR_SIGNATURE_INVALID</c> (PKCS#11 v3.2 §5.13.2). Nothing verifies. Seen on v3.28.0 and the commit before it.
    /// Reported upstream: opencryptoki/opencryptoki#1022.
    /// </summary>
    public const bool OpenCryptokiRefusesAPointAtInfinitySignatureAsInvalid = false;

    /// <summary>Gate for the point-at-infinity case: see <see cref="OpenCryptokiRefusesAPointAtInfinitySignatureAsInvalid"/>.</summary>
    public static bool PointAtInfinitySignatureRefusalAvailable => OpenCryptokiAvailable && OpenCryptokiRefusesAPointAtInfinitySignatureAsInvalid;

    /// <summary>
    /// False while <c>C_VerifyInit(CKM_SHA256_HMAC)</c> followed by <c>C_VerifyFinal</c> with no <c>C_VerifyUpdate</c>,
    /// the MAC of an empty message, answers <c>CKR_OPERATION_ACTIVE</c>. PKCS#11 v3.2 §5.13.4 allows a multi-part
    /// verify of no parts; the right MAC is <c>CKR_OK</c>. Seen on v3.28.0 and the commit before it. Reported upstream:
    /// opencryptoki/opencryptoki#1019.
    /// </summary>
    public const bool OpenCryptokiVerifiesAnEmptyHmacStream = false;

    /// <summary>
    /// False while a key whose <c>CKA_ALLOWED_MECHANISMS</c> is empty still does everything its other attributes let
    /// it: it encrypts, signs, wraps and unwraps, though it reads the empty list back. A list that names another
    /// mechanism is enforced. PKCS#11 v3.2 §4.8 Table 26: the list names the mechanisms allowed with the key, so an
    /// empty one allows none. Seen on the CI opencryptoki leg (pkcs11-check 8df40df3 reports the same). Reported
    /// privately to the opencryptoki maintainers. OpenCryptokiQuirkTests.EmptyAllowedMechanisms_QuirkStillPresent fails
    /// once it is fixed.
    /// </summary>
    public const bool OpenCryptokiEnforcesAnEmptyAllowedMechanisms = false;

    /// <summary>
    /// False while a key whose <c>CKA_ALLOWED_MECHANISMS</c> names <c>CKM_ECDSA_SHA256</c> but not <c>CKM_ECDSA</c>
    /// cannot sign with <c>CKM_ECDSA_SHA256</c>: <c>C_SignInit</c> succeeds, and <c>C_Sign</c> answers
    /// <c>CKR_MECHANISM_INVALID</c>. opencryptoki signs a combined <c>CKM_ECDSA_SHA*</c> by hashing and then starting an
    /// inner <c>CKM_ECDSA</c> operation on the same key, whose own mechanism check (sign_mgr_init) reads the key's list
    /// (usr/lib/common/mech_ec.c, 3.28). PKCS#11 v3.2 §4.8 Table 26: the list names the mechanisms allowed with the key,
    /// and the one the caller asked for is on it. OpenCryptokiQuirkTests.CombinedEcdsaAllowedMechanism_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiSignsWithTheCombinedEcdsaMechanismItsKeyAllows = false;

    /// <summary>
    /// False while a C_UnwrapKey template that gives CKA_SENSITIVE twice, the KEK's CKA_UNWRAP_TEMPLATE value first and
    /// FALSE after it, makes a key that is not sensitive: the module checks the first value against the template and
    /// keeps the last. PKCS#11 v3.2 §4.1.3 and the CKA_UNWRAP_TEMPLATE rule (§4.10): the unwrapped key must have the
    /// template's attributes. Seen on the CI opencryptoki leg. Reported privately by others, and fixed upstream in
    /// opencryptoki/opencryptoki PR #1015, not yet in the pinned version; the tripwire fails once the bump takes it.
    /// OpenCryptokiQuirkTests.UnwrapDuplicate_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiKeepsTheUnwrapTemplateAgainstADuplicate = false;

    /// <summary>
    /// False while a destroyed ML-KEM key's handle in C_EncapsulateKey and C_DecapsulateKey answers
    /// <c>CKR_OBJECT_HANDLE_INVALID</c>, where PKCS#11 v3.2 §5.18 gives the key-handle codes. Nothing is made, and the
    /// library raises <c>Pkcs11ObjectException</c> for both. Seen on the CI opencryptoki leg. Reported upstream:
    /// opencryptoki/opencryptoki#1022. OpenCryptokiQuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool OpenCryptokiNamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="OpenCryptokiNamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => OpenCryptokiNamesADestroyedKeysRole ? null : role switch
    {
        "C_EncapsulateKey public key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        "C_DecapsulateKey private key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        _ => null,
    };

    /// <summary>False while <c>C_Verify(CKM_SHA256_HMAC)</c> compares the MAC's 32 bytes whatever <c>ulSignatureLen</c>
    /// is: <c>openssl_specific_hmac</c> (<c>usr/lib/common/mech_openssl.c</c>) never checks the caller's length. The
    /// right MAC with a byte appended answers <c>CKR_OK</c>. A shorter one is read past its end: given as a prefix of
    /// the MAC's own buffer it answers <c>CKR_OK</c> every time, and as a buffer of its own it does when the bytes past
    /// it happen to match (once in 256 for a 31-byte MAC in a zero-padded array). PKCS#11 v3.2 §5.15.2:
    /// <c>CKR_SIGNATURE_LEN_RANGE</c>. Seen with the raw-dispatch case in the ock-ready image. Reported upstream:
    /// opencryptoki/opencryptoki#1019. OpenCryptokiQuirkTests.HmacOfAnotherLengthVerify_QuirkStillPresent fails once it
    /// is fixed.</summary>
    public const bool OpenCryptokiChecksAnHmacLengthOnVerify = false;

    /// <summary>False while <c>C_Verify</c> and <c>C_VerifyFinal</c> of <c>CKM_SHA256_HMAC</c> read past a MAC shorter than
    /// 32 bytes, for the reason <see cref="OpenCryptokiChecksAnHmacLengthOnVerify"/> gives: given one 31 bytes long that
    /// ends at a page the process may not read, the module faults and the process dies (SIGSEGV). Reported upstream
    /// privately. The guarded-input probes leave the two calls out (<see cref="GuardedInputsItReadsPast"/>);
    /// OpenCryptokiQuirkTests.ShortHmacReadPastItsEnd_QuirkStillPresent runs each alone in a child process and fails
    /// once the child survives it.</summary>
    public const bool OpenCryptokiReadsAShortHmacWithinItsLength = false;

    /// <summary>Gate for the guarded-input probes (GuardedInputTestCases): the ones opencryptoki reads past, which its
    /// wiring skips while <see cref="OpenCryptokiReadsAShortHmacWithinItsLength"/> is false.</summary>
    internal static IReadOnlyCollection<string> GuardedInputsItReadsPast =>
        OpenCryptokiReadsAShortHmacWithinItsLength ? [] : ["C_Verify/CKM_SHA256_HMAC/short", "C_VerifyFinal/CKM_SHA256_HMAC/short"];

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an Ed25519 public key whose bare <c>CKA_EC_POINT</c> decodes to no
    /// point (y = 2), or is the small-order identity; a P-256 or P-521 point off the curve it refuses (with
    /// <c>CKR_FUNCTION_FAILED</c>). PKCS#11 v3.2 §4.1.1 and §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Reported
    /// privately to the opencryptoki maintainers. OpenCryptokiQuirkTests.EdwardsPointOffTheCurve_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiChecksAnImportedEdwardsPointIsOnTheCurve = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an ML-KEM-768 or ML-DSA-65 public or private key whose <c>CKA_VALUE</c>
    /// is one byte short or long, or is labelled with another parameter set's <c>CKA_PARAMETER_SET</c>. FIPS 203 §8 and
    /// FIPS 204 §4 fix the lengths; PKCS#11 v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Fixed upstream in
    /// opencryptoki/opencryptoki PR #1000 (reported in #1002), not yet in the pinned version; the tripwire fails once
    /// the bump takes it. OpenCryptokiQuirkTests.PqcKeyOfTheWrongLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiChecksTheLengthOfAPqcKey = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> of an ML-KEM or ML-DSA private key takes a <c>CKA_SEED</c> one byte short or
    /// long, alone, or a seed beside a <c>CKA_VALUE</c> that is another key's. FIPS 203 §7.1 and FIPS 204 §6.1 fix the
    /// seed's length (64 and 32 bytes) and the key it expands to; PKCS#11 v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>
    /// or <c>CKR_TEMPLATE_INCONSISTENT</c>. A valid seed alone gives the right key. The wrong-length seeds are fixed
    /// upstream in opencryptoki/opencryptoki PR #1000 (reported in #1002), not yet in the pinned version; the seed of
    /// another key is reported privately to the opencryptoki maintainers.
    /// OpenCryptokiQuirkTests.PqcBadSeed_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiChecksTheSeedOfAnImportedPqcKey = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_DH_PKCS_DERIVE)</c> answers <c>CKR_FUNCTION_FAILED</c> for a peer value of 0, 1,
    /// p − 1, p or p + 1 on the RFC 3526 2048-bit group; an empty one is refused as it should be. Each is refused and
    /// makes no key. PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>, or <c>CKR_PUBLIC_KEY_INVALID</c> for the
    /// other party's public key. Reported upstream: opencryptoki/opencryptoki#1022.
    /// OpenCryptokiQuirkTests.DhPeerOutOfRange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiRefusesAnOutOfRangeDhPeerAsInvalid = false;

    /// <summary>The code an out-of-range DH peer answers while <see cref="OpenCryptokiRefusesAnOutOfRangeDhPeerAsInvalid"/> is false, or null for the spec's.</summary>
    public static CKR? DhPeerAnswer(string peer) => OpenCryptokiRefusesAnOutOfRangeDhPeerAsInvalid || peer == "empty" ? null : CKR.CKR_FUNCTION_FAILED;

    /// <summary>Gate for the empty HMAC verify case: see <see cref="OpenCryptokiVerifiesAnEmptyHmacStream"/>.</summary>
    public static bool EmptyHmacStreamVerifyAvailable => OpenCryptokiAvailable && OpenCryptokiVerifiesAnEmptyHmacStream;

    // A second load of the module, held for the life of the test process and never disposed, so that opencryptoki's
    // C_Finalize never runs while the process does. C_Finalize frees the OSSL_LIB_CTX the module made at C_Initialize
    // (usr/lib/api/api_interface.c, OSSL_LIB_CTX_free in C_Finalize, which skips it only when called from the
    // library's destructor). Every thread that ran a token operation drawing on OpenSSL's RAND (key generation and
    // signing, for example) holds a thread-stop handler for that context, and OSSL_LIB_CTX_free runs only the calling
    // thread's (OPENSSL_thread_stop_ex(3)). When another such thread retires later in the run, its handler reads the freed
    // context (init_thread_destructor, init_thread_stop, rand_delete_thread_state, CRYPTO_THREAD_get_local) and the
    // test host dies with SIGSEGV, as CI run 49546512046 did about 20 s, a thread-pool thread's idle timeout, after the
    // opencryptoki collection finished. Keeping the library loaded is not enough (the free is in C_Finalize, not in an
    // unload). With this load the fixture's Dispose still logs out and closes its sessions, and hands the module's
    // C_Finalize to this load; at process exit opencryptoki's destructor finalizes the module and leaks the context.
    private static Pkcs11Library? s_keptInitialized;

    /// <summary>Loads <paramref name="libraryPath"/> once more for the process and never disposes that load (see
    /// <see cref="s_keptInitialized"/>). The first fixture's call keeps it; a racing one disposes its own extra load.</summary>
    private static void KeepInitialized(string libraryPath)
    {
        if (Volatile.Read(ref s_keptInitialized) is not null)
            return;
        Pkcs11Library kept = Pkcs11Library.Load(libraryPath);
        if (Interlocked.CompareExchange(ref s_keptInitialized, kept, null) is not null)
            kept.Dispose();
    }

    public OpenCryptokiBackendFixture()
    {
        string? libPath = Settings.OpenCryptokiLibraryPath;
        if (libPath is null || !File.Exists(libPath))
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = libPath;
        Library = Pkcs11Library.Load(libPath);
        try
        {
            // After the fixture's own load, which stays the one that initialized the module.
            KeepInitialized(libPath);

            Pkcs11Slot found = Library.GetSlotList().FirstOrDefault(s => s.GetTokenInfo().Label == TokenLabel)
                ?? throw new InvalidOperationException(
                    $"opencryptoki token '{TokenLabel}' did not appear in the slot list.");
            SlotId = (NativeCULong)found.SlotId.Value;
            SupportedMechanisms = new HashSet<CKM>(found.GetMechanismList());
        }
        catch
        {
            Library.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens a session, retrying a handful of times when <c>C_Login</c> fails with
    /// <see cref="CKR.CKR_GENERAL_ERROR"/>. Under CI load, opencryptoki's soft-token STDLL
    /// occasionally returns this transiently from its shared-memory session bookkeeping after
    /// hundreds of rapid login/logout cycles in the same run — a token-side flake, not something
    /// a caller did wrong, and PKCS#11 v3.2 §5.1 lists CKR_GENERAL_ERROR as a code a token may
    /// return when "some horrible, unrecoverable error has occurred" without requiring that it be
    /// permanent. SoftHSM and NSS don't exhibit this, so the retry lives here rather than in the
    /// shared <see cref="IPkcs11Backend.OpenSession"/> default.
    /// </summary>
    public Pkcs11Session OpenSession()
    {
        const int maxAttempts = 3;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                using Pkcs11Login login = this.Slot.ShareOrLogin(LoginCredential.FromPinSource(() => new SecurePin(UserPin.Span)));
                return login.OpenSession(SessionAccess.ReadWrite);
            }
            catch (Pkcs11Exception ex) when (ex.ReturnValue == CKR.CKR_GENERAL_ERROR && attempt < maxAttempts)
            {
                Thread.Sleep(TimeSpan.FromMilliseconds(200 * attempt));
            }
        }
    }

    public void Dispose()
    {
        try { Library?.Dispose(); } catch { /* best-effort */ }
    }

    /// <summary>
    /// False while <c>C_SignInit</c> with <c>CKM_AES_MAC_GENERAL</c>, <c>CKM_DES3_MAC_GENERAL</c> or
    /// <c>CKM_SHA256_HMAC_GENERAL</c> and no parameter (a NULL <c>pParameter</c>, an <c>ulParameterLen</c> of 0)
    /// answers <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> or
    /// <c>CKR_ARGUMENTS_BAD</c>. Reported upstream: opencryptoki/opencryptoki#1022.
    /// OpenCryptokiQuirkTests.MissingMacGeneralParameter_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiRefusesAMissingMacGeneralParameterAsInvalid = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> for a generic secret with a <c>CKA_VALUE_LEN</c> of
    /// CK_ULONG_MAX, or of CK_ULONG_MAX / 8 + 1, answers <c>CKR_ARGUMENTS_BAD</c>; it makes no key. PKCS#11 v3.2 §4.1,
    /// §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>.
    /// Reported upstream: opencryptoki/opencryptoki#1022. OpenCryptokiQuirkTests.HugeEcdhKeyLength_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiRefusesAHugeEcdhKeyLengthAsInvalid = false;

    /// <summary>
    /// False while <c>C_SignInit(CKM_AES_CMAC)</c> with an RSA private key answers <c>CKR_OK</c>, and the <c>C_Sign</c>
    /// after it <c>CKR_TEMPLATE_INCOMPLETE</c>. PKCS#11 v3.2 §5.1.6: <c>CKR_KEY_TYPE_INCONSISTENT</c> at the Init.
    /// Reported upstream: opencryptoki/opencryptoki#1020. OpenCryptokiQuirkTests.CmacWithAnRsaKey_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiChecksACmacKeysType = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a 16-byte AES key's blob answers <c>CKR_OK</c> with a
    /// <c>CKK_DES</c> template, and with an AES template naming <c>CKA_VALUE_LEN</c> 32, which makes a key reading
    /// CKA_VALUE_LEN 32. That key's value is 32 bytes: <c>aes_unwrap</c> (usr/lib/common/key.c) copies CKA_VALUE_LEN
    /// bytes out of the 16 it unwrapped, so the last 16 come from the heap, which the AddressSanitizer leg reports. A
    /// DES key takes 8 bytes: PKCS#11 v3.2 §5.18.4, §4.1, <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or a template code, making
    /// nothing (BL-219). Reported privately to the opencryptoki maintainers.
    /// OpenCryptokiQuirkTests.UnwrapAsAnotherShape_QuirkStillPresent fails once it is fixed; it runs only the DES row,
    /// because the AES row over-reads.
    /// </summary>
    public const bool OpenCryptokiChecksAnUnwrappedKeysShape = false;

    // === Finalize with other threads alive (BL-189) ===

    /// <summary>
    /// False while <c>C_Finalize</c> frees the <c>OSSL_LIB_CTX</c> opencryptoki made at <c>C_Initialize</c> while other
    /// threads that drew on the token's RAND still hold thread state for it: such a thread crashes when it exits
    /// (<c>rand_delete_thread_state</c>), see <see cref="s_keptInitialized"/> and BL-189. PKCS#11 v3.2 §5.4.2 lets an
    /// application call <c>C_Finalize</c> while it keeps its threads. No tripwire: the crash came on CI's full run
    /// (run 49546512046) and does not come in the out-of-process probe, nor in a C program that does the same, on the
    /// local opencryptoki 3.28 image, so a test that expects it would fail without telling anything. Lift the gate
    /// when the vendored opencryptoki stops the thread state of the other threads in <c>C_Finalize</c>.
    /// </summary>
    public const bool OpenCryptokiFinalizeLeavesOtherThreadsSafe = false;

    /// <summary>
    /// False while <c>C_DecapsulateKey(CKM_ML_KEM)</c> of an ML-KEM-768 ciphertext one byte short or long answers
    /// <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §5.18.9: <c>CKR_WRAPPED_KEY_LEN_RANGE</c>. Not yet reported upstream.
    /// OpenCryptokiQuirkTests.MlKemCiphertextLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiRefusesAWrongLengthMlKemCiphertextAsLenRange = false;

    /// <summary>
    /// False while <c>CKM_AES_CTR</c> with an <c>ulCounterBits</c> below 128 drops the rest of the counter block:
    /// <c>openssl_specific_aes_ctr</c> (<c>usr/lib/common/mech_openssl.c</c>) copies only the last
    /// <c>ulCounterBits / 8</c> bytes of <c>cb</c> into a zeroed block and runs CTR from that, so every nonce with the
    /// same counter gives the same keystream. PKCS#11 v3.2 §6.11.2: <c>cb</c> is the whole initial counter block, of
    /// which only the low <c>ulCounterBits</c> bits are incremented. Fixed upstream in opencryptoki/opencryptoki PR
    /// #995 (e987dd3aa), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// OpenCryptokiQuirkTests.NarrowCtrCounter_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiKeepsTheNonceOfANarrowCounter = false;

    /// <summary>Gate for the AES-CTR rows whose counter is narrower than the block: see <see cref="OpenCryptokiKeepsTheNonceOfANarrowCounter"/>.</summary>
    public static bool AesCtrNarrowCounterAvailable => OpenCryptokiAvailable && OpenCryptokiKeepsTheNonceOfANarrowCounter;

    /// <summary>Gate for the ciphertext rows of the malformed ML-KEM input case: see <see cref="OpenCryptokiRefusesAWrongLengthMlKemCiphertextAsLenRange"/>.</summary>
    public static bool MlKemCiphertextLengthRefusalAvailable => OpenCryptokiAvailable && OpenCryptokiRefusesAWrongLengthMlKemCiphertextAsLenRange;

    /// <summary>Gate for the finalize-with-live-threads probe: see <see cref="OpenCryptokiFinalizeLeavesOtherThreadsSafe"/>.</summary>
    public static bool FinalizeWithLiveThreadsAvailable => OpenCryptokiAvailable && OpenCryptokiFinalizeLeavesOtherThreadsSafe;

    // === Updates in one buffer ===

    /// <summary>
    /// False while a <c>CKM_AES_CBC_PAD</c> or <c>CKM_DES3_CBC_PAD</c> <c>C_EncryptUpdate</c> whose output is its input
    /// buffer, as PKCS#11 v3.2 §5.8 allows, writes a wrong ciphertext and answers <c>CKR_OK</c> once the parts are not
    /// whole blocks: the same parts through separate buffers give the right one. The unpadded modes in whole blocks are
    /// right. The data encrypted that way cannot be recovered. Reported upstream: opencryptoki/opencryptoki#1024.
    /// </summary>
    public const bool OpenCryptokiEncryptsACbcPadPartInPlace = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> of a private key with <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c>, with the template
    /// <c>{ CKA_PRIVATE = FALSE }</c>, answers <c>CKR_OK</c> and makes a public, always-authenticate copy:
    /// <c>object_copy</c> (<c>usr/lib/common/object.c</c>) validates the template attribute by
    /// attribute, and <c>priv_key_validate_attribute</c> (<c>usr/lib/common/key.c</c>) checks the pair only for a
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> entry, not for a <c>CKA_PRIVATE</c> one. The copy reads back
    /// <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c>, though <c>key_object_is_always_authenticate</c> takes a public key as not
    /// always-authenticate, so the module would not ask for a context login to use it.
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> "may only be set to CK_TRUE when CKA_PRIVATE is also CK_TRUE" (PKCS#11 v3.2 §4.10), and a
    /// copy template value "incompatible with other existing attributes of the object" fails with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>, creating nothing (§5.7.2)
    /// (ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused). Reported privately to the
    /// opencryptoki maintainers.
    /// OpenCryptokiQuirkTests.PublicAlwaysAuthenticateCopy_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool OpenCryptokiRefusesAPublicAlwaysAuthenticateCopy = false;
}

/// <summary>xUnit collection definition for the opencryptoki backend.</summary>
[CollectionDefinition("OpenCryptoki")]
public sealed class OpenCryptokiBackendCollection : ICollectionFixture<OpenCryptokiBackendFixture> { }
