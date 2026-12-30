using System.Text;
using System.Reflection;
using System.Runtime.InteropServices;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture wrapping SoftHSM2. Uses the library built from the
/// vendor/softhsmv2 submodule and placed next to the test assembly by the
/// BuildSoftHsmV2 MSBuild target; <see cref="Settings.SoftHsmLibraryPath"/>
/// may override the path for one-off local debugging. Auto-discovery of a
/// system-installed SoftHSM2 is deliberately not supported — the version that
/// ships in distro packages is unpredictable and prior bugs traced back to
/// mismatched system installs.
///
/// The config and token store are written next to the library so the
/// baked-in DEFAULT_SOFTHSM2_CONF path is satisfied without requiring the
/// SOFTHSM2_CONF environment variable.
/// </summary>
public sealed partial class SoftHsmBackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.SoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.UserPin);
    public string TokenLabel { get; } = "phase1-test-token";

    /// <summary>The set of <see cref="CKM"/> mechanisms exposed by the token (from <c>C_GetMechanismList</c>).
    /// Populated at fixture construction. Empty when SoftHSM is unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <inheritdoc/>
    // A second token the fixture initializes with Settings.ScratchSoPin, which TokenAdministrationTestCases initialize
    // afresh at will.
    public NativeCULong? ScratchSlotId { get; }

    // The label softhsm2-util gives the scratch token; the cases relabel it when they initialize it.
    private const string ScratchTokenLabel = "kl-scratch";

    /// <summary>The free slot SoftHSM2 always offers next to its initialized tokens, whose token nothing initializes but
    /// TokenAdministrationTestCases' first-C_InitToken case, once per fixture; null when SoftHSM2 is unavailable.</summary>
    public NativeCULong? FreshSlotId { get; }

    /// <summary>True when <paramref name="mechanism"/> appears in the token's mechanism list.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    // SupportsMlDsa/MlKem/SlhDsa use the default interface member (advertised mechanism list):
    // WITH_ML_DSA/WITH_ML_KEM gate the mechanism's entry into SoftHSM's own supportedMechanisms
    // set (vendor/softhsmv2/src/lib/SoftHSM.cpp), which is the same C_GetMechanismList this
    // fixture already reads into SupportedMechanisms — no separate build marker needed.

    /// <inheritdoc/>
    // SoftHSM 2.7 returns CKR_ENCRYPTED_DATA_INVALID for an AEAD tag-verification failure; pin it so
    // the authenticity tests assert the exact code. SoftHSM 2.5 (the v2.40 leg) instead returns
    // CKR_GENERAL_ERROR, which the AEAD adapters deliberately do not map, so there the tests prove the
    // forgery is still rejected, as a Pkcs11Exception carrying that code.
    public CKR? AeadAuthFailureCode(CKM mechanism) =>
        IsV240Leg ? CKR.CKR_GENERAL_ERROR : CKR.CKR_ENCRYPTED_DATA_INVALID;

    /// <inheritdoc/>
    // SoftHSM decodes an Edwards CKA_EC_POINT with DERUTIL::octet2Raw (OSSLEDPublicKey::createOSSLKey),
    // so a raw point is stored but every use of the key fails; it also writes the DER form on keygen.
    // Asked upstream to accept the raw form too: https://github.com/softhsm/SoftHSMv2/issues/909.
    public bool EcxPointIsDerEncoded => true;

    /// <summary>True on the dedicated SoftHSM 2.5 leg (see <c>SoftHsmV240ComplianceTests</c>), which
    /// loads a v2.40-only module whose exact error codes differ from the modern build's.</summary>
    internal static bool IsV240Leg =>
        string.Equals(Environment.GetEnvironmentVariable("PKCS11_TEST_EXPECT_SOFTHSM_V240"), "1", StringComparison.Ordinal);

    // === SoftHSM 2.7 capability gates ======================================
    // These are static so they can be passed to [Fact(SkipUnless = nameof(...))],
    // which is evaluated before any fixture instance exists. They encode the
    // capability gaps of the SoftHSM build we ship in vendor/softhsmv2 — when
    // we move to a newer SoftHSM or a real HSM, flip the relevant flag. The SoftHSM 2.5 leg runs
    // the same classes (IsV240Leg), so a gap the vendored build closed stays closed only there.
    //
    // AES-CCM and the SP800-108 counter KDF are not implemented by SoftHSM. ChaCha20-Poly1305 (upstream
    // #899) and SLH-DSA (#862, when built against OpenSSL 3.5+) are, since 3b019dd.

    /// <summary>
    /// What the library detects and learns about the vendored SoftHSM, declared as a <see cref="Pkcs11ModuleBehavior"/>:
    /// <c>ModuleBehaviorTests_SoftHsm</c> makes the calls that resolve each fact and fails when
    /// <see cref="Pkcs11Library.EffectiveModuleBehavior"/> differs, so a vendor fix trips it; the declaration also
    /// renders SoftHSM's row of <c>docs/guide/module-behavior.md</c>. <see langword="null"/> marks a fact the module
    /// leaves unresolved.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <see cref="Pkcs11ModuleBehavior.ChaCha20Poly1305NonceLengthInBits"/>: <c>C_EncryptInit</c> and
    /// <c>C_DecryptInit(CKM_CHACHA20_POLY1305)</c> read <c>CK_SALSA20_CHACHA20_POLY1305_PARAMS.ulNonceLen</c> in bits
    /// (64 or 96, <c>SymEncryptInit</c> in <c>src/lib/SoftHSM.cpp</c>, whose header names the field <c>nonce_bits</c>)
    /// and refuse a length in bytes with <c>CKR_MECHANISM_PARAM_INVALID</c>. The v3.2 text has bits ("the length of the
    /// nonce in bits"); NSS, Kryoptic and FreeHSM take bytes. <c>ChaCha20Poly1305Pkcs11</c> tries bytes first and, on
    /// that refusal from the Init, bits, and remembers the form per library, so the adapter works here either way. A
    /// caller building <c>CkmSalsa20ChaCha20Poly1305Params</c> itself chooses with <c>nonceLengthInBits</c>, as
    /// KnownAnswerTests_SoftHsm does from this declaration.
    /// </para>
    /// <para>
    /// <see cref="Pkcs11ModuleBehavior.DecryptWantsInputSizedOutput"/>: SoftHSM's AEAD <c>C_Decrypt</c> answers
    /// <c>CKR_BUFFER_TOO_SMALL</c> for a buffer that holds the plaintext but not the ciphertext and tag.
    /// </para>
    /// </remarks>
    public static Pkcs11ModuleBehavior DeclaredModuleBehavior { get; } = new()
    {
        GcmSendsIvBits = true,
        ChaCha20Poly1305NonceLengthInBits = true,
        MlKemDecapsulateTemplateIncludesValueLen = true,
        DecryptWantsInputSizedOutput = true,
    };

    /// <summary>What the library resolves on the SoftHSM 2.5 leg, a v2.40 module (see <see cref="DeclaredModuleBehavior"/>).</summary>
    public static Pkcs11ModuleBehavior DeclaredModuleBehaviorOnV240Leg { get; } = new()
    {
        GcmSendsIvBits = false,
        DecryptWantsInputSizedOutput = true,
    };

    /// <summary>
    /// The declaration for the build this run loads: the SoftHSM 2.5 leg's, or else the vendored build's, less the ML-KEM
    /// fact on Windows, whose CMake build of SoftHSM2 leaves ML-KEM out (see <c>ExpectedMechanisms.SoftHsm</c>), so
    /// nothing there resolves it.
    /// </summary>
    public static Pkcs11ModuleBehavior ExpectedModuleBehavior =>
        IsV240Leg ? DeclaredModuleBehaviorOnV240Leg
        : OperatingSystem.IsWindows() ? DeclaredModuleBehavior with { MlKemDecapsulateTemplateIncludesValueLen = null }
        : DeclaredModuleBehavior;

    /// <summary>True if the token accepts SHA-256 (and modern hashes) as the OAEP <c>hashAlg</c>.
    /// Older SoftHSM hardcoded <c>hashAlg == CKM_SHA_1</c> in <c>SoftHSM.cpp:MechParamCheckRSAPKCSOAEP</c>;
    /// upstream #833 (vendored commit de25233) added configurable OAEP parameters, lifting that limit.</summary>
    public static bool SoftHsmSupportsOaepSha256 => true;

    /// <summary>The guarded-input probes (GuardedInputTestCases) the SoftHSM 2.5 leg cannot take; none for the vendored
    /// build. The probes give RSA-OAEP SHA-256 parameters, and SoftHSM 2.5 takes only SHA-1 as the OAEP <c>hashAlg</c>
    /// (see <see cref="SoftHsmSupportsOaepSha256"/>): <c>C_DecryptInit</c> and <c>C_UnwrapKey</c> answer
    /// <c>CKR_ARGUMENTS_BAD</c> before reading anything the probe guards.</summary>
    internal static IReadOnlyCollection<string> GuardedInputsItCannotTake => IsV240Leg
        ? ["C_Decrypt/CKM_RSA_PKCS_OAEP/full", "C_Decrypt/CKM_RSA_PKCS_OAEP/short",
           "C_UnwrapKey/CKM_RSA_PKCS_OAEP/full", "C_UnwrapKey/CKM_RSA_PKCS_OAEP/short"]
        : [];

    /// <summary>True if the token accepts an ECDH1 KDF other than <c>CKD_NULL</c>.
    /// SoftHSM 2.7 hardcodes <c>kdf == CKD_NULL</c>; see <c>SoftHSM.cpp:deriveECDH</c>.</summary>
    public static bool SoftHsmSupportsEcdh1WithKdf => false;

    // Parent directory that SoftHSM2 creates UUID token subdirs inside.
    private readonly string _tokenStoreDir;
    private readonly string _configPath;

    /// <summary>
    /// What a child process needs to load this fixture's tokens: <c>SOFTHSM2_CONF</c> names this fixture's
    /// configuration, which the process-wide value may not, as <see cref="SoftHsmGateBackendFixture"/> sets it too.
    /// </summary>
    internal IReadOnlyDictionary<string, string> ChildEnvironment => new Dictionary<string, string> { ["SOFTHSM2_CONF"] = _configPath };
    private readonly string _utilPath;

    public static bool SoftHsmAvailable =>
        (Settings.SoftHsmLibraryPath is { } p && File.Exists(p)) ||
        BuiltLibraryPath() is not null;

    /// <summary>
    /// False while <c>C_GenerateKey</c> and <c>C_GenerateKeyPair</c> answer a template whose <c>CKA_CLASS</c> the
    /// mechanism does not make (<c>CKO_DATA</c> from <c>CKM_AES_KEY_GEN</c>, <c>CKO_PRIVATE_KEY</c> in the public
    /// template of <c>CKM_EC_KEY_PAIR_GEN</c>) with <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, where PKCS#11 v3.2 §5.18.1
    /// and §5.18.2 answer <c>CKR_TEMPLATE_INCONSISTENT</c>. Nothing is created.
    /// </summary>
    public const bool SoftHsmReportsAContradictoryClassAsInconsistent = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a blob that fails RFC 3394's integrity check answers
    /// <c>CKR_GENERAL_ERROR</c>: <c>UnwrapKeySym</c> in <c>src/lib/SoftHSM.cpp</c> reports any failed decryption so.
    /// PKCS#11 v3.2 §5.1.6 and §5.18.4: <c>CKR_WRAPPED_KEY_INVALID</c>. A blob of the wrong length is refused with
    /// <c>CKR_WRAPPED_KEY_LEN_RANGE</c>, as it should be.
    /// </summary>
    public const bool SoftHsmReportsATamperedKeyWrapBlobAsInvalid = false;

    /// <summary>
    /// False while <c>C_UnwrapKey</c> makes a <c>CKK_AES</c> key of any length the unwrapped value has: it checks the
    /// length of a ChaCha20 key only (<c>C_UnwrapKey</c> in <c>src/lib/SoftHSM.cpp</c>), so a <c>CKM_RSA_PKCS</c> block
    /// around a 15-byte value becomes a 15-byte AES key. PKCS#11 v3.2 §6.7.1: an AES key is 16, 24 or 32 bytes, and
    /// §5.18.4 refuses a wrapped key whose value does not fit the template with <c>CKR_WRAPPED_KEY_INVALID</c>.
    /// SoftHSM2 rejects a bad block implicitly (OpenSSL), so it makes a key of some length for it too and tells no
    /// fault from another. Not yet reported upstream. SoftHsmQuirkTests.UnwrappedAesKeyLength_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool SoftHsmChecksAnUnwrappedAesKeyLength = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_RSA_PKCS_OAEP)</c> of a blob that is not the modulus's length answers
    /// <c>CKR_GENERAL_ERROR</c>: <c>UnwrapKeyAsym</c> in <c>src/lib/SoftHSM.cpp</c> does not check the length and
    /// reports the failed decryption so. PKCS#11 v3.2 §5.1.6 and §5.18.4: <c>CKR_WRAPPED_KEY_LEN_RANGE</c>.
    /// </summary>
    public const bool SoftHsmRefusesAnOaepBlobByItsLength = false;

    /// <summary>Gate for the RSA-OAEP wrapped-key length case: see <see cref="SoftHsmRefusesAnOaepBlobByItsLength"/>.</summary>
    public static bool OaepBlobLengthRefusalAvailable => SoftHsmAvailable && SoftHsmRefusesAnOaepBlobByItsLength;

    /// <summary>
    /// Gate for the parallel close-while-searching case, which does not run on the SoftHSM 2.5 leg. Freeing one
    /// session's objects (its <c>C_CloseSession</c>) while another session read them was a use-after-free in SoftHSM2
    /// (<see href="https://github.com/softhsm/SoftHSMv2/issues/924"/>): a read answered
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c> (linux x64) or the test host crashed (macOS, ubuntu-arm, Windows). Fixed by
    /// upstream #933, which holds a reference to the object for the call.
    /// </summary>
    public static bool SessionCloseRaceAvailable => SoftHsmAvailable && !IsV240Leg;

    /// <summary>
    /// Gate for the over-long raw RSA sign and verify cases, which do not run on the SoftHSM 2.5 leg. Until upstream
    /// #926, <c>C_Sign</c> and <c>C_Verify(CKM_RSA_X_509)</c> with more data than the modulus has bytes ended the
    /// process: <c>AsymSign</c> and <c>AsymVerify</c> in <c>src/lib/SoftHSM.cpp</c> zero-padded the data with
    /// <c>wipe(size - ulDataLen)</c>, which wrapped around. They answer <c>CKR_DATA_LEN_RANGE</c> now (PKCS#11 v3.2
    /// §6.1.12, Table 45: at most k bytes).
    /// </summary>
    public static bool OverlongRawRsaDataAvailable => SoftHsmAvailable && !IsV240Leg;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_AES_ECB_ENCRYPT_DATA)</c> and <c>C_DeriveKey(CKM_AES_CBC_ENCRYPT_DATA)</c> of a 32-byte
    /// AES key from 16 bytes of data answer <c>CKR_FUNCTION_FAILED</c>, and make no key. PKCS#11 v3.2, "Key derivation by data encryption": "If the data is too short to make the requested key then the
    /// mechanism returns CKR_DATA_LEN_RANGE".
    /// </summary>
    public const bool SoftHsmRefusesShortEncryptDataAsDataLenRange = false;

    /// <summary>Gate for the short encrypt-data derivation case: see <see cref="SoftHsmRefusesShortEncryptDataAsDataLenRange"/>.</summary>
    public static bool ShortEncryptDataRefusalAvailable => SoftHsmAvailable && SoftHsmRefusesShortEncryptDataAsDataLenRange;

    /// <summary>
    /// False while <c>C_Sign(CKM_DSA)</c> signs a digest of a length PKCS#11 v3.2 does not give the mechanism's input (33
    /// bytes, under a 2048/256 key) with <c>CKR_OK</c>, and its signature verifies over the digest's first 32 bytes: the
    /// digest is cut to the subprime's length. PKCS#11 v3.2, "DSA without hashing" (Table "DSA: Key And Data
    /// Length"): 20, 28, 32, 48 or 64 bytes; §5.1.6: <c>CKR_DATA_LEN_RANGE</c>. Not yet reported upstream.
    /// </summary>
    public const bool SoftHsmHoldsDsaToItsDigestLengths = false;

    /// <summary>Gate for the CKM_DSA digest length case: see <see cref="SoftHsmHoldsDsaToItsDigestLengths"/>.</summary>
    public static bool DsaDigestLengthAvailable => SoftHsmAvailable && SoftHsmHoldsDsaToItsDigestLengths;

    /// <summary>
    /// Gate for the private-key <c>C_DigestKey</c> case, which does not run on the SoftHSM 2.5 leg. Until upstream #920,
    /// <c>C_DigestKey</c> digested the <c>CKA_VALUE</c> of any object that had one, a sensitive EC private key's
    /// scalar included; it answers <c>CKR_KEY_INDIGESTIBLE</c> for a key that is not a secret key now (PKCS#11 v3.2
    /// §5.12.4, §5.1.6).
    /// </summary>
    public static bool PrivateKeyDigestRefusalAvailable => SoftHsmAvailable && !IsV240Leg;

    /// <summary>
    /// False while <c>C_EncryptInit</c> or <c>C_DecryptInit(CKM_AES_GCM)</c> refuses <c>ulTagBits</c> 136 with
    /// <c>CKR_ARGUMENTS_BAD</c> (<c>SymEncryptInit</c> and <c>SymDecryptInit</c> in <c>src/lib/SoftHSM.cpp</c>).
    /// PKCS#11 v3.2 §6.13.7: a tag of 0 to 128 bits; §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Upstream #918 refuses
    /// an IV of length 0, a NULL <c>pIv</c> and a NULL <c>pAAD</c> behind a non-zero <c>ulAADLen</c> with
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>; before it, the NULL pointers ended the process and the empty IV was taken.
    /// </summary>
    public const bool SoftHsmRefusesAnOutOfRangeGcmTagLengthAsInvalid = false;

    /// <summary>
    /// False while <c>C_SignInit</c> and <c>C_VerifyInit(CKM_SHA256_RSA_PKCS_PSS)</c> refuse a <c>hashAlg</c> other than
    /// <c>CKM_SHA256</c> with <c>CKR_ARGUMENTS_BAD</c> (the parameter check in <c>src/lib/SoftHSM.cpp</c>) and an
    /// <c>sLen</c> too long for the key with <c>CKR_MECHANISM_INVALID</c> (the crypto layer's <c>signInit</c> refuses it,
    /// <c>src/lib/crypto/OSSLRSA.cpp</c>). PKCS#11 v3.2 §6.1.9, §6.1.15 and §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>.
    /// </summary>
    public const bool SoftHsmRefusesAnOutOfRangePssParameterAsInvalid = false;

    /// <summary>Gate for the out-of-range PSS parameter case: see <see cref="SoftHsmRefusesAnOutOfRangePssParameterAsInvalid"/>.</summary>
    public static bool PssParameterRefusalAvailable => SoftHsmAvailable && SoftHsmRefusesAnOutOfRangePssParameterAsInvalid;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> with a peer value that is no point on the curve (1 KiB, or a DER
    /// OCTET STRING whose length byte promises more bytes than follow) answers <c>CKR_GENERAL_ERROR</c>
    /// (<c>deriveECDH</c> in <c>src/lib/SoftHSM.cpp</c> passes the bytes to the crypto layer unchecked). PKCS#11 v3.2
    /// §6.3.16 and §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>.
    /// </summary>
    public const bool SoftHsmRefusesAMalformedEcdhPeerAsInvalid = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_DH_PKCS_DERIVE)</c> answers <c>CKR_GENERAL_ERROR</c> for a peer value of 0, 1, p
    /// − 1, p or p + 1 on the RFC 3526 2048-bit group; an empty one is refused as it should be. Each is refused and
    /// makes no key. PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>, or <c>CKR_PUBLIC_KEY_INVALID</c> for the
    /// other party's public key. SoftHsmQuirkTests.DhPeerOutOfRange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmRefusesAnOutOfRangeDhPeerAsInvalid = false;

    /// <summary>The code an out-of-range DH peer answers while <see cref="SoftHsmRefusesAnOutOfRangeDhPeerAsInvalid"/> is false, or null for the spec's.</summary>
    public static CKR? DhPeerAnswer(string peer) => SoftHsmRefusesAnOutOfRangeDhPeerAsInvalid || peer == "empty" ? null : CKR.CKR_GENERAL_ERROR;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> on P-256 for a generic secret with <c>CKA_VALUE_LEN</c> 33, one
    /// byte more than the secret, answers <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §6.3.17 (the mechanism only
    /// truncates), §4.1 and §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or
    /// <c>CKR_KEY_SIZE_RANGE</c>.
    /// </summary>
    public const bool SoftHsmRefusesAnEcdhValueLenAboveTheSecret = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> with a <c>CKA_EC_PARAMS</c> OID that names no curve (the
    /// P-256 OID with an arc added or its last arc dropped) answers <c>CKR_GENERAL_ERROR</c>. PKCS#11 v3.2 §5.1.6:
    /// <c>CKR_CURVE_NOT_SUPPORTED</c> or <c>CKR_DOMAIN_PARAMS_INVALID</c> (or <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, §4.1).
    /// </summary>
    public const bool SoftHsmRefusesAnOidThatIsNoCurveAsNotSupported = false;

    /// <summary>
    /// False while <c>C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN)</c> makes a key one byte longer than the
    /// <c>ulMaxKeySize</c> it reports (0x8000000 bits, so 16 MiB + 1 bytes). PKCS#11 v3.2 §6.8.3: the range is in bits;
    /// a length past it is <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or
    /// <c>CKR_KEY_SIZE_RANGE</c>. 2^32 + 16 bytes is refused.
    /// </summary>
    public const bool SoftHsmBoundsAGenericSecretByItsMaximum = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> answers <c>CKR_GENERAL_ERROR</c> for a
    /// <c>CKA_MODULUS_BITS</c> of 2^32 + 2048 and for a <c>CKA_PUBLIC_EXPONENT</c> of 2^64 + 65537. PKCS#11 v3.2 §6.1.4:
    /// an exponent the implementation cannot use is <c>CKR_TEMPLATE_INCONSISTENT</c>; a size past ulMaxKeySize is
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c> (§4.1, §5.1.6).
    /// ulMaxKeySize + 8 and the exponent 65539 pass.
    /// </summary>
    public const bool SoftHsmRefusesAnRsaKeyGenAttributeAsInvalid = false;

    /// <summary>
    /// False while a destroyed key's handle as C_DeriveKey's base key (CKM_CONCATENATE_BASE_AND_DATA) answers
    /// <c>CKR_OBJECT_HANDLE_INVALID</c>. PKCS#11 v3.2 §5.1.6 gives <c>CKR_KEY_HANDLE_INVALID</c>; C_WrapKey's and
    /// C_UnwrapKey's roles get their own codes. Nothing is made either way, and the library raises
    /// <c>Pkcs11ObjectException</c> for both. SoftHsmQuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmNamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="SoftHsmNamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => SoftHsmNamesADestroyedKeysRole ? null : role switch
    {
        "C_DeriveKey base key" => CKR.CKR_OBJECT_HANDLE_INVALID,
        _ => null,
    };

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an EC or Ed25519 public key without checking it: an unknown, truncated or
    /// badly encoded <c>CKA_EC_PARAMS</c> OID, and a <c>CKA_EC_POINT</c> off the curve, one byte short, the point at
    /// infinity, or an OCTET STRING whose length lies, are all taken (<c>P11Attributes.cpp</c> stores the bytes; nothing
    /// decodes them until the key is used). PKCS#11 v3.2 §4.1.1 and §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c> or
    /// <c>CKR_CURVE_NOT_SUPPORTED</c>. The key is refused at first use. ObjectConformanceTests_SoftHsm
    /// .MalformedEcPublicKey_IsRefused fails once it is fixed.
    /// </summary>
    public const bool SoftHsmValidatesAnImportedEcPublicKey = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> of an ML-KEM or ML-DSA private key with a <c>CKA_VALUE</c> takes any
    /// <c>CKA_SEED</c> beside it: one byte short or long, or the seed of another key. FIPS 203 §7.1 and FIPS 204 §6.1 fix
    /// the seed's length (64 and 32 bytes) and the key it expands to; PKCS#11 v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>
    /// or <c>CKR_TEMPLATE_INCONSISTENT</c>. The key acts as its CKA_VALUE. SoftHSM makes no key from a seed alone
    /// (<c>CKR_TEMPLATE_INCOMPLETE</c>). PqcImportTests_SoftHsm.PqcPrivateKey_BadSeed_IsRefused fails once it is fixed.
    /// </summary>
    public const bool SoftHsmChecksTheSeedOfAnImportedPqcKey = false;

    /// <summary>
    /// False while an ML-KEM private key made by <c>C_CreateObject</c> from its <c>CKA_VALUE</c> alone (the FIPS 203
    /// decapsulation key, as ACVP publishes it) answers <c>C_DecapsulateKey</c> with <c>CKR_GENERAL_ERROR</c>, for a
    /// valid ciphertext as for a modified one; the same key made with its <c>CKA_SEED</c> beside it decapsulates.
    /// PKCS#11 v3.2 §6.68.4 makes the seed optional. Found when RequireMlKemParameterSet learned that SoftHSM reports the
    /// decapsulation key's size range, which had skipped every SoftHSM ML-KEM case. SoftHsmQuirkTests
    /// .MlKemValueImport_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmDecapsulatesWithAKeyImportedFromItsValue = false;

    /// <summary>Gate for the ACVP ML-KEM decapsulation cases: see <see cref="SoftHsmDecapsulatesWithAKeyImportedFromItsValue"/>.</summary>
    public static bool MlKemValueImportAvailable => SoftHsmAvailable && SoftHsmDecapsulatesWithAKeyImportedFromItsValue;

    /// <summary>Gate for the Ed25519ctx and Ed25519ph cases, which do not run on the SoftHSM 2.5 leg (it has no
    /// <c>CKM_EDDSA</c>). Until upstream #892, <c>CKM_EDDSA</c> ignored its <c>CK_EDDSA_PARAMS</c> and signed every
    /// variant as plain Ed25519 or Ed448 (SoftHSM issue #619).</summary>
    public static bool EdDsaParamsAvailable => SoftHsmAvailable && !IsV240Leg;

    /// <summary>
    /// True where a template the token refuses leaves the object it started behind, so a search by its label finds it:
    /// SoftHSM 2.5 (and SoftHSM2 before 3b019dd) for the ObjectConformanceTestCases refusals, with the right code.
    /// </summary>
    internal static bool LeavesARefusedObjectBehind => IsV240Leg;

    public SoftHsmBackendFixture()
    {
        string? libPath = Settings.SoftHsmLibraryPath ?? BuiltLibraryPath();

        if (libPath is null)
        {
            LibraryPath = string.Empty;
            _tokenStoreDir = _configPath = _utilPath = string.Empty;
            return;
        }

        LibraryPath = libPath;
        _utilPath = ResolveUtil(libPath);

        // Write config next to the library so the baked-in DEFAULT_SOFTHSM2_CONF is satisfied.
        string nativeDir = Path.GetDirectoryName(libPath)!;
        _configPath = Path.Join(nativeDir, "softhsm2.conf");

        // On Windows, every token-object path SoftHSM2 creates here
        // (<nativeDir>\tokens\<token-uuid>\<object-uuid>.object) lands at 278 characters --
        // 18 over the classic Win32 MAX_PATH (260) -- because of how deep GitHub Actions'
        // checkout ("D:\a\<repo>\<repo>\...") plus this project's own build output path nest.
        // The vendored SoftHSM2 Windows build opens object files via narrow, non-long-path-aware
        // fopen()/CreateFileA, so every C_CreateObject/C_GenerateKey* for a CKA_TOKEN object
        // fails with ERROR_PATH_NOT_FOUND ("No such file or directory" -> CKR_GENERAL_ERROR),
        // confirmed via SoftHSM's own DEBUG log: 100% of "Created new object" attempts were
        // immediately followed by that exact failure, with zero exceptions. Session objects
        // (no on-disk file) are unaffected, which is why some tests still passed. Rooting the
        // token store at a short, OS-temp-based path instead keeps every object path comfortably
        // under 260 chars regardless of how deep the repo checkout is.
        _tokenStoreDir = OperatingSystem.IsWindows()
            ? Path.Join(Path.GetTempPath(), "sthsm-" + Guid.NewGuid().ToString("N")[..8])
            : Path.Join(nativeDir, "tokens");

        // Start from an empty store. Dispose deletes it, but a run killed mid-way (a test timeout, Ctrl+C)
        // leaves what it had: a token whose directory was created but never initialized cannot be read
        // by softhsm2-util, so neither --delete-token nor --init-token gets past it, and every later run
        // fails here.
        if (Directory.Exists(_tokenStoreDir))
            Directory.Delete(_tokenStoreDir, recursive: true);
        Directory.CreateDirectory(_tokenStoreDir);

        File.WriteAllText(_configPath,
            $"directories.tokendir = {_tokenStoreDir}\n" +
            "objectstore.backend = file\n" +
            "log.level = ERROR\n");

        RunUtil(["--init-token", "--free", "--label", TokenLabel, "--so-pin", Settings.SoPin, "--pin", Settings.UserPin]);
        RunUtil(["--init-token", "--free", "--label", ScratchTokenLabel, "--so-pin", Settings.ScratchSoPin, "--pin", Settings.UserPin]);

        // libsofthsm2.so reads SOFTHSM2_CONF via getenv() at C_Initialize time.
        // .NET's Environment.SetEnvironmentVariable updates a CLR-internal table on
        // Linux/macOS — it does NOT propagate to libc's getenv(), so we have to
        // call setenv() directly. SetEnvironmentVariable is kept so anything else
        // managed (e.g. softhsm2-util spawned later) sees the same value.
        Environment.SetEnvironmentVariable("SOFTHSM2_CONF", _configPath);
        SetNativeEnv("SOFTHSM2_CONF", _configPath);

        Library = Pkcs11Library.Load(LibraryPath);
        try
        {
            var slots = Library.GetSlotList();
            Pkcs11Slot? found = slots.FirstOrDefault(s => s.GetTokenInfo().Label == TokenLabel)
                ?? throw new InvalidOperationException($"SoftHSM2 token '{TokenLabel}' did not appear in slot list.");
            SlotId = (NativeCULong)found.SlotId.Value;
            SupportedMechanisms = new HashSet<CKM>(found.GetMechanismList());
            ScratchSlotId = slots.Where(s => s.GetTokenInfo().Label == ScratchTokenLabel)
                .Select(s => (NativeCULong?)(NativeCULong)s.SlotId.Value).FirstOrDefault();
            FreshSlotId = Library.GetSlotList(tokenPresent: false)
                .Where(s => !s.GetTokenInfo().TokenFlags.TokenInitialized)
                .Select(s => (NativeCULong?)(NativeCULong)s.SlotId.Value).FirstOrDefault();
        }
        catch
        {
            Library.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        try { Library?.Dispose(); } catch { }
        DeleteTokenBestEffort();
        try { if (Directory.Exists(_tokenStoreDir)) Directory.Delete(_tokenStoreDir, recursive: true); } catch { }
    }

    // -----------------------------------------------------------------------
    // Path resolution
    // -----------------------------------------------------------------------

    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        // macOS uses `.so` too: libsofthsm2 is a libtool `-module` bundle (.so), not a .dylib.
        string ext = OperatingSystem.IsWindows() ? "dll" : "so";
        string candidate = Path.Join(asmDir, "runtimes", GetRid(), "native", $"libsofthsm2.{ext}");
        return File.Exists(candidate) ? candidate : null;
    }

    internal static string ResolveUtil(string libPath)
    {
        string utilName = OperatingSystem.IsWindows() ? "softhsm2-util.exe" : "softhsm2-util";
        string builtUtil = Path.Join(Path.GetDirectoryName(libPath), utilName);
        if (!File.Exists(builtUtil))
            throw new FileNotFoundException(
                $"{utilName} not found next to the built libsofthsm2 at '{builtUtil}'. " +
                "The BuildSoftHsmV2 MSBuild target should place both side-by-side; " +
                "auto-discovery of a system install is deliberately not supported.", builtUtil);
        return builtUtil;
    }

    internal static string GetRid()
    {
        // The native library must match the *process* architecture (the testhost), not the OS:
        // the win-x86 leg runs a 32-bit testhost under WOW64 on a 64-bit OS, so OSArchitecture would
        // wrongly resolve win-x64 and miss the win-x86 library the build placed.
        var arch = RuntimeInformation.ProcessArchitecture;
        if (OperatingSystem.IsLinux())
            return arch == Architecture.Arm64 ? "linux-arm64" : "linux-x64";
        if (OperatingSystem.IsMacOS())
            return arch == Architecture.Arm64 ? "osx-arm64" : "osx-x64";
        if (OperatingSystem.IsWindows())
            return arch switch
            {
                Architecture.Arm64 => "win-arm64",
                Architecture.X86 => "win-x86",
                _ => "win-x64",
            };
        return "linux-x64";
    }

    // -----------------------------------------------------------------------
    // libc setenv shim — Environment.SetEnvironmentVariable does not propagate
    // to native getenv() on Linux/macOS.
    // -----------------------------------------------------------------------

    [LibraryImport("libc", EntryPoint = "setenv", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LinuxSetEnv(string name, string value, int overwrite);

    [LibraryImport("libSystem.dylib", EntryPoint = "setenv", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int MacSetEnv(string name, string value, int overwrite);

    [LibraryImport("libc", EntryPoint = "unsetenv", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LinuxUnsetEnv(string name);

    [LibraryImport("libSystem.dylib", EntryPoint = "unsetenv", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int MacUnsetEnv(string name);

    /// <summary>Sets <paramref name="name"/> for native code, or removes it when <paramref name="value"/> is null.</summary>
    internal static void SetOrUnsetNativeEnv(string name, string? value)
    {
        if (value is not null)
        {
            SetNativeEnv(name, value);
            return;
        }
        if (OperatingSystem.IsWindows()) return;
        int rc = OperatingSystem.IsMacOS() ? MacUnsetEnv(name) : LinuxUnsetEnv(name);
        if (rc != 0)
            throw new InvalidOperationException($"unsetenv({name}) failed with errno {Marshal.GetLastPInvokeError()}.");
    }

    internal static void SetNativeEnv(string name, string value)
    {
        if (OperatingSystem.IsWindows()) return; // SetEnvironmentVariable already propagates here.
        int rc = OperatingSystem.IsMacOS() ? MacSetEnv(name, value, 1) : LinuxSetEnv(name, value, 1);
        if (rc != 0)
            throw new InvalidOperationException($"setenv({name}) failed with errno {Marshal.GetLastPInvokeError()}.");
    }

    // -----------------------------------------------------------------------
    // softhsm2-util runner
    // -----------------------------------------------------------------------
    // Best effort: the token directory is deleted next anyway, so a utility that cannot start only costs that
    // step. Say why on stderr instead of dropping it.
    private void DeleteTokenBestEffort()
    {
        try
        {
            RunUtil(["--delete-token", "--token", TokenLabel, "--force"], ignoreFailure: true);
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine($"softhsm2-util --delete-token did not run: {ex.Message}");
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            Console.Error.WriteLine($"softhsm2-util --delete-token did not start: {ex.Message}");
        }
    }

    private void RunUtil(IReadOnlyList<string> args, bool ignoreFailure = false)
    {
        // Through ChildProcess, so softhsm2-util inherits no handle of this process: on Windows it would otherwise hold
        // whatever token object file a SoftHSM instance here had open, and that object's C_DestroyObject would fail.
        ChildProcessResult result = ChildProcess.Run(_utilPath, [.. args, "--module", LibraryPath],
            new Dictionary<string, string> { ["SOFTHSM2_CONF"] = _configPath }, ReadOnlyMemory<byte>.Empty,
            TimeSpan.FromMinutes(2));
        if (!ignoreFailure && (result.TimedOut || result.ExitCode != 0))
        {
            string end = result.TimedOut ? "timed out" : $"exit {result.ExitCode}";
            throw new InvalidOperationException($"softhsm2-util failed ({end}): {result.Output}");
        }
    }

    /// <summary>
    /// False while <c>C_DeriveKey</c> with <c>CKM_ECDH1_DERIVE</c> or <c>CKM_CONCATENATE_BASE_AND_DATA</c> for a
    /// generic secret with a <c>CKA_VALUE_LEN</c> of CK_ULONG_MAX, or of CK_ULONG_MAX / 8 + 1, answers
    /// <c>CKR_FUNCTION_FAILED</c>; it makes no key. PKCS#11 v3.2 §4.1, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>,
    /// <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>.
    /// SoftHsmQuirkTests.HugeDerivedKeyLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmRefusesAHugeDerivedKeyLengthAsInvalid = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a 16-byte AES key's blob with a <c>CKK_DES3</c> or
    /// <c>CKK_DES</c> template answers <c>CKR_OK</c> and makes a DES key of those 16 bytes. A DES3 key takes 24
    /// bytes and a DES key 8: <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or a template code (PKCS#11 v3.2 §5.18.4, §4.1),
    /// making nothing. The same bytes end up under another primitive (Tookan §3.2; BL-219).
    /// SoftHsmQuirkTests.UnwrapAsAnotherShape_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmChecksAnUnwrappedKeysShape = false;

    /// <summary>
    /// False while <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> and <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> take a
    /// 4-byte <c>CKA_TOKEN</c>, a CK_BBOOL of one byte, and make the key. PKCS#11 v3.2 §4.1.1 point 2:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. SoftHsmQuirkTests.OverlongKeyGenBool_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmRefusesAnOverlongKeyGenBool = false;

    // === C_*Init with a NULL mechanism (BL-225) ===

    /// <summary>
    /// False while SoftHSM2, bound through its v3.x interface, answers a C_*Init with a NULL mechanism, which PKCS#11
    /// v3.0 and later define as ending the active operation of that kind, with CKR_ARGUMENTS_BAD, and leaves the operation
    /// active. Pinned by <c>SoftHsmQuirkTests.NullMechanismInit_QuirkStillPresent</c>.
    /// </summary>
    public const bool SoftHsmEndsAnOperationOnANullMechanism = false;

    /// <summary>Gate for <c>OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation</c>: see
    /// <see cref="SoftHsmEndsAnOperationOnANullMechanism"/>.</summary>
    public static bool NullMechanismInitAvailable => SoftHsmAvailable && SoftHsmEndsAnOperationOnANullMechanism;

    // === A search by a nested template, and another process ===

    /// <summary>
    /// False while a search by <c>CKA_WRAP_TEMPLATE</c> or <c>CKA_UNWRAP_TEMPLATE</c> finds nothing, the key that holds
    /// that template included: the matching in <c>SoftHSM::C_FindObjectsInit</c> (<c>src/lib/SoftHSM.cpp</c>) compares
    /// boolean, <c>CK_ULONG</c> and byte-string attributes, and an attribute map ends the match. PKCS#11 v3.2 §5.7.8:
    /// an object matches when it has every attribute of the template with the value given.
    /// </summary>
    public const bool SoftHsmFindsAKeyByANestedTemplate = false;

    /// <summary>
    /// False while this process still logs in with the user PIN another process has changed, and is refused the new
    /// one: <c>Token::loginUser</c> (<c>src/lib/slot_mgr/Token.cpp</c>) checks the PIN against the key blob its
    /// <c>SecureDataManager</c> read when the token was loaded. PKCS#11 v3.2 §5.6.3: the PIN is the token's.
    /// </summary>
    public const bool SoftHsmLogsInWithAPinAnotherProcessSet = false;

    /// <summary>Gate for the nested template search case: see <see cref="SoftHsmFindsAKeyByANestedTemplate"/>.</summary>
    public static bool NestedTemplateSearchAvailable => SoftHsmAvailable && SoftHsmFindsAKeyByANestedTemplate;

    /// <summary>Gate for the PIN another process changes: see <see cref="SoftHsmLogsInWithAPinAnotherProcessSet"/>.</summary>
    public static bool PinSetByAnotherProcessAvailable => SoftHsmAvailable && SoftHsmLogsInWithAPinAnotherProcessSet;

    /// <summary>
    /// False while a session on one token reads, through <c>C_GetAttributeValue</c>, the value of an object made on
    /// another token: SoftHSM2's object handles are the module's, not the token's, and its attribute functions look a
    /// handle up without checking the object is on the session's token (<c>C_GetAttributeValue</c> in
    /// <c>src/lib/SoftHSM.cpp</c>). C_FindObjects keeps to the session's token. PKCS#11 v3.2 §5.6.1: a session is with
    /// one token; another token's handle is <c>CKR_OBJECT_HANDLE_INVALID</c> there.
    /// SoftHsmQuirkTests.ObjectOfAnotherToken_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool SoftHsmKeepsEachTokensObjectsApart = false;

    /// <summary>Gate for the case that reads one token's objects from another: see <see cref="SoftHsmKeepsEachTokensObjectsApart"/>.</summary>
    public static bool TokenObjectScopeAvailable => SoftHsmAvailable && SoftHsmKeepsEachTokensObjectsApart;
}

/// <summary>
/// xUnit collection definition for the SoftHSM2 backend. Also hosts the spec-version-gate
/// fixtures (<see cref="SoftHsmGate240Fixture"/>, <see cref="SoftHsmGate30Fixture"/>):
/// they wrap private copies of the same libsofthsm2 and mutate process-global env vars
/// (SOFTHSM2_CONF, gate-target paths) during construction, so they must serialize with
/// every other SoftHSM-touching test.
/// </summary>
[CollectionDefinition("SoftHsm")]
public sealed class SoftHsmBackendCollection :
    ICollectionFixture<SoftHsmBackendFixture>,
    ICollectionFixture<SoftHsmGate240Fixture>,
    ICollectionFixture<SoftHsmGate30Fixture>
{ }
