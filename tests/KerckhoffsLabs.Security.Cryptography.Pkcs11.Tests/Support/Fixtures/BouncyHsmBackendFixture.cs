using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture for BouncyHsm (harrison314/BouncyHsm): a PKCS#11 v3.x soft HSM whose
/// native client forwards every call over TCP to a .NET server built on BouncyCastle. It is a sixth,
/// independent implementation alongside the mock, SoftHSM2, NSS, Kryoptic and opencryptoki. Supported on
/// Linux x64 only; elsewhere <see cref="BouncyHsmAvailable"/> is false and its tests skip.
///
/// Built from the vendor/bouncyhsm submodule by the opt-in BuildBouncyHsm MSBuild target
/// (<see cref="Settings.BouncyHsmDirectory"/>). The fixture starts a private, in-memory server
/// (<see cref="BouncyHsmServer"/>), creates its token through its REST API, and points the client at
/// it with <c>BOUNCY_HSM_CFG_STRING</c>, which the client reads when the library loads, so it is set
/// before <see cref="Pkcs11Library.Load(string, Pkcs11LibraryOptions)"/>. Each run starts from a fresh token.
/// A second token, <see cref="QualifiedAreaToken"/>, serves the <c>CKA_ALWAYS_AUTHENTICATE</c> case alone; every
/// other suite uses the first. A failure to set up that second token is kept local
/// (<see cref="QualifiedAreaUnavailableReason"/>): only the case that needs it skips, and the first token's suites run.
///
/// Known upstream bugs are gated below, one flag each, and
/// <c>Integration/Compat/BouncyHsmQuirkTests</c> fails once a gated bug is fixed.
/// </summary>
public sealed class BouncyHsmBackendFixture : IPkcs11Backend, IDisposable
{
    private readonly BouncyHsmServer? _server;

    public string LibraryPath { get; } = string.Empty;
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.SoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.UserPin);
    public string TokenLabel { get; } = Settings.BouncyHsmTokenLabel;

    // The label the server gives the scratch token; the cases relabel it when they initialize it.
    private const string ScratchTokenLabel = "kl-scratch";

    /// <inheritdoc/>
    public NativeCULong? ScratchSlotId { get; }

    /// <summary>
    /// The second token, on the same server and library: one that simulates a qualified area, where the server marks
    /// a generated private key that is private, sign-only, sensitive and not extractable <c>CKA_ALWAYS_AUTHENTICATE</c>
    /// itself. See <see cref="BouncyHsmTakesAlwaysAuthenticateInATemplate"/>. <see langword="null"/> when
    /// <see cref="BouncyHsmAvailable"/> is false, or when setting it up failed (<see cref="QualifiedAreaUnavailableReason"/>).
    /// </summary>
    public BouncyHsmQualifiedAreaToken? QualifiedAreaToken { get; }

    /// <summary>
    /// Why <see cref="QualifiedAreaToken"/> is <see langword="null"/>, for the skip of the case that needs it;
    /// <see langword="null"/> while the token is set up.
    /// </summary>
    public string? QualifiedAreaUnavailableReason { get; } = "Requires " + nameof(BouncyHsmAvailable);

    /// <summary>Mechanisms the token reports via <c>C_GetMechanismList</c>; empty when unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when the token's mechanism list includes <paramref name="mechanism"/>.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    /// <summary>True on Linux when a BouncyHsm server and a native client for this RID are staged. Never starts a process.</summary>
    public static bool BouncyHsmAvailable =>
        OperatingSystem.IsLinux() && ServerAssemblyPath() is not null && NativeLibraryPath() is not null;

    /// <summary>
    /// False while <c>C_DigestFinal</c> of a digest that saw no data refuses it with <c>CKR_DATA_LEN_RANGE</c>
    /// (<c>DigestSessionState</c>): a multi-part digest of an empty stream, <c>C_DigestInit</c> then
    /// <c>C_DigestFinal</c> with no <c>C_DigestUpdate</c>, where the digest of nothing is defined like any other.
    /// v2.4.0 digests empty data in a single-part <c>C_Digest</c>; the multi-part path still refuses it. Reported
    /// upstream: harrison314/BouncyHsm#202. BouncyHsmQuirkTests.EmptyDigestStream_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool BouncyHsmFinishesAnEmptyDigestStream = false;

    /// <summary>Gate for the empty digest stream case: see <see cref="BouncyHsmFinishesAnEmptyDigestStream"/>.</summary>
    public static bool EmptyDigestStreamAvailable => BouncyHsmAvailable && BouncyHsmFinishesAnEmptyDigestStream;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_RSA_PKCS)</c> tells a block that is no PKCS#1 v1.5 encryption block from one that
    /// is but holds no AES key: the first is refused with <c>CKR_WRAPPED_KEY_LEN_RANGE</c> (a 256-byte blob under a
    /// 2048-bit key, so not a length the token could refuse), a well-formed block around a 15-byte value with
    /// <c>CKR_GENERAL_ERROR</c>. That difference is a Bleichenbacher oracle on the RSA key. Reported upstream:
    /// harrison314/BouncyHsm#187. BouncyHsmQuirkTests.RsaPkcs1UnwrapOracle_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmUnwrapsEveryRsaPkcs1FaultAlike = false;

    /// <summary>Gate for the CKM_RSA_PKCS unwrap oracle case: see <see cref="BouncyHsmUnwrapsEveryRsaPkcs1FaultAlike"/>.</summary>
    public static bool UniformRsaPkcs1UnwrapAvailable => BouncyHsmAvailable && BouncyHsmUnwrapsEveryRsaPkcs1FaultAlike;

    /// <summary>
    /// False while the native client refuses <c>ulSignatureLen == 0</c> in <c>C_Verify</c> with
    /// <c>CKR_ARGUMENTS_BAD</c> (<c>bouncy-pkcs11.c</c>, as does <c>C_VerifyFinal</c>), where an empty signature is
    /// simply invalid. Reported upstream: harrison314/BouncyHsm#202.
    /// BouncyHsmQuirkTests.EmptySignature_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmAcceptsEmptySignature = false;

    /// <summary>
    /// False while <c>C_Logout</c> leaves the application's private session objects in place: a new login finds them
    /// again under their old handles, where PKCS#11 v3.2 §5.6.10 destroys them. While nobody is logged in, the handle
    /// of a private object (session or token) answers <c>C_GetAttributeValue</c> with <c>CKR_USER_NOT_LOGGED_IN</c>, a
    /// code §5.7.5 does not list for it, rather than <c>CKR_OBJECT_HANDLE_INVALID</c>. Reported upstream:
    /// harrison314/BouncyHsm#195. BouncyHsmQuirkTests.PrivateSessionObjectAfterLogout_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool BouncyHsmDestroysPrivateSessionObjectsOnLogout = false;

    /// <summary>
    /// False while <c>C_InitToken</c> on an initialized token leaves its user PIN as it was: <c>InitTokenHandler</c>
    /// destroys the objects and <c>ResetTokenCommand</c> sets the new label and resets the monotonic counter, but
    /// neither clears the user PIN, so <c>CKF_USER_PIN_INITIALIZED</c> stays set and the old user PIN still logs in.
    /// PKCS#11 v3.2 §5.5.4: once a token is initialized, "access by the normal user is disabled until the SO sets the
    /// normal user's PIN". Fixed upstream in harrison314/BouncyHsm PR #186 (reported in #163), not yet in the pinned
    /// version; the tripwire fails once the bump takes it. BouncyHsmQuirkTests.UserPinAfterInitToken_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmDisablesTheUserOnInitToken = false;

    /// <summary>
    /// False while <c>C_SetPIN</c> checks the old PIN and stores the new one as two separate steps:
    /// <c>SetPinHandler</c> awaits <c>Persistence.ValidatePin</c>, then <c>Persistence.SetPin</c>, with nothing held
    /// across the two. Four sessions changing the user PIN from the same old PIN at once see several calls answer
    /// <c>CKR_OK</c> (three of four in a local run at v2.4.0), where only the first may (PKCS#11 v3.2 §5.4, a module
    /// called from several threads). The library sends one PIN to a slot at a time, so its own <c>SetPinWithPin</c> is
    /// not affected. Fixed upstream in harrison314/BouncyHsm PR #182 (reported in #162), not yet in the pinned version.
    /// No tripwire: the race is not lost every time.
    /// </summary>
    public const bool BouncyHsmSetsAPinAtomically = false;

    /// <summary>Gate for the raw concurrent <c>C_SetPIN</c> case: see <see cref="BouncyHsmSetsAPinAtomically"/>.</summary>
    public static bool AtomicSetPinAvailable => BouncyHsmAvailable && BouncyHsmSetsAPinAtomically;

    /// <summary>
    /// False while <c>C_SetPIN</c> takes a new PIN outside the token's own PIN length range: with <c>C_GetTokenInfo</c>
    /// reporting [4, 512] (v2.4.0 reports <c>ulMinPinLen</c> correctly), <c>C_SetPIN</c> to a 3-byte PIN answers
    /// <c>CKR_OK</c>. PKCS#11 v3.2 §5.6.7: <c>CKR_PIN_LEN_RANGE</c>. <c>C_Login</c> with such a PIN is refused.
    /// Reported upstream: harrison314/BouncyHsm#197. BouncyHsmQuirkTests.NewPinOutsideTheLengthRange_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesANewPinOutsideTheLengthRange = false;

    /// <summary>Gate for the PIN length case: see <see cref="BouncyHsmRefusesANewPinOutsideTheLengthRange"/>.</summary>
    public static bool PinLengthRangeAvailable => BouncyHsmAvailable && BouncyHsmRefusesANewPinOutsideTheLengthRange;

    /// <summary>Gate for the C_Logout handle case: see <see cref="BouncyHsmDestroysPrivateSessionObjectsOnLogout"/>.</summary>
    public static bool LogoutInvalidationAvailable => BouncyHsmAvailable && BouncyHsmDestroysPrivateSessionObjectsOnLogout;

    /// <summary>Gate for cases that verify an empty RSA signature: see <see cref="BouncyHsmAcceptsEmptySignature"/>.</summary>
    public static bool WrongLengthRsaSignatureRejectionAvailable => BouncyHsmAvailable && BouncyHsmAcceptsEmptySignature;

    /// <summary>
    /// False while a <c>CKM_SP800_108_COUNTER_KDF</c> derive that asks for an additional key
    /// (<c>CK_SP800_108_KDF_PARAMS.pAdditionalDerivedKeys</c>) answers <c>CKR_GENERAL_ERROR</c>. PKCS#11 v3.2 §6.65.6
    /// derives each additional key from the next bytes of the KDF output. Seen on the pinned BouncyHsm. Reported
    /// upstream: harrison314/BouncyHsm#202.
    /// </summary>
    public const bool BouncyHsmDerivesAdditionalSp800108Keys = false;

    /// <summary>Gate for the SP 800-108 additional-key case: see <see cref="BouncyHsmDerivesAdditionalSp800108Keys"/>.</summary>
    public static bool Sp800108AdditionalKeyAvailable => BouncyHsmAvailable && BouncyHsmDerivesAdditionalSp800108Keys;

    /// <summary>
    /// False while a key template without its <c>CKA_MODULUS</c> or <c>CKA_EC_PARAMS</c> is refused with
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>: <c>C_CreateObject</c> of an RSA public or private key without
    /// <c>CKA_MODULUS</c>, or an EC public or private key without <c>CKA_EC_PARAMS</c>. PKCS#11 v3.2 §4.1.1 point 4 has
    /// <c>CKR_TEMPLATE_INCOMPLETE</c> for a template missing an attribute the object needs (footnote 1, §6.1.2, §6.1.3,
    /// §6.3.3, §6.3.4). Reported upstream: harrison314/BouncyHsm#200.
    /// BouncyHsmQuirkTests.MissingKeyAttribute_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmReportsAMissingKeyAttributeAsIncomplete = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> of a <c>CKO_SECRET_KEY</c> without <c>CKA_KEY_TYPE</c> makes a key, where
    /// PKCS#11 v3.2 §4.8 (footnote 1) says <c>CKA_KEY_TYPE</c> must be given (§4.1.1 point 4:
    /// <c>CKR_TEMPLATE_INCOMPLETE</c>). Reported upstream: harrison314/BouncyHsm#200.
    /// BouncyHsmQuirkTests.SecretKeyWithoutAKeyType_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesASecretKeyWithoutAKeyType = false;

    /// <summary>
    /// False while <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> takes templates whose class or key type the mechanism
    /// does not make: <c>CKK_RSA</c> in the private template, or <c>CKO_PRIVATE_KEY</c> in the public one, answers
    /// <c>CKR_OK</c>, where PKCS#11 v3.2 §5.18.2 answers <c>CKR_TEMPLATE_INCONSISTENT</c>. <c>C_GenerateKey</c> and
    /// <c>C_CreateObject</c> check them. Reported upstream: harrison314/BouncyHsm#200.
    /// BouncyHsmQuirkTests.KeyPairTemplateKeyType_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksTheKeyPairTemplatesClassAndKeyType = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> takes a <c>CKA_UNIQUE_ID</c> in its template with <c>CKR_OK</c>. PKCS#11 v3.2
    /// §4.4.1: the value is the token's and read-only, so a template that gives it is <c>CKR_ATTRIBUTE_READ_ONLY</c>,
    /// as <c>C_CreateObject</c> and <c>C_SetAttributeValue</c> answer. v2.4.0 gives a copy its own <c>CKA_UNIQUE_ID</c>
    /// (the copy no longer shares the original's). Reported upstream: harrison314/BouncyHsm#200.
    /// BouncyHsmQuirkTests.UniqueIdInACopyTemplate_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAUniqueIdInACopyTemplate = false;

    /// <summary>
    /// False while <c>C_SetAttributeValue</c> changes the public material of a public key: a new
    /// <c>CKA_PUBLIC_EXPONENT</c> on an RSA public key or <c>CKA_EC_POINT</c> on an EC public key answers
    /// <c>CKR_OK</c>. PKCS#11 v3.2 §6.1.2 and §6.3.3 (no footnote 8), §4.1.2: <c>CKR_ATTRIBUTE_READ_ONLY</c>. v2.4.0
    /// refuses a new <c>CKA_VALUE</c> on an AES key and <c>CKA_MODULUS</c> on an RSA key, and any of them in a copy.
    /// Reported upstream: harrison314/BouncyHsm#189. BouncyHsmQuirkTests.KeyMaterialChange_QuirkStillPresent fails once
    /// it is fixed.
    /// </summary>
    public const bool BouncyHsmFixesKeyMaterial = false;

    /// <summary>
    /// False while <c>C_SetAttributeValue</c> changes the private material of an RSA private key: a new
    /// <c>CKA_PRIVATE_EXPONENT</c> or <c>CKA_PRIME_1</c> answers <c>CKR_OK</c>, so a session can swap a key it knows in
    /// under the original's label and ID. PKCS#11 v3.2 §6.1.4 (no footnote 8), §4.1.2: <c>CKR_ATTRIBUTE_READ_ONLY</c>.
    /// An EC private key's <c>CKA_VALUE</c> is refused. Reported upstream: harrison314/BouncyHsm#189.
    /// BouncyHsmQuirkTests.PrivateKeyMaterialChange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmFixesPrivateKeyMaterial = false;

    /// <summary>Whether a key component row runs: see <see cref="BouncyHsmFixesKeyMaterial"/> and <see cref="BouncyHsmFixesPrivateKeyMaterial"/>.</summary>
    public static bool KeyComponentIsFixed(string component) => component switch
    {
        "RSA CKA_PUBLIC_EXPONENT" or "EC CKA_EC_POINT" => BouncyHsmFixesKeyMaterial,
        "RSA CKA_PRIVATE_EXPONENT" or "RSA CKA_PRIME_1" => BouncyHsmFixesPrivateKeyMaterial,
        _ => true,
    };

    /// <summary>
    /// False while <c>C_SetAttributeValue</c> changes <c>CKA_MODIFIABLE</c> of an existing object with <c>CKR_OK</c>.
    /// PKCS#11 v3.2 §4.4: "Only the CKA_LABEL attribute can be modified after the object is created"; it changes only
    /// in a copy (§4.1.3). v2.4.0 refuses a change of <c>CKA_PRIVATE</c>. Reported upstream: harrison314/BouncyHsm#200.
    /// BouncyHsmQuirkTests.ModifiableFlagChange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmFixesTheModifiableFlag = false;

    /// <summary>Gate for the CKA_UNIQUE_ID case: see <see cref="BouncyHsmRefusesAUniqueIdInACopyTemplate"/>.</summary>
    public static bool UniqueIdAvailable => BouncyHsmAvailable && BouncyHsmRefusesAUniqueIdInACopyTemplate;

    /// <summary>
    /// False while <c>C_DeriveKey</c> gives the derived key the template's <c>CKA_SENSITIVE</c> and
    /// <c>CKA_EXTRACTABLE</c>, not the base key's, for <c>CKM_CONCATENATE_BASE_AND_DATA</c>,
    /// <c>CKM_CONCATENATE_DATA_AND_BASE</c> and <c>CKM_EXTRACT_KEY_FROM_KEY</c>: a sensitive or unextractable key can be
    /// read through a key derived from it. PKCS#11 v3.2 §6.43. Reported upstream as harrison314/BouncyHsm#141; v2.4.0
    /// fixes <c>CKM_CONCATENATE_BASE_AND_KEY</c>, and refuses <c>CKM_XOR_BASE_AND_DATA</c> into a generic secret
    /// (harrison314/BouncyHsm#151), so those rows run or skip on their own.
    /// BouncyHsmQuirkTests.BaseKeyProtection_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmKeepsABaseKeysProtection = false;

    /// <summary>Whether a base-key protection row runs: see <see cref="BouncyHsmKeepsABaseKeysProtection"/>.</summary>
    public static bool BaseKeyProtectionIsKept(string derivation) =>
        BouncyHsmKeepsABaseKeysProtection
        || !(derivation.StartsWith("CONCATENATE_BASE_AND_DATA", StringComparison.Ordinal)
            || derivation.StartsWith("CONCATENATE_DATA_AND_BASE", StringComparison.Ordinal)
            || derivation.StartsWith("EXTRACT_KEY_FROM_KEY", StringComparison.Ordinal));

    /// <summary>
    /// False while a key derived from a base that is <c>CKA_NEVER_EXTRACTABLE</c> takes its own <c>CKA_EXTRACTABLE</c>
    /// as its <c>CKA_NEVER_EXTRACTABLE</c>, not the opposite: <c>DeriveKeyGeneratorBase.UpdatePropertiesAfterCeate</c>
    /// sets <c>CkaNewerExtractable = CkaExtractable</c>. A <c>CKM_HKDF_DERIVE</c> key made unextractable from a
    /// generated, unextractable base reports <c>CKA_NEVER_EXTRACTABLE = FALSE</c> (and an extractable one would report
    /// TRUE). PKCS#11 v3.2 §6.62.3 (and §4.10 for the attribute): it is TRUE if the base's is TRUE and the derived
    /// key's <c>CKA_EXTRACTABLE</c> is FALSE. New in v2.4.0, with the derivation refactor for harrison314/BouncyHsm#141
    /// (<c>CKM_ECDH1_DERIVE</c>, on another path, is right). Reported upstream: harrison314/BouncyHsm#192.
    /// BouncyHsmQuirkTests.DerivedNeverExtractable_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmSetsADerivedKeysNeverExtractable = false;

    /// <summary>Whether a derived-key provenance row runs: see <see cref="BouncyHsmSetsADerivedKeysNeverExtractable"/>.</summary>
    public static bool DerivedKeyProvenanceIsRight(string derivation) =>
        BouncyHsmSetsADerivedKeysNeverExtractable || derivation != "HKDF";

    /// <summary>
    /// False while a key template cannot set <c>CKA_ALWAYS_AUTHENTICATE</c>: the server lists it among the read-only
    /// attributes (<c>StorageObject.IsReadOnlyAttribute</c>, <c>src/Src/BouncyHsm.Core/Services/Contracts/Entities/StorageObject.cs</c>),
    /// so <c>C_GenerateKeyPair</c>, <c>C_CreateObject</c> and <c>C_SetAttributeValue</c> with it answer
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>. PKCS#11 v3.2 §4.10 (private key objects) gives it no footnote, so a template
    /// may set it. The server sets it itself only on a token made with <c>SimulateQualifiedArea</c>, for a generated
    /// private key that is private, sign-only, sensitive and not extractable (<c>PrivateKeyHelper.ComputeCkaAlwaysAuthenticate</c>,
    /// <c>GenerateKeyPairHandler.UpdatePrivateKey</c>). The shared test token is made without it, as that would mark
    /// every sign-only key of every suite; the always-authenticate case runs instead on <see cref="QualifiedAreaToken"/>,
    /// a second token made with it, where the key's template leaves the attribute to the server, and its context
    /// login (<c>LoginHandler</c>) takes that token's signature PIN. Reported upstream as
    /// <see href="https://github.com/harrison314/BouncyHsm/issues/145"/>.
    /// <para>
    /// No test is gated on this flag: the case runs ungated on <see cref="QualifiedAreaToken"/>. It is kept as the
    /// record of the quirk for the #145 canary, BouncyHsmQuirkTests.AlwaysAuthenticateInATemplate_QuirkStillPresent,
    /// which fails once it is fixed: then delete the canary and this flag, and the case may move back to the shared
    /// token.
    /// </para>
    /// </summary>
    public const bool BouncyHsmTakesAlwaysAuthenticateInATemplate = false;

    /// <summary>
    /// False while <c>C_Sign</c> refused with <c>CKR_USER_NOT_LOGGED_IN</c>, for a key with
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> and no context login, leaves the signing operation active:
    /// <c>SignState.GetSignature</c> throws before <c>SignHandler</c> clears the session's state, so the next
    /// <c>C_SignInit</c> answers <c>CKR_OPERATION_ACTIVE</c>, and a context login sent then signs. PKCS#11 v3.2 §5.2: a
    /// call to <c>C_Sign</c> always ends the operation unless it returns <c>CKR_BUFFER_TOO_SMALL</c> or is a length
    /// query. Reported upstream by others for <c>C_Decrypt</c> as harrison314/BouncyHsm#185, where this <c>C_Sign</c>
    /// case was added in a comment. BouncyHsmQuirkTests.SignatureRefusedForWantOfAContextLogin_QuirkStillPresent fails
    /// once it is fixed.
    /// </summary>
    public const bool BouncyHsmEndsASignatureRefusedForWantOfAContextLogin = false;

    /// <summary>
    /// False while <c>C_InitPIN</c> sets a user PIN of any length: <c>InitPINHandler</c> stores it unchecked, though
    /// <c>C_GetTokenInfo</c> advertises <c>ulMinPinLen</c> 4 and <c>ulMaxPinLen</c> 512, so a 3-byte PIN is set.
    /// PKCS#11 v3.2 §5.1.6: a PIN outside the range is <c>CKR_PIN_LEN_RANGE</c> for a function that sets one. Reported
    /// upstream: harrison314/BouncyHsm#197. BouncyHsmQuirkTests.InitPinLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksTheInitPinLength = false;

    /// <summary>Gate for the C_InitPIN length case: see <see cref="BouncyHsmChecksTheInitPinLength"/>.</summary>
    public static bool InitPinLengthCheckAvailable => BouncyHsmAvailable && BouncyHsmChecksTheInitPinLength;

    /// <summary>
    /// False while <c>C_CopyObject</c> changes <c>CKA_ALLOWED_MECHANISMS</c>, wider or narrower, with <c>CKR_OK</c>.
    /// PKCS#11 v3.2 §4.1.3: <c>CKA_ALLOWED_MECHANISMS</c> has no footnote 8, so a copy cannot change it. Reported
    /// upstream: harrison314/BouncyHsm#190. BouncyHsmQuirkTests.AllowedMechanismsCopy_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool BouncyHsmKeepsAllowedMechanismsOnACopy = false;

    /// <summary>Gate for the copy cases that change <c>CKA_ALLOWED_MECHANISMS</c>: see <see cref="BouncyHsmKeepsAllowedMechanismsOnACopy"/>.</summary>
    public static bool AllowedMechanismsCopyAvailable => BouncyHsmAvailable && BouncyHsmKeepsAllowedMechanismsOnACopy;

    /// <summary>
    /// False while an RSA key of the wrong class is refused with <c>CKR_KEY_HANDLE_INVALID</c>: a public key given to
    /// <c>C_SignRecoverInit</c> and a private key given to <c>C_VerifyRecoverInit</c> (CKM_RSA_PKCS;
    /// <c>RsaWrapperSignWithRecover</c> in BouncyHsm.Core). The handle names a valid key; PKCS#11 v3.2 §5.1.6 keeps
    /// <c>CKR_KEY_HANDLE_INVALID</c> for a handle that is not one, and answers a key the mechanism cannot use with
    /// <c>CKR_KEY_TYPE_INCONSISTENT</c> or <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. Reported upstream:
    /// harrison314/BouncyHsm#202. BouncyHsmQuirkTests.KeyOfTheWrongClass_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmReportsAKeyOfTheWrongClassAsInconsistent = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY)</c> ignores the second key's
    /// <c>CKA_ALLOWED_MECHANISMS</c>: a second key whose list leaves the mechanism out is concatenated anyway, and only
    /// the base key's list is checked. PKCS#11 v3.2 §4.8 Table 26: the list names the mechanisms "allowed to be used
    /// with this key", which we read as covering both keys of the derivation
    /// (BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced). Fixed upstream in
    /// harrison314/BouncyHsm PR #168 (reported in #164), not yet in the pinned version; the tripwire fails once the
    /// bump takes it. BouncyHsmQuirkTests.SecondKeysAllowedMechanisms_QuirkStillPresent fails once it is fixed. The
    /// same holds for the other keys a derivation's parameter names that the module takes, HKDF's salt key
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeysAllowedMechanisms_AreEnforced): only the base key's list is
    /// read.
    /// </summary>
    public const bool BouncyHsmChecksTheSecondKeysAllowedMechanisms = false;

    /// <summary>
    /// False while a one-byte key made from a sensitive, unextractable key can be digested:
    /// <c>CKM_EXTRACT_KEY_FROM_KEY</c> and <c>CKM_XOR_BASE_AND_DATA</c> with <c>CKA_VALUE_LEN</c> 1 make a sensitive
    /// key, as §6.43 requires, but <c>C_DigestKey</c> takes it, and its SHA-256 gives the byte away among 256
    /// candidates: a byte of the protected key per call. Refusing the one-byte derivation from a protected key, or the
    /// digest of a key made from one, would close it. After pkcs11-check's 1-byte recovery oracle
    /// (https://github.com/mingulov/pkcs11-check, test_misc_kdf.py, 0.3.1). Fixed upstream in harrison314/BouncyHsm PR
    /// #167 (reported in #161), not yet in the pinned version; the tripwire fails once the bump takes it.
    /// BouncyHsmQuirkTests.OneByteKeyDigest_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmKeepsAProtectedKeysBytesFromADigest = false;

    /// <summary>
    /// False while a key of the wrong type is refused with <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>, even when it has the
    /// usage the operation needs: BouncyHsm gives every key a default <c>CKA_ALLOWED_MECHANISMS</c> of its own type's
    /// mechanisms (<c>KeyObject.GetAllovedMechanism</c>), and <c>CheckAllowedMechanism</c> runs before the key's type
    /// is looked at, in C_SignInit, C_VerifyInit, C_EncryptInit and C_DeriveKey. The key is refused, as it must be,
    /// with another code: PKCS#11 v3.2 §5.1.6 answers a key of the wrong type with <c>CKR_KEY_TYPE_INCONSISTENT</c>,
    /// and an absent <c>CKA_ALLOWED_MECHANISMS</c> restricts nothing (§4.8 Table 26). Fixed upstream in
    /// harrison314/BouncyHsm PR #169 (reported in #165), not yet in the pinned version; the tripwire fails once the
    /// bump takes it. BouncyHsmQuirkTests.KeyOfTheWrongType_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmReportsAKeyOfTheWrongTypeAsInconsistent = false;

    /// <summary>
    /// False while <c>C_EncryptInit</c> / <c>C_DecryptInit</c> with <c>CKM_AES_CTR</c> accept a
    /// <c>CK_AES_CTR_PARAMS.ulCounterBits</c> of 0 or above 128. PKCS#11 v3.2 §6.11.2 takes 1 to 128, and anything else
    /// is <c>CKR_MECHANISM_PARAM_INVALID</c>. Seen since BouncyHsm took <c>CK_AES_CTR_PARAMS</c> (8592a1d1). Reported
    /// upstream: harrison314/BouncyHsm#194. BouncyHsmQuirkTests.AesCtrCounterBitsRange_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesOutOfRangeAesCtrCounterBits = false;

    /// <summary>
    /// False while a <c>CKM_AES_CTR</c> message longer than the counter's <c>ulCounterBits</c> can count is encrypted
    /// instead of refused: the counter wraps within its width, so a longer message would reuse keystream blocks.
    /// PKCS#11 v3.2 §6.11.2 answers <c>CKR_DATA_LEN_RANGE</c>. Seen since BouncyHsm took <c>CK_AES_CTR_PARAMS</c>
    /// (8592a1d1). Reported upstream: harrison314/BouncyHsm#194.
    /// BouncyHsmQuirkTests.AesCtrCounterOverflow_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAesCtrCounterOverflow = false;

    /// <summary>
    /// False while a <c>CKM_AES_CBC_PAD</c> <c>C_Decrypt</c> of an empty ciphertext answers <c>CKR_OK</c> with no
    /// plaintext. PKCS#11 v3.2 §5.10.2: a ciphertext of an inappropriate length (CBC-PAD always gives at least one
    /// block) is <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c> or <c>CKR_ENCRYPTED_DATA_INVALID</c>. 15 bytes is refused.
    /// Reported upstream: harrison314/BouncyHsm#202. BouncyHsmQuirkTests.EmptyCbcPadCiphertext_QuirkStillPresent fails
    /// once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAnEmptyCbcPadCiphertext = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_RSA_PKCS_OAEP)</c> of a blob one byte longer than the modulus answers
    /// <c>CKR_WRAPPED_KEY_INVALID</c>. PKCS#11 v3.2 §5.1.6 and §5.18.4: <c>CKR_WRAPPED_KEY_LEN_RANGE</c>. v2.4.0
    /// answers a blob one byte short with it; before, both answered <c>CKR_GENERAL_ERROR</c>. Reported upstream:
    /// harrison314/BouncyHsm#202. BouncyHsmQuirkTests.OaepBlobOfTheWrongLength_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAnOaepBlobByItsLength = false;

    /// <summary>Gate for the RSA-OAEP wrapped-key length case: see <see cref="BouncyHsmRefusesAnOaepBlobByItsLength"/>.</summary>
    public static bool OaepBlobLengthRefusalAvailable => BouncyHsmAvailable && BouncyHsmRefusesAnOaepBlobByItsLength;

    /// <summary>
    /// False while <c>C_EncryptInit</c> or <c>C_DecryptInit</c> with a <c>CK_GCM_PARAMS</c> or <c>CK_CCM_PARAMS</c> out
    /// of its range (a NULL <c>pIv</c> or <c>pNonce</c>, <c>ulIvLen</c> 0, <c>ulTagBits</c> 136, a nonce of 6 or 14
    /// bytes, <c>ulMACLen</c> 2, 5 or 18) answers <c>CKR_GENERAL_ERROR</c>: <c>BufferedCipherWrapperFactory</c> checks
    /// none of the fields, and BouncyCastle's own refusal is reported as a general error. PKCS#11 v3.2 §6.13.7 and
    /// §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Reported upstream: harrison314/BouncyHsm#202.
    /// BouncyHsmQuirkTests.OutOfRangeAeadParameter_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAnOutOfRangeAeadParameterAsInvalid = false;

    /// <summary>
    /// False while <c>C_EncryptInit</c> or <c>C_DecryptInit</c> with <c>CKM_AES_GCM</c> or <c>CKM_AES_CCM</c> and a
    /// NULL <c>pAAD</c> behind a non-zero <c>ulAADLen</c> answers <c>CKR_OK</c> and runs with no AAD (the ciphertext
    /// and tag are the BCL's with empty AAD). PKCS#11 v3.2 §6.13.2, §6.13.4: <c>pAAD</c> may be NULL only when
    /// <c>ulAADLen</c> is 0; §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>). Reported
    /// upstream: harrison314/BouncyHsm#193. BouncyHsmQuirkTests.NullAadPointer_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool BouncyHsmRefusesANullAadPointer = false;

    /// <summary>
    /// False while a <c>CK_ULONG</c> length in a mechanism parameter is cut to its low 32 bits on a 64-bit platform:
    /// <c>C_SignInit</c> with <c>CKM_SHA256_HMAC_GENERAL</c> and a MAC length of 2^32 + 16 is taken and signs 16 bytes,
    /// <c>CKM_AES_CMAC_GENERAL</c> with 2^32 + 8 is taken too, and <c>CKM_SHA256_RSA_PKCS_PSS</c> with an <c>sLen</c>
    /// of 2^32 + 32 signs with a 32-byte salt (a probe's signature verified under a 32-byte salt). PKCS#11 v3.2
    /// §6.22.3, §6.14.3, §6.1.15 and §5.1.6: an out-of-range length is <c>CKR_MECHANISM_PARAM_INVALID</c>; the in-range
    /// rows pass. v2.4.0 keeps 64-bit attribute values whole (harrison314/BouncyHsm#136), but not these. Reported
    /// upstream in a comment on harrison314/BouncyHsm#136.
    /// BouncyHsmQuirkTests.ParameterLengthAbove32Bits_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAParameterLengthAbove32Bits = false;

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_RSA_PKCS_OAEP)</c> with a NULL <c>pSourceData</c> behind <c>ulSourceDataLen</c>
    /// 8 answers <c>CKR_OK</c> and encrypts with the empty label. PKCS#11 v3.2 §6.1.7: the length "must be 0" when
    /// <c>pSourceData</c> is NULL; §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>). Reported
    /// upstream: harrison314/BouncyHsm#193. BouncyHsmQuirkTests.NullOaepLabel_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesANullOaepLabel = false;

    /// <summary>Gate for the NULL OAEP label case: see <see cref="BouncyHsmRefusesANullOaepLabel"/>.</summary>
    public static bool NullOaepLabelRefusalAvailable => BouncyHsmAvailable && BouncyHsmRefusesANullOaepLabel;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> with <c>CKD_NULL</c> and shared data answers <c>CKR_OK</c> and
    /// derives Z, ignoring the shared data. PKCS#11 v3.2 §6.3.16: with <c>CKD_NULL</c>, "pSharedData must be NULL and
    /// ulSharedDataLen must be zero"; §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Reported upstream:
    /// harrison314/BouncyHsm#202. BouncyHsmQuirkTests.EcdhSharedDataWithCkdNull_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool BouncyHsmRefusesSharedDataWithCkdNull = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> on P-256 for a generic secret with <c>CKA_VALUE_LEN</c> 33
    /// answers <c>CKR_OK</c> and makes 00 || Z. PKCS#11 v3.2 §6.3.17: the mechanism only truncates the secret; §4.1 and
    /// §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>.
    /// Reported upstream: harrison314/BouncyHsm#202. BouncyHsmQuirkTests.EcdhValueLenAboveTheSecret_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAnEcdhValueLenAboveTheSecret = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> of a <c>CKK_AES</c> key with <c>CKA_VALUE_LEN</c> 13 answers
    /// <c>CKR_GENERAL_ERROR</c>. PKCS#11 v3.2 §6.10.2 (16, 24 or 32 bytes), §4.1, §5.1.6:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>. Reported
    /// upstream: harrison314/BouncyHsm#202. BouncyHsmQuirkTests.DerivedAesKeyOfAnInvalidLength_QuirkStillPresent fails
    /// once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAnAesKeyOfAnInvalidLengthAsInvalid = false;

    /// <summary>Gate for the derived AES key length case: see <see cref="BouncyHsmRefusesAnAesKeyOfAnInvalidLengthAsInvalid"/>.</summary>
    public static bool AesKeyLengthRefusalAvailable => BouncyHsmAvailable && BouncyHsmRefusesAnAesKeyOfAnInvalidLengthAsInvalid;

    /// <summary>
    /// False while the normal user can make a key with <c>CKA_TRUSTED = TRUE</c>: <c>C_CreateObject</c> and
    /// <c>C_GenerateKey</c> both succeed. <c>SecretKeyObject.CkaTrusted</c> is a plain attribute that nothing checks
    /// against the session's user (<c>BouncyHsm.Core/Services/Contracts/Entities/SecretKeyObject.cs</c>). PKCS#11 v3.2
    /// "Secret key objects", footnote 10: only the SO can set <c>CKA_TRUSTED</c> to TRUE, and §4.1.1 point 3 gives
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>. A user-made trusted key can wrap the keys that have <c>CKA_WRAP_WITH_TRUSTED =
    /// TRUE</c> out of the token. Reported upstream: harrison314/BouncyHsm#188.
    /// BouncyHsmQuirkTests.TrustedKeyByTheUser_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesATrustedKeyFromTheUser = false;

    /// <summary>Gate for the user-made trusted key case: see <see cref="BouncyHsmRefusesATrustedKeyFromTheUser"/>.</summary>
    public static bool TrustedKeyRefusalAvailable => BouncyHsmAvailable && BouncyHsmRefusesATrustedKeyFromTheUser;

    /// <summary>
    /// False while <c>C_CreateObject</c> of an AES key takes a <c>CKA_CHECK_VALUE</c> that does not match the key:
    /// <c>SecretKeyObject.ReComputeAttributes</c> leaves it unchecked ("this.CkaCheckValue is not implemeted - is
    /// ingored"). PKCS#11 v3.2 "Secret key objects": a supplied value, if the attribute is supported, "MUST match what
    /// the library calculates it to be or the library returns a CKR_ATTRIBUTE_VALUE_INVALID". The value read back for a
    /// key made without one is right. Reported upstream: harrison314/BouncyHsm#200.
    /// BouncyHsmQuirkTests.WrongCheckValue_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksACheckValueInTheTemplate = false;

    /// <summary>Gate for the CKA_CHECK_VALUE case: see <see cref="BouncyHsmChecksACheckValueInTheTemplate"/>.</summary>
    public static bool CheckValueAvailable => BouncyHsmAvailable && BouncyHsmChecksACheckValueInTheTemplate;

    /// <summary>
    /// False while <c>C_CreateObject</c> of a public token object with nobody logged in answers
    /// <c>CKR_USER_NOT_LOGGED_IN</c> ("A logged in user is required to write to the token (CKA_TOKEN = true)",
    /// <c>BouncyHsm.Core/Services/P11Handlers/Common/P11HwServicesExtensions.cs</c>), a data object included. PKCS#11
    /// v3.2 §5.7.1: "Only public objects can be created unless the normal user is logged in", and §5.6 gives a R/W
    /// public session read/write access to all public objects, token objects included. Reported upstream:
    /// harrison314/BouncyHsm#199. BouncyHsmQuirkTests.PublicTokenObjectWithoutALogin_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool BouncyHsmMakesPublicTokenObjectsWithoutALogin = false;

    /// <summary>Gate for the public token objects case: see <see cref="BouncyHsmMakesPublicTokenObjectsWithoutALogin"/>.</summary>
    public static bool PublicTokenObjectsAvailable => BouncyHsmAvailable && BouncyHsmMakesPublicTokenObjectsWithoutALogin;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_AES_ECB_ENCRYPT_DATA)</c> and <c>CKM_AES_CBC_ENCRYPT_DATA</c> of a key longer
    /// than their data answer <c>CKR_TEMPLATE_INCONSISTENT</c> (<c>DeriveKeyGeneratorBase.TryUpdateValueLen</c>:
    /// "CKA_VALUE_LEN is inconsistent with used mechanism type"). PKCS#11 v3.2 "Key derivation by data encryption":
    /// data shorter than the key is <c>CKR_DATA_LEN_RANGE</c>. Reported upstream: harrison314/BouncyHsm#202.
    /// BouncyHsmQuirkTests.ShortEncryptData_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesShortEncryptDataAsDataLenRange = false;

    /// <summary>Gate for the short encrypt-data case: see <see cref="BouncyHsmRefusesShortEncryptDataAsDataLenRange"/>.</summary>
    public static bool ShortEncryptDataRefusalAvailable => BouncyHsmAvailable && BouncyHsmRefusesShortEncryptDataAsDataLenRange;

    /// <summary>
    /// False while a wrong PIN raises no <c>CKF_*_PIN_COUNT_LOW</c>: BouncyHsm keeps no count of wrong PINs, and
    /// <c>GetTokenInfoHandler</c> sets only the <c>CKF_*_PIN_LOCKED</c> flags, from a lock its administration sets; no
    /// number of wrong PINs locks one. A token need not lock a PIN, but PKCS#11 v3.2 CK_TOKEN_INFO sets
    /// <c>CKF_USER_PIN_COUNT_LOW</c> (and <c>CKF_SO_PIN_COUNT_LOW</c>) once a wrong PIN has been entered since the last
    /// successful login. Reported upstream: harrison314/BouncyHsm#198.
    /// BouncyHsmQuirkTests.PinCountLow_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRaisesThePinCountLowFlag = false;

    /// <summary>Gate for the PIN retry flags case: see <see cref="BouncyHsmRaisesThePinCountLowFlag"/>.</summary>
    public static bool PinCountLowAvailable => BouncyHsmAvailable && BouncyHsmRaisesThePinCountLowFlag;

    /// <summary>
    /// False while ECDH with an X9.63 KDF whose hash is longer than the shared secret Z (SHA-384, SHA-512, SHA3-384 or
    /// SHA3-512 over a P-256 Z) hashes Z left-padded with zero bytes to the hash's length:
    /// <c>AgreementWithKdf1Agreement.CalculateAgreement</c> (<c>BouncyHsm.Core/Services/Bc</c>) pads it so, then runs
    /// BouncyCastle's KDF2 over it. Z is the x-coordinate of the shared point in the field's length, 32 bytes for P-256
    /// (ANSI X9.63, SEC 1 §3.6.1; PKCS#11 v3.2 §6.3.16), so the derived key matches no other module's. The KDFs whose
    /// hash is no longer than Z give the right key. Reported upstream: harrison314/BouncyHsm#202.
    /// BouncyHsmQuirkTests.X963KdfOverAPaddedZ_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmFeedsZToTheKdfUnpadded = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> takes a salt key (CKF_HKDF_SALT_KEY) whose <c>CKA_DERIVE</c> is
    /// FALSE: only the base key's flag is checked. The salt key keys HKDF's extract step (PKCS#11 v3.2 §6.62); §6.62.3
    /// does not bind its CKA_DERIVE in so many words, so this is our reading of Table 26
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused). Reported upstream:
    /// harrison314/BouncyHsm#191. BouncyHsmQuirkTests.SaltKeyWithDeriveFalse_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksTheSaltKeysDerive = false;

    /// <summary>
    /// False while a destroyed key's handle answers <c>CKR_OBJECT_HANDLE_INVALID</c> in every role of C_WrapKey,
    /// C_UnwrapKey, C_DeriveKey, C_EncapsulateKey and C_DecapsulateKey. PKCS#11 v3.2 §5.1.6 and §5.18 give
    /// <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> for C_WrapKey's wrapping key, <c>CKR_UNWRAPPING_KEY_HANDLE_INVALID</c>
    /// for C_UnwrapKey's and <c>CKR_KEY_HANDLE_INVALID</c> for the key wrapped and the derive base key; nothing is made
    /// either way, and the library raises <c>Pkcs11ObjectException</c> for all of them. Reported upstream:
    /// harrison314/BouncyHsm#202. BouncyHsmQuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmNamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="BouncyHsmNamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => BouncyHsmNamesADestroyedKeysRole ? null : role switch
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
    /// False while <c>C_CreateObject</c> stores an ML-KEM-768, ML-DSA-65 or SLH-DSA-SHA2-128s private key, or an ML-KEM
    /// or SLH-DSA public key, whose <c>CKA_VALUE</c> is one byte short or long, or is labelled with another parameter
    /// set's <c>CKA_PARAMETER_SET</c>; an ML-DSA public key of the wrong length it refuses. FIPS 203 §8, FIPS 204 §4
    /// and FIPS 205 §11 fix the lengths; PKCS#11 v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Reported upstream:
    /// harrison314/BouncyHsm#201. BouncyHsmQuirkTests.PqcKeyOfTheWrongLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksTheLengthOfAPqcKey = false;

    /// <summary>
    /// False while <c>C_Verify</c> of <c>CKM_SHA256_RSA_PKCS</c> takes a signature one byte shorter than the modulus: a
    /// valid signature that begins with a zero byte verifies without it. RFC 8017 §8.2.2 step 1: a signature that is
    /// not k octets long is invalid, and PKCS#11 v3.2 §5.13 answers it with <c>CKR_SIGNATURE_LEN_RANGE</c>. It is the
    /// same integer, so this accepts no forgery, but a caller that checks the length against the BCL's sees two
    /// answers. Reported upstream: harrison314/BouncyHsm#206.
    /// BouncyHsmQuirkTests.RsaSignatureWithoutItsLeadingZero_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesAShortRsaSignature = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an Ed25519 public key whose bare <c>CKA_EC_POINT</c> decodes to no
    /// point (y = 2), or is the small-order identity; its P-256 and P-521 points it checks. PKCS#11 v3.2 §4.1.1 and
    /// §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Reported upstream: harrison314/BouncyHsm#201.
    /// BouncyHsmQuirkTests.EdwardsPointOffTheCurve_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksAnImportedEdwardsPointIsOnTheCurve = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> of an ML-DSA private key with a <c>CKA_VALUE</c> takes any <c>CKA_SEED</c>
    /// beside it: 31 or 33 bytes, or the seed of another key. FIPS 204 §6.1: ξ is 32 bytes and fixes the key; PKCS#11
    /// v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c> or <c>CKR_TEMPLATE_INCONSISTENT</c>. The key acts as its
    /// CKA_VALUE. BouncyHsm makes no ML-DSA key from a seed alone and takes no seed on an ML-KEM key. Reported
    /// upstream: harrison314/BouncyHsm#201. BouncyHsmQuirkTests.MlDsaBadSeed_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmChecksTheSeedOfAnImportedMlDsaKey = false;

    public BouncyHsmBackendFixture()
    {
        if (!BouncyHsmAvailable) return;

        _server = BouncyHsmServer.Start(ServerAssemblyPath()!);
        try
        {
            _server.CreateSlot(TokenLabel, Settings.UserPin, Settings.SoPin);
            // The second token's failure stays its own: see QualifiedAreaUnavailableReason.
            bool qualifiedCreated = TrySetUp(() =>
                {
                    _server.CreateSlot(Settings.BouncyHsmQualifiedTokenLabel, Settings.BouncyHsmQualifiedUserPin,
                        Settings.BouncyHsmQualifiedSoPin, Settings.BouncyHsmQualifiedSignaturePin);
                    return true;
                }, out string? qualifiedFailure);
            // The scratch token TokenAdministrationTestCases initialize afresh with C_InitToken, which takes the SO PIN
            // the server gave it. Its failure stays its own: those cases skip.
            bool scratchCreated = TrySetUp(() =>
                {
                    _server.CreateSlot(ScratchTokenLabel, Settings.UserPin, Settings.ScratchSoPin);
                    return true;
                }, out string? scratchFailure);
            if (!scratchCreated)
                Console.Error.WriteLine($"BouncyHsm's scratch token could not be set up: {scratchFailure}");

            string config = $"Server=127.0.0.1; Port={_server.TcpPort}; LogTarget=ErrorConsole; LogLevel=ERROR;";
            Environment.SetEnvironmentVariable("BOUNCY_HSM_CFG_STRING", config);
            SoftHsmBackendFixture.SetNativeEnv("BOUNCY_HSM_CFG_STRING", config);

            LibraryPath = NativeLibraryPath()!;
            Library = Pkcs11Library.Load(LibraryPath);
            Pkcs11Slot slot = Library.GetSlotList().FirstOrDefault(s => s.GetTokenInfo().Label == TokenLabel)
                ?? throw new InvalidOperationException($"BouncyHsm token '{TokenLabel}' did not appear in the slot list.");
            SlotId = (NativeCULong)slot.SlotId.Value;
            SupportedMechanisms = new HashSet<CKM>(slot.GetMechanismList());
            if (scratchCreated)
            {
                ScratchSlotId = Library.GetSlotList().Where(s => s.GetTokenInfo().Label == ScratchTokenLabel)
                    .Select(s => (NativeCULong?)(NativeCULong)s.SlotId.Value).FirstOrDefault();
            }

            Pkcs11Library library = Library;
            string libraryPath = LibraryPath;
            QualifiedAreaToken = qualifiedCreated
                ? TrySetUp(() =>
                {
                    Pkcs11Slot qualified = library.GetSlotList().FirstOrDefault(s => s.GetTokenInfo().Label == Settings.BouncyHsmQualifiedTokenLabel)
                        ?? throw new InvalidOperationException($"BouncyHsm token '{Settings.BouncyHsmQualifiedTokenLabel}' did not appear in the slot list.");
                    return new BouncyHsmQualifiedAreaToken(libraryPath, library, (NativeCULong)qualified.SlotId.Value,
                        new HashSet<CKM>(qualified.GetMechanismList()));
                }, out qualifiedFailure)
                : null;
            QualifiedAreaUnavailableReason = QualifiedAreaToken is null
                ? $"BouncyHsm's qualified-area token could not be set up: {qualifiedFailure}"
                : null;
            if (QualifiedAreaUnavailableReason is not null)
                Console.Error.WriteLine(QualifiedAreaUnavailableReason);
        }
        catch
        {
            // Library.Dispose logs a failed C_Finalize rather than throwing, so the server is always reached.
            Library?.Dispose();
            _server.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        Library?.Dispose();
        _server?.Dispose();
    }

    /// <summary>
    /// Runs <paramref name="setUp"/> for a part of the fixture whose failure must stay local (the qualified-area
    /// token): its result, or <see langword="null"/> with <paramref name="failure"/> saying why. Only for such a part:
    /// the first token's set-up still throws, and fails the fixture.
    /// </summary>
    internal static T? TrySetUp<T>(Func<T> setUp, out string? failure) where T : notnull
    {
        try
        {
            failure = null;
            return setUp();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            failure = $"{ex.GetType().Name}: {ex.Message}";
            return default;
        }
    }

    internal static string? ServerAssemblyPath()
    {
        string path = Path.Join(Settings.BouncyHsmDirectory, "server", "BouncyHsm.dll");
        return File.Exists(path) ? path : null;
    }

    internal static string? NativeLibraryPath()
    {
        string path = Path.Join(Settings.BouncyHsmDirectory, "runtimes", SoftHsmBackendFixture.GetRid(), "native", "BouncyHsm.Pkcs11Lib.so");
        return File.Exists(path) ? path : null;
    }

    // === C_*Init with a NULL mechanism (BL-225) ===

    /// <summary>
    /// Reported upstream: harrison314/BouncyHsm#196. False while BouncyHsm, bound through its v3.x interface, answers a
    /// C_*Init with a NULL mechanism, which PKCS#11 v3.0 and later define as ending the active operation of that kind,
    /// with CKR_ARGUMENTS_BAD, and leaves the operation active. Pinned by
    /// <c>BouncyHsmQuirkTests.NullMechanismInit_QuirkStillPresent</c>.
    /// </summary>
    public const bool BouncyHsmEndsAnOperationOnANullMechanism = false;

    /// <summary>
    /// False while a multi-part <c>CKM_CHACHA20_POLY1305</c> encryption (<c>C_EncryptUpdate</c> then
    /// <c>C_EncryptFinal</c>) of RFC 8439 §2.8.2's vector ends with <c>CKR_GENERAL_ERROR</c> from
    /// <c>C_EncryptFinal</c>; the single-part call gives the vector. PKCS#11 v3.2 §5.2 and §6.53: the mechanism takes
    /// the multi-part calls. Not yet reported upstream. BouncyHsmQuirkTests.MultipartChaCha20Poly1305_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRunsAMultipartChaCha20Poly1305 = false;

    /// <summary>
    /// False while <c>CKM_ML_KEM</c> takes a mechanism parameter on <c>C_EncapsulateKey</c> and
    /// <c>C_DecapsulateKey</c>, and answers a ciphertext one byte short or long with <c>CKR_GENERAL_ERROR</c>. PKCS#11
    /// v3.2 §6.68.5: the mechanism has no parameter (<c>CKR_MECHANISM_PARAM_INVALID</c>), and §5.18.9 lists
    /// <c>CKR_WRAPPED_KEY_LEN_RANGE</c> for a ciphertext of the wrong length. Not yet reported upstream.
    /// BouncyHsmQuirkTests.MlKemMalformedInput_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool BouncyHsmRefusesMalformedMlKemInput = false;

    /// <summary>Gate for the malformed ML-KEM input case: see <see cref="BouncyHsmRefusesMalformedMlKemInput"/>.</summary>
    public static bool MlKemMalformedInputRefusalAvailable => BouncyHsmAvailable && BouncyHsmRefusesMalformedMlKemInput;

    /// <summary>Gate for the multi-part ChaCha20-Poly1305 case: see <see cref="BouncyHsmRunsAMultipartChaCha20Poly1305"/>.</summary>
    public static bool MultipartChaCha20Poly1305Available => BouncyHsmAvailable && BouncyHsmRunsAMultipartChaCha20Poly1305;

    /// <summary>Gate for <c>OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation</c>: see
    /// <see cref="BouncyHsmEndsAnOperationOnANullMechanism"/>.</summary>
    public static bool NullMechanismInitAvailable => BouncyHsmAvailable && BouncyHsmEndsAnOperationOnANullMechanism;

    // === A short member of a nested template ===

    /// <summary>
    /// False while <c>C_GetAttributeValue</c> of a <c>CKA_WRAP_TEMPLATE</c>, <c>CKA_UNWRAP_TEMPLATE</c> or
    /// <c>CKA_DERIVE_TEMPLATE</c> whose <c>CKA_KEY_TYPE</c> member has a 1-byte buffer answers
    /// <c>CKR_BUFFER_TOO_SMALL</c> but sets that member's <c>ulValueLen</c> to the length it needs (8), where PKCS#11
    /// v3.2 §5.7.5, applied to each member, sets it to <c>CK_UNAVAILABLE_INFORMATION</c>. Reported upstream:
    /// harrison314/BouncyHsm#205.
    /// </summary>
    public const bool BouncyHsmMarksAShortNestedMemberUnavailable = false;

    /// <summary>Gate for the short nested member case: see <see cref="BouncyHsmMarksAShortNestedMemberUnavailable"/>.</summary>
    public static bool ShortNestedMemberAvailable => BouncyHsmAvailable && BouncyHsmMarksAShortNestedMemberUnavailable;
}

/// <summary>
/// The BouncyHsm fixture's second token, made with <c>SimulateQualifiedArea</c> (<see cref="BouncyHsmServer.CreateSlot"/>),
/// as a backend of its own over the fixture's server and library, which it neither owns nor disposes. It serves the
/// <c>CKA_ALWAYS_AUTHENTICATE</c> case alone (see <see cref="BouncyHsmBackendFixture.BouncyHsmTakesAlwaysAuthenticateInATemplate"/>):
/// the server marks every private, sign-only, sensitive and not extractable key it generates there, and reports
/// <c>CKF_SECONDARY_AUTHENTICATION</c>.
/// </summary>
public sealed class BouncyHsmQualifiedAreaToken(string libraryPath, Pkcs11Library library, NativeCULong slotId,
    IReadOnlySet<CKM> supportedMechanisms) : IPkcs11Backend
{
    public string LibraryPath { get; } = libraryPath;
    public Pkcs11Library Library { get; } = library;
    public NativeCULong SlotId { get; } = slotId;
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.BouncyHsmQualifiedSoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.BouncyHsmQualifiedUserPin);

    /// <summary>The PIN the token's <c>C_Login(CKU_CONTEXT_SPECIFIC)</c> takes, distinct from <see cref="UserPin"/>.</summary>
    public ReadOnlyMemory<byte> SignaturePin { get; } = Encoding.UTF8.GetBytes(Settings.BouncyHsmQualifiedSignaturePin);

    public string TokenLabel { get; } = Settings.BouncyHsmQualifiedTokenLabel;
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = supportedMechanisms;
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);
}

/// <summary>xUnit collection definition for the BouncyHsm backend.</summary>
[CollectionDefinition("BouncyHsm")]
public sealed class BouncyHsmBackendCollection : ICollectionFixture<BouncyHsmBackendFixture> { }
