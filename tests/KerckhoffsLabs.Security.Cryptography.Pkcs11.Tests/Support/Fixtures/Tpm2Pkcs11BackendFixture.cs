using System.Runtime.InteropServices;
using System.Text.Json;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture wrapping tpm2-pkcs11 (tpm2-software/tpm2-pkcs11), the PKCS#11 interface to
/// a TPM 2.0 — another fully independent real backend alongside SoftHSM2, opencryptoki, NSS softoken,
/// Kryoptic, BouncyHsm and Craton HSM, and the only one whose keys live in a TPM: it wraps every key under
/// the TPM's storage hierarchy and runs RSA, ECDSA and HMAC on the TPM, through tpm2-tss.
///
/// The TPM is a software one, private to the fixture, as <c>PKCS11_TEST_TPM</c> chooses: swtpm (the
/// default, <c>swtpm-fips</c> with the profile a FIPS host allows, or <c>swtpm-min</c> with the fewest
/// algorithms), the TCG's reference implementation
/// (<c>tcgtpm</c>) or IBM's simulator (<c>ibmtpm</c>) behind the tpm2-abrmd resource manager,
/// or wolfTPM's fwtpm_server (<c>fwtpm</c>), reached directly. <see cref="SoftwareTpm"/> starts it, and
/// tpm2-abrmd and a D-Bus session bus for them where one is used, with the TPM's state in a temporary directory, so every run starts from a factory-state TPM and
/// leaves nothing behind.
/// tpm2-pkcs11 reaches it through the TCTI named by <c>TPM2_PKCS11_TCTI</c>, and keeps its token
/// metadata in a SQLite store in the directory named by <c>TPM2_PKCS11_STORE</c>, also temporary.
///
/// The library and the programs come from the tpm2-pkcs11 image (build/tpm2-pkcs11/Dockerfile),
/// which sets <see cref="Settings.Tpm2Pkcs11LibraryPath"/>, <see cref="Settings.SwtpmPath"/>,
/// <see cref="Settings.FwtpmPath"/>, <see cref="Settings.TcgTpmPath"/>, <see cref="Settings.IbmTpmPath"/>,
/// <see cref="Settings.Tpm2AbrmdPath"/> and
/// <see cref="Settings.DbusDaemonPath"/>; the tests run inside
/// it in CI. Elsewhere the variables are unset and the tests skip. Linux-only, like the image.
///
/// Like Kryoptic, tpm2-pkcs11 implements <c>C_InitToken</c>/<c>C_InitPIN</c>: initializing the empty
/// token it presents in a fresh store creates the TPM primary key it wraps everything under, so the
/// token is provisioned through the library under test and tpm2_ptool isn't needed.
/// </summary>
public sealed class Tpm2Pkcs11BackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = "tpm2-so-1234"u8.ToArray();
    public ReadOnlyMemory<byte> UserPin { get; } = "tpm2-user-1234"u8.ToArray();
    public string TokenLabel { get; } = "phase1-test-token";

    /// <summary>The set of <see cref="CKM"/> mechanisms exposed by the token (from <c>C_GetMechanismList</c>).
    /// Populated at fixture construction. Empty when tpm2-pkcs11 is unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when <paramref name="mechanism"/> appears in the token's mechanism list.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    /// <inheritdoc/>
    // The four dual-function updates arrived with 2550920 (PKCS#11 v3.2 support).
    public bool SupportsDualFunctionCrypto => true;

    /// <summary>
    /// Whether the TPM implements SHA-512, which a TPM needn't (the TCG reference implementation's default
    /// profile hasn't it): tpm2-pkcs11 lists <c>CKM_SHA512_HMAC</c> exactly when <c>TPM2_CAP_ALGS</c> has
    /// SHA-512. Without it the TPM can't decrypt RSA-OAEP with SHA-512, nor sign a SHA-512 digest with a
    /// P-521 key (whose order is longer than the digest, so tpm2-pkcs11 can't sign it as a shorter one).
    /// </summary>
    public bool TpmImplementsSha512 => Supports(CKM.CKM_SHA512_HMAC);

    /// <summary>
    /// Whether the TPM takes unpadded RSA (TPM2_RSA_Decrypt with the NULL scheme). tpm2-pkcs11 pads
    /// <c>CKM_RSA_PKCS</c> on the host and has the TPM apply the key with unpadded RSA, to sign (a DigestInfo too)
    /// and to decrypt, and needs it to sign PSS with a hash-length salt on a TPM that salts RSAPSS to the maximum.
    /// A TPM restricted to what a FIPS host allows (swtpm's <c>fips-host</c> profile) refuses unpadded RSA
    /// (libtpms's <c>no-unpadded-encryption</c>), and no capability says so, so this follows the TPM the
    /// fixture runs.
    /// </summary>
    public static bool TpmDoesUnpaddedRsa => TpmKind != SoftwareTpmKind.SwtpmFipsHost;

    /// <summary>
    /// Whether tpm2-pkcs11 decrypts PKCS#1 v1.5 on the TPM, which it does with unpadded RSA: every TPM here but
    /// one restricted to what a FIPS host allows (see <see cref="TpmDoesUnpaddedRsa"/>).
    /// </summary>
    public static bool TpmDecryptsPkcs1 => TpmDoesUnpaddedRsa;

    /// <summary>
    /// Whether the TPM answers a PKCS#1 v1.5 ciphertext with invalid padding with implicit rejection (a synthetic
    /// plaintext) rather than an error. tpm2-pkcs11 has the TPM decrypt it (TPM2_RSA_Decrypt), so this is the TPM's
    /// behaviour, not the module's: libtpms (swtpm, and its minimal profile) hands the decryption to OpenSSL, which
    /// rejects implicitly since 3.2; the TCG reference TPM and IBM's simulator answer <c>TPM_RC_VALUE</c>, which
    /// tpm2-pkcs11 returns as <c>CKR_ENCRYPTED_DATA_INVALID</c>, and wolfTPM's fwTPM fails it too.
    /// </summary>
    public static bool TpmRejectsPkcs1PaddingImplicitly => TpmKind is SoftwareTpmKind.Swtpm or SoftwareTpmKind.SwtpmMinimal;

    /// <summary>
    /// Whether the TPM's RSASSA signatures under SHA-512 are right: wolfTPM's fwTPM (v4.2.0 and master) puts the
    /// digest three bytes early in the PKCS#1 v1.5 block, so <c>CKM_SHA512_RSA_PKCS</c>, and <c>CKM_RSA_PKCS</c>
    /// over a SHA-512 DigestInfo (which tpm2-pkcs11 has the TPM sign), make signatures nothing verifies.
    /// </summary>
    public static bool TpmSignsRsassaSha512 => TpmKind is not (SoftwareTpmKind.Fwtpm);

    /// <summary>
    /// Whether the TPM signs an all-zero ECDSA digest (the empty message's, zero-padded), as ECDSA allows:
    /// wolfTPM's fwTPM (v4.2.0 and master) answers TPM_RC_FAILURE.
    /// </summary>
    public static bool TpmSignsZeroEcdsaDigest => TpmKind is not (SoftwareTpmKind.Fwtpm);

    /// <summary>
    /// Whether the TPM decrypts an RSA-OAEP ciphertext of the empty message, as OAEP allows: wolfTPM's fwTPM (both builds
    /// CI runs) answers TPM2_RSA_Decrypt with <c>TPM_RC_FAILURE</c>, which tpm2-pkcs11 returns as
    /// <c>CKR_GENERAL_ERROR</c>.
    /// </summary>
    public static bool TpmDecryptsAnEmptyOaepMessage => TpmKind is not (SoftwareTpmKind.Fwtpm);

    /// <summary>
    /// Whether the TPM has NIST P-224 (secp224r1): swtpm's minimal profile and wolfTPM's fwTPM haven't, and tpm2-pkcs11
    /// then answers <c>CKR_CURVE_NOT_SUPPORTED</c>; on a TPM that has it, it answers <c>CKR_GENERAL_ERROR</c> (see
    /// <see cref="Tpm2Pkcs11AnswersTheSpecifiedErrorCodes"/>).
    /// </summary>
    public static bool TpmHasP224 => TpmKind is not (SoftwareTpmKind.SwtpmMinimal or SoftwareTpmKind.Fwtpm);

    /// <summary>
    /// Whether the TPM has 192-bit AES: the TCG reference TPM and IBM's simulator are built with AES-128 and AES-256
    /// only, and tpm2-pkcs11 then answers <c>C_CreateObject</c> of a 24-byte AES key with <c>CKR_GENERAL_ERROR</c> (see
    /// <see cref="Tpm2Pkcs11AnswersTheSpecifiedErrorCodes"/>).
    /// </summary>
    public static bool TpmHasAes192 => TpmKind is not (SoftwareTpmKind.TcgReference or SoftwareTpmKind.Ibm);

    /// <summary>The AES key sizes, in bytes, the TPM has: see <see cref="TpmHasAes192"/>.</summary>
    internal static int[] TpmAesKeySizes => TpmHasAes192 ? [16, 24, 32] : [16, 32];

    /// <summary>
    /// Whether the TPM signs a combined ECDSA hash longer than the curve: tpm2-pkcs11 hands the TPM the whole digest
    /// (see <see cref="Tpm2Pkcs11TruncatesTheCombinedEcdsaHash"/>), which libtpms, the TCG reference TPM and IBM's
    /// refuse, but wolfTPM's fwTPM truncates it to the curve's order itself.
    /// </summary>
    public static bool TpmSignsTheCombinedEcdsaHashLongerThanTheCurve =>
        Tpm2Pkcs11TruncatesTheCombinedEcdsaHash || TpmKind == SoftwareTpmKind.Fwtpm;

    /// <summary>
    /// Whether tpm2-pkcs11 signs RSA-PSS with any salt length: it pads PSS on the host and has the TPM apply the key with
    /// unpadded RSA, except on the TCG reference TPM and IBM's simulator, whose RSAPSS salts to the hash's length. There
    /// it hands the TPM the PSS signature whole, and refuses any other salt with <c>CKR_MECHANISM_PARAM_INVALID</c>.
    /// </summary>
    public static bool TpmSignsPssWithAnySalt => TpmKind is not (SoftwareTpmKind.TcgReference or SoftwareTpmKind.Ibm);

    /// <summary>Skips a case that needs unpadded RSA on the TPM: see <see cref="TpmDoesUnpaddedRsa"/>.</summary>
    internal static void SkipUnlessTpmDoesUnpaddedRsa()
    {
        if (!TpmDoesUnpaddedRsa)
            Assert.Skip("The TPM refuses unpadded RSA (a FIPS-host profile).");
    }

    /// <summary>Skips a case that signs RSASSA-PKCS#1 v1.5 under <paramref name="hashName"/>: see <see cref="TpmSignsRsassaSha512"/>.</summary>
    internal static void SkipUnlessTpmSignsRsassa(string padding, string hashName)
    {
        if (padding == "Pkcs1" && hashName == "SHA512" && !TpmSignsRsassaSha512)
            Assert.Skip("The TPM's RSASSA signatures under SHA-512 don't verify (wolfTPM's fwTPM puts the digest three bytes early).");
    }

    /// <summary>Skips a case that decrypts PKCS#1 v1.5: see <see cref="TpmDecryptsPkcs1"/>.</summary>
    internal static void SkipUnlessTpmDecryptsPkcs1()
    {
        if (!TpmDecryptsPkcs1)
            Assert.Skip("The TPM has neither RSAES nor unpadded RSA (a FIPS-host profile), so it doesn't decrypt PKCS#1 v1.5.");
    }

    /// <summary>
    /// Skips a case on a NIST curve the token's <c>CKM_EC_KEY_PAIR_GEN</c> key-size range leaves out: tpm2-pkcs11
    /// states the range of the curves the TPM has, and a TPM needn't have P-521 (nor, on some, P-384).
    /// </summary>
    internal void SkipUnlessCurve(string curve) =>
        ((IPkcs11Backend)this).RequireKeySize(CKM.CKM_EC_KEY_PAIR_GEN, curve switch
        {
            "P-256" => 256UL,
            "P-384" => 384UL,
            "P-521" => 521UL,
            _ => throw new ArgumentOutOfRangeException(nameof(curve), curve, "A NIST curve name."),
        });

    /// <summary>Skips a case that needs the TPM's SHA-512: see <see cref="TpmImplementsSha512"/>.</summary>
    internal void SkipUnlessTpmImplementsSha512(bool needsIt)
    {
        if (needsIt && !TpmImplementsSha512)
            Assert.Skip("The TPM doesn't implement SHA-512 (TPM2_CAP_ALGS).");
    }

    private readonly SoftwareTpm? _tpm;
    private readonly string _storeDirectory = string.Empty;

    public static bool Tpm2Pkcs11Available =>
        OperatingSystem.IsLinux() &&
        Exists(Settings.Tpm2Pkcs11LibraryPath) && Exists(TpmPath) &&
        (TpmKind == SoftwareTpmKind.Fwtpm || (Exists(Settings.Tpm2AbrmdPath) && Exists(Settings.DbusDaemonPath)));

    /// <summary>The software TPM the fixture runs, from <see cref="Settings.Tpm2SoftwareTpm"/>.</summary>
    internal static SoftwareTpmKind TpmKind => Settings.Tpm2SoftwareTpm.ToLowerInvariant() switch
    {
        "fwtpm" => SoftwareTpmKind.Fwtpm,
        "swtpm-fips" => SoftwareTpmKind.SwtpmFipsHost,
        "swtpm-min" => SoftwareTpmKind.SwtpmMinimal,
        "tcgtpm" => SoftwareTpmKind.TcgReference,
        "ibmtpm" => SoftwareTpmKind.Ibm,
        _ => SoftwareTpmKind.Swtpm,
    };

    private static string? TpmPath => TpmKind switch
    {
        SoftwareTpmKind.Fwtpm => Settings.FwtpmPath,
        SoftwareTpmKind.TcgReference => Settings.TcgTpmPath,
        SoftwareTpmKind.Ibm => Settings.IbmTpmPath,
        _ => Settings.SwtpmPath,
    };

    private static bool Exists(string? path) => path is not null && File.Exists(path);

    // What tpm2-pkcs11 at the vendored commit (master e9ba66a, after 1.10.1) doesn't do, or does wrong, that
    // the shared cases run into. Each flag is false while it stands, and its gate below skips the cases it
    // breaks; set it to true once fixed upstream. e9ba66a retired eight: it accepts sign-only and derive-only
    // key pairs, makes session key pairs, generates AES keys, uses the secret keys C_CreateObject makes, reports
    // the RSA ciphertext length, ends a refused decryption, refuses C_Digest after C_DigestUpdate, and its FAPI
    // store answers a wrong PIN with CKR_PIN_INCORRECT.

    /// <summary>
    /// False while tpm2-pkcs11's <c>C_CreateObject</c> creates no private key and no EC public key ("Can only
    /// create RSA Public key objects or data objects"; since 063b292 it also makes AES and HMAC keys), so an RSA
    /// private key or any EC key can't be imported. A documented limitation; key import goes through tpm2_ptool
    /// (tpm2-software/tpm2-pkcs11#861).
    /// </summary>
    public const bool Tpm2Pkcs11ImportsPrivateAndEcKeys = false;

    /// <summary>
    /// False: a TPM decrypts RSA-OAEP only with a label that ends with a zero byte (TPM 2.0 Part 3,
    /// TPM2_RSA_Decrypt; libtpms's <c>IsLabelProperlyFormatted</c>), so tpm2-pkcs11 refuses any other label
    /// with <c>CKR_MECHANISM_PARAM_INVALID</c>. A limitation of the TPM, not of tpm2-pkcs11.
    /// </summary>
    public const bool Tpm2DecryptsOaepWithAnyLabel = false;

    /// <summary>
    /// False: tpm2-pkcs11 keeps an ECDH-derived secret as the <c>CKA_VALUE</c> of a <c>CKK_GENERIC_SECRET</c>,
    /// not as a TPM key, so it refuses a derived key of another type (an AES key) with
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c> ("The derived key can only be a CKK_GENERIC_SECRET").
    /// </summary>
    public const bool Tpm2Pkcs11DerivesAesKeys = false;

    /// <summary>
    /// False: a TPM holds at most 128 bytes of key (<c>MAX_SYM_DATA</c>, TPM 2.0 Part 2), so tpm2-pkcs11
    /// refuses to import a longer HMAC key, RFC 4231's 131-byte one say, with <c>CKR_ATTRIBUTE_VALUE_INVALID</c>.
    /// A limitation of the TPM.
    /// </summary>
    public const bool Tpm2HoldsKeysOver128Bytes = false;

    /// <summary>
    /// False: tpm2-pkcs11 makes an AES key in the TPM, and its value never leaves it, so it refuses an AES key
    /// template with <c>CKA_SENSITIVE = FALSE</c> or <c>CKA_EXTRACTABLE = TRUE</c> with
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c> ("the key never leaves the TPM", 063b292). A generic secret that must be
    /// readable is kept as a plain object instead. By design.
    /// </summary>
    public const bool Tpm2Pkcs11MakesReadableAesKeys = false;

    /// <summary>
    /// False: tpm2-pkcs11's <c>C_UnwrapKey</c> (2550920) makes secret keys only, so an unwrap template for a private
    /// key is refused with <c>CKR_TEMPLATE_INCONSISTENT</c> ("Only a secret key can be made this way"). By design:
    /// a private key is imported into a TPM with tpm2_ptool.
    /// </summary>
    public const bool Tpm2Pkcs11UnwrapsPrivateKeys = false;

    /// <summary>
    /// False: tpm2-pkcs11 makes, copies and changes objects only in a read/write session of the logged-in user
    /// (<c>object_create</c>: "we only support RW user session state objects"), and digests only there too, since its
    /// objects are wrapped under the user's key. A read-only session's session object is refused with
    /// <c>CKR_SESSION_READ_ONLY</c>, and a public session's with <c>CKR_USER_NOT_LOGGED_IN</c>, as is
    /// <c>C_DigestInit</c>. By design.
    /// </summary>
    public const bool Tpm2Pkcs11WorksOutsideARwUserSession = false;

    /// <summary>
    /// False: a tpm2-pkcs11 data object is private, and its <c>CKA_VALUE</c> is wrapped under the user's key, so a
    /// template with <c>CKA_PRIVATE = FALSE</c> is refused with <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, an empty value with
    /// the same, and a template without <c>CKA_VALUE</c> with <c>CKR_GENERAL_ERROR</c> ("Expected vendor attribute
    /// CKA_VALUE"), where §4.5 gives it an empty default. By design, but for the error code. Not yet reported upstream.
    /// </summary>
    public const bool Tpm2Pkcs11MakesAnyDataObject = false;

    /// <summary>
    /// False: tpm2-pkcs11 will not destroy a key an operation still holds: <c>C_DestroyObject</c> answers
    /// <c>CKR_FUNCTION_FAILED</c> until the operation ends, where every other backend destroys it (the operation
    /// then fails or finishes, §5.7.3 leaves which). A key a refused call left in an operation is caught the same
    /// way.
    /// </summary>
    public const bool Tpm2Pkcs11DestroysAKeyAnOperationHolds = false;

    /// <summary>
    /// False: tpm2-pkcs11 crashes (SIGSEGV) in <c>C_VerifyFinal</c> of a <c>CKM_SHA256_HMAC</c> verification with no
    /// <c>C_VerifyUpdate</c>, the MAC of the empty message. Fix proposed upstream in tpm2-software/tpm2-pkcs11 PR #971,
    /// not yet merged. The process dies, so the case is gated off, and the tripwire,
    /// Tpm2Pkcs11QuirkTests.HmacOfNothingVerify_QuirkStillPresent, runs it in a child process and asserts that the
    /// child dies in that call.
    /// </summary>
    public const bool Tpm2Pkcs11VerifiesTheHmacOfNothing = false;

    /// <summary>
    /// False: tpm2-pkcs11's <c>C_SetPIN</c> takes a new PIN longer than the <c>ulMaxPinLen</c> its token info reports
    /// (128), where §5.6.5 has <c>CKR_PIN_LEN_RANGE</c>. Fix proposed upstream in tpm2-software/tpm2-pkcs11 PR #970,
    /// not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11RefusesAPinOutsideItsRange = false;

    /// <summary>
    /// False: tpm2-pkcs11 lets <c>C_SetAttributeValue</c> change an object made with <c>CKA_MODIFIABLE = FALSE</c>,
    /// where §4.4 and §5.7.6 have <c>CKR_ACTION_PROHIBITED</c>. Deliberate (object.c): tpm2_ptool makes every object
    /// unmodifiable, and those have always been relabelled.
    /// </summary>
    public const bool Tpm2Pkcs11KeepsUnmodifiableObjects = false;

    /// <summary>
    /// False: tpm2-pkcs11 runs <c>CKM_AES_CTR</c> and <c>CKM_AES_CFB128</c> as block modes of the TPM's
    /// <c>TPM2_EncryptDecrypt</c>: a message that is not a whole number of blocks is refused with
    /// <c>CKR_DATA_LEN_RANGE</c>, where both are stream modes (§6.12, SP 800-38A); <c>CK_AES_CTR_PARAMS</c> is refused
    /// with <c>CKR_MECHANISM_PARAM_INVALID</c> unless <c>ulCounterBits</c> is 128 (the log says "16": it prints bytes);
    /// and the 128-bit counter wraps past its maximum, where §6.12.3 refuses the message that would wrap it. Fix
    /// proposed upstream in tpm2-software/tpm2-pkcs11 PR #980, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11StreamsAesCtrAndCfb = false;

    /// <summary>
    /// False: tpm2-pkcs11 answers some refusals with another code than the one PKCS#11 names: a partial-block
    /// AES-ECB/CBC ciphertext with <c>CKR_DATA_LEN_RANGE</c> (§5.10: <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c>); a digest
    /// mechanism given to <c>C_SignInit</c> with <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c> (<c>CKR_MECHANISM_INVALID</c>);
    /// AES-CBC with an EC key, ECDH with an AES key, and HMAC or ECDSA with an RSA key, with
    /// <c>CKR_MECHANISM_INVALID</c> (<c>CKR_KEY_TYPE_INCONSISTENT</c>); <c>CKM_RSA_X_509</c> over more than the modulus
    /// with <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c> (<c>CKR_DATA_LEN_RANGE</c>); <c>C_InitToken</c> with a session open
    /// with <c>CKR_ARGUMENTS_BAD</c> (<c>CKR_SESSION_EXISTS</c>); the user's <c>C_Login</c> while the SO is logged in
    /// with <c>CKR_USER_ALREADY_LOGGED_IN</c> (<c>CKR_USER_ANOTHER_ALREADY_LOGGED_IN</c>); and an RSA private key's
    /// <c>CKA_PRIVATE_EXPONENT</c> with <c>CKR_ATTRIBUTE_TYPE_INVALID</c> (<c>CKR_ATTRIBUTE_SENSITIVE</c>); and a
    /// secp224r1 key pair, on a TPM that has the curve, with <c>CKR_GENERAL_ERROR</c> (<c>CKR_CURVE_NOT_SUPPORTED</c>,
    /// which it answers on a TPM without it); and a <c>CKA_PUBLIC_EXPONENT</c> longer than four bytes, which no TPM
    /// takes (its RSA exponent is a UINT32, TPM 2.0 Part 2 TPMS_RSA_PARMS), with <c>CKR_ATTRIBUTE_VALUE_INVALID</c>
    /// (§6.1.4: <c>CKR_TEMPLATE_INCONSISTENT</c> for an exponent the implementation cannot use; <c>handle_exp</c> in
    /// <c>src/lib/tpm.c</c>). Fix proposed upstream for all but the <c>CKA_PRIVATE_EXPONENT</c> and
    /// <c>CKA_PUBLIC_EXPONENT</c> rows in tpm2-software/tpm2-pkcs11 PR #972, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11AnswersTheSpecifiedErrorCodes = false;

    /// <summary>
    /// False: tpm2-pkcs11 makes keys from templates §4 refuses: an RSA key pair without <c>CKA_MODULUS_BITS</c>, a
    /// secret key without <c>CKA_KEY_TYPE</c> or with <c>CKK_EC</c>, and an EC key pair whose public template says
    /// <c>CKO_PRIVATE_KEY</c> (all <c>CKR_TEMPLATE_INCOMPLETE</c> or <c>CKR_TEMPLATE_INCONSISTENT</c>); it answers an
    /// EC key pair without <c>CKA_EC_PARAMS</c> with <c>CKR_GENERAL_ERROR</c>, and one with an RSA private template
    /// with <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Fix proposed upstream in tpm2-software/tpm2-pkcs11 PRs #973 and #981,
    /// not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11ChecksKeyTemplates = false;

    /// <summary>
    /// False while tpm2-pkcs11's <c>C_GenerateKey</c> takes a template attribute whose value is not the length of its
    /// type: a 4-byte <c>CKA_TOKEN</c> makes an AES key, where §4.1.1 has <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. dd19943
    /// checks the length in <c>C_SetAttributeValue</c>, and <c>C_CreateObject</c> and <c>C_GenerateKeyPair</c> check
    /// it; <c>C_GenerateKey</c> doesn't. Fix proposed upstream in tpm2-software/tpm2-pkcs11 PR #975, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11ChecksTheKeyGenValueWidth = false;

    /// <summary>
    /// False while tpm2-pkcs11 starts an operation whose mechanism needs a parameter it wasn't given:
    /// <c>C_EncryptInit</c> with <c>CKM_AES_CBC</c> and no IV answers <c>CKR_OK</c> (<c>aes_common_opdata</c> in
    /// src/lib/tpm.c takes an empty IV, as ECB needs), where §6.13 and §5.1.6 have <c>CKR_MECHANISM_PARAM_INVALID</c>;
    /// and, on a TPM it hands PSS to whole (see <see cref="TpmSignsPssWithAnySalt"/>), <c>C_SignInit</c> with
    /// <c>CKM_SHA256_RSA_PKCS_PSS</c> and no <c>CK_RSA_PKCS_PSS_PARAMS</c> does too. Fix proposed upstream in
    /// tpm2-software/tpm2-pkcs11 PRs #976 and #977, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11RequiresTheMechanismParameter = false;

    /// <summary>
    /// False while a <c>CKA_WRAP_TEMPLATE</c>, <c>CKA_UNWRAP_TEMPLATE</c> or <c>CKA_DERIVE_TEMPLATE</c> set in
    /// <c>C_GenerateKey</c> reads back from <c>C_GetAttributeValue</c> with the members it was given, but every
    /// CK_BBOOL member FALSE: <c>CKA_SENSITIVE = TRUE</c> reads back as <c>FALSE</c>. §4.1.3 has the array read back as
    /// set. The array is kept as the bytes the creating call gave, and <c>object_get_attributes</c>
    /// (<c>src/lib/object.c</c>) copies them over the caller's array whole, the module's own pointers in place of the
    /// caller's: a member's buffer too small for it is not reported (<c>CKR_OK</c>), and a search, which compares those
    /// bytes with <c>memcmp</c> (<c>object_attr_filter</c>), finds nothing. Fix proposed upstream in
    /// tpm2-software/tpm2-pkcs11 PR #982, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11ReadsANestedTemplateBack = false;

    /// <summary>
    /// False: tpm2-pkcs11's combined <c>CKM_ECDSA_SHA384</c> and <c>CKM_ECDSA_SHA512</c> fail on a P-256 key with
    /// <c>CKR_GENERAL_ERROR</c> (<c>Esys_Sign</c>: "structure is the wrong size"): the digest goes to the TPM whole,
    /// where FIPS 186-5 §6.4.1 takes its leftmost 256 bits, as raw <c>CKM_ECDSA</c> does since 3980772. The mechanisms
    /// are advertised, so the token offers a signature it cannot make. Fix proposed upstream in
    /// tpm2-software/tpm2-pkcs11 PR #978, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11TruncatesTheCombinedEcdsaHash = false;

    /// <summary>
    /// False: a generic secret tpm2-pkcs11's <c>C_DeriveKey</c> makes (ECDH, with or without a KDF) has no
    /// <c>CKA_ALLOWED_MECHANISMS</c>, so <c>C_SignInit</c> with it answers <c>CKR_GENERAL_ERROR</c> ("Expected object
    /// to have: CKA_ALLOWED_MECHANISMS") where §4.9 makes the attribute optional: the derived key can be read, when it
    /// is made readable, but not used. Fix proposed upstream in tpm2-software/tpm2-pkcs11 PR #979, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11SignsWithADerivedKey = false;

    /// <summary>
    /// False while tpm2-pkcs11 keeps an operation active after <c>C_Sign</c> or <c>C_Decrypt</c> refuses it with
    /// <c>CKR_USER_NOT_LOGGED_IN</c> for want of a <c>CKU_CONTEXT_SPECIFIC</c> login on a
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> key (deliberate since 063b292, "stays active"): the next <c>C_SignInit</c> is
    /// <c>CKR_OPERATION_ACTIVE</c>, and while the operation is active <c>C_DestroyObject</c> of its key answers
    /// <c>CKR_FUNCTION_FAILED</c>. PKCS#11 v3.2 §5.2 ends the operation on any error but <c>CKR_BUFFER_TOO_SMALL</c>,
    /// as BouncyHsm's BL-210 records. The library cancels an operation that fails, so its callers do not see it. Fix
    /// proposed upstream in tpm2-software/tpm2-pkcs11 PR #985, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11EndsAnOperationRefusedForWantOfAContextLogin = false;

    /// <summary>
    /// False while tpm2-pkcs11 keeps a <c>CKU_CONTEXT_SPECIFIC</c> login to the <c>CKA_ALWAYS_AUTHENTICATE</c> key rather
    /// than to the session that sent it ("a context-specific login authenticates one key at a time", 2550920): while one
    /// session holds a context login for a key, another session of the same application signs with that key with no
    /// context login of its own, and uses the first session's login up. PKCS#11 v3.2 §5.6.4 has the context login
    /// authorize the operation of the session it is sent in; a key that asks for the PIN on every use is used once per
    /// PIN entry either way, but not necessarily by the operation the PIN was entered for.
    /// </summary>
    public const bool Tpm2Pkcs11KeepsAContextLoginToItsSession = false;


    /// <summary>Gate for cases that import an HMAC key over 128 bytes: see <see cref="Tpm2HoldsKeysOver128Bytes"/>.</summary>
    public static bool LongHmacKeysAvailable => Tpm2Pkcs11Available && Tpm2HoldsKeysOver128Bytes;

    /// <summary>Gate for cases that decrypt RSA-OAEP with an arbitrary label: see <see cref="Tpm2DecryptsOaepWithAnyLabel"/>.</summary>
    public static bool OaepAnyLabelAvailable => Tpm2Pkcs11Available && Tpm2DecryptsOaepWithAnyLabel;

    /// <summary>Gate for cases that derive an AES key with ECDH: see <see cref="Tpm2Pkcs11DerivesAesKeys"/>.</summary>
    public static bool DerivedAesKeysAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11DerivesAesKeys;

    /// <summary>Gate for cases that import a private or EC key: see <see cref="Tpm2Pkcs11ImportsPrivateAndEcKeys"/>.</summary>
    public static bool PrivateAndEcKeyImportAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11ImportsPrivateAndEcKeys;

    /// <summary>Gate for cases that make a readable or extractable AES key: see <see cref="Tpm2Pkcs11MakesReadableAesKeys"/>.</summary>
    public static bool ReadableAesKeysAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11MakesReadableAesKeys;

    /// <summary>Gate for cases that unwrap a private key: see <see cref="Tpm2Pkcs11UnwrapsPrivateKeys"/>.</summary>
    public static bool PrivateKeyUnwrapAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11UnwrapsPrivateKeys;

    /// <summary>Gate for cases that work without a login or in a read-only session: see <see cref="Tpm2Pkcs11WorksOutsideARwUserSession"/>.</summary>
    public static bool OutsideARwUserSessionAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11WorksOutsideARwUserSession;

    /// <summary>Gate for cases that make a public, empty or valueless data object: see <see cref="Tpm2Pkcs11MakesAnyDataObject"/>.</summary>
    public static bool AnyDataObjectAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11MakesAnyDataObject;

    /// <summary>Gate for cases that destroy a key an operation holds: see <see cref="Tpm2Pkcs11DestroysAKeyAnOperationHolds"/>.</summary>
    public static bool DestroyingAHeldKeyAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11DestroysAKeyAnOperationHolds;

    /// <summary>Gate for the HMAC of the empty message: see <see cref="Tpm2Pkcs11VerifiesTheHmacOfNothing"/>.</summary>
    public static bool HmacOfNothingAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11VerifiesTheHmacOfNothing;

    /// <summary>Gate for the PIN length range: see <see cref="Tpm2Pkcs11RefusesAPinOutsideItsRange"/>.</summary>
    public static bool PinRangeAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11RefusesAPinOutsideItsRange;

    /// <summary>Gate for <c>CKA_MODIFIABLE = FALSE</c>: see <see cref="Tpm2Pkcs11KeepsUnmodifiableObjects"/>.</summary>
    public static bool UnmodifiableObjectsAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11KeepsUnmodifiableObjects;

    /// <summary>Gate for AES-CTR and AES-CFB128 as stream modes: see <see cref="Tpm2Pkcs11StreamsAesCtrAndCfb"/>.</summary>
    public static bool AesStreamModesAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11StreamsAesCtrAndCfb;

    /// <summary>Gate for cases that check one of the error codes <see cref="Tpm2Pkcs11AnswersTheSpecifiedErrorCodes"/> lists.</summary>
    public static bool SpecifiedErrorCodesAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11AnswersTheSpecifiedErrorCodes;

    /// <summary>Gate for cases that check a key template's refusal: see <see cref="Tpm2Pkcs11ChecksKeyTemplates"/>.</summary>
    public static bool KeyTemplateChecksAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11ChecksKeyTemplates;
    /// <summary>Gate for cases that read a nested template back: see <see cref="Tpm2Pkcs11ReadsANestedTemplateBack"/>.</summary>
    public static bool NestedTemplateReadBackAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11ReadsANestedTemplateBack;

    public Tpm2Pkcs11BackendFixture()
    {
        if (!Tpm2Pkcs11Available)
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = Settings.Tpm2Pkcs11LibraryPath!;
        _tpm = SoftwareTpm.Start(TpmKind, TpmPath!, Settings.DbusDaemonPath!, Settings.Tpm2AbrmdPath!);
        try
        {
            _storeDirectory = Directory.CreateTempSubdirectory("kl-tpm2-pkcs11-").FullName;

            // tpm2-pkcs11 reads these at C_Initialize time; as for Kryoptic, .NET's
            // Environment.SetEnvironmentVariable does not reach native getenv() on Linux, so setenv() too.
            // A log level of 0 keeps its error messages for refused operations, which the tests provoke
            // on purpose, off the test output; set TPM2_PKCS11_LOG_LEVEL (1 to 2) to see them.
            SetEnv("DBUS_SESSION_BUS_ADDRESS", _tpm.BusAddress);
            SetEnv("TPM2_PKCS11_TCTI", _tpm.Tcti);
            SetEnv("TPM2_PKCS11_STORE", _storeDirectory);
            SetEnv("TPM2_PKCS11_LOG_LEVEL", Environment.GetEnvironmentVariable("TPM2_PKCS11_LOG_LEVEL") ?? "0");
            if (Settings.Tpm2Pkcs11Backend.Equals("fapi", StringComparison.OrdinalIgnoreCase))
                UseFapi(_storeDirectory, _tpm.Tcti);
            // After Fapi_Provision, which sets the profile's dictionary-attack parameters.
            DisableDictionaryAttackLockout(_tpm.Tcti);

            Library = Pkcs11Library.Load(LibraryPath);
            try
            {
                Pkcs11Slot slot = Library.GetSlotList().FirstOrDefault()
                    ?? throw new InvalidOperationException("tpm2-pkcs11 presented no slot for its empty store.");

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
        catch
        {
            _tpm.Dispose();
            DeleteStore();
            throw;
        }
    }

    /// <summary>
    /// Points tpm2-pkcs11 at its FAPI backend: a FAPI configuration for the fixture's TPM, with its keystore in
    /// <paramref name="directory"/> and no EK certificate (a software TPM has none), provisioned here with
    /// <c>Fapi_Provision</c> as <c>tss2_provision</c> would. tpm2-pkcs11 then keeps its tokens under the
    /// keystore's <c>/HS/SRK</c>.
    /// </summary>
    private static unsafe void UseFapi(string directory, string tcti)
    {
        string profiles = Settings.FapiProfileDirectory
            ?? throw new InvalidOperationException("PKCS11_TEST_FAPI_PROFILES names no FAPI profile directory.");
        string Dir(string name) => Directory.CreateDirectory(Path.Join(directory, name)).FullName;
        string config = Path.Join(directory, "fapi-config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["profile_name"] = "P_ECCP256SHA256",
            ["profile_dir"] = profiles,
            ["user_dir"] = Dir("fapi-user"),
            ["system_dir"] = Dir("fapi-system"),
            ["log_dir"] = Dir("fapi-log"),
            ["tcti"] = tcti,
            ["system_pcrs"] = Array.Empty<int>(),
            ["ek_cert_less"] = "yes",
        }));
        SetEnv("TSS2_FAPICONF", config);

        IntPtr fapi = NativeLibrary.Load("libtss2-fapi.so.1");
        try
        {
            var initialize = (delegate* unmanaged<IntPtr*, byte*, uint>)NativeLibrary.GetExport(fapi, "Fapi_Initialize");
            var provision = (delegate* unmanaged<IntPtr, byte*, byte*, byte*, uint>)NativeLibrary.GetExport(fapi, "Fapi_Provision");
            var finalize = (delegate* unmanaged<IntPtr*, void>)NativeLibrary.GetExport(fapi, "Fapi_Finalize");

            IntPtr context = IntPtr.Zero;
            uint rc = initialize(&context, null);
            if (rc != 0)
                throw new InvalidOperationException($"Fapi_Initialize failed: TSS2_RC 0x{rc:X}.");
            rc = provision(context, null, null, null);
            finalize(&context);
            if (rc != 0)
                throw new InvalidOperationException($"Fapi_Provision failed: TSS2_RC 0x{rc:X}.");
        }
        finally
        {
            NativeLibrary.Free(fapi);
        }

        SetEnv("TPM2_PKCS11_BACKEND", "fapi");
    }

    /// <summary>
    /// Turns the TPM's dictionary-attack protection off: <c>TPM2_DictionaryAttackParameters</c> with a recovery time of 0
    /// (TPM 2.0 Part 3 §25.3), authorized by the factory TPM's empty lockout auth. Every tpm2-pkcs11 object is subject
    /// to it, so the few wrong PINs the shared cases send over a run would otherwise put the TPM in lockout, and every
    /// later C_Login, the right PIN's too, would answer <c>CKR_PIN_LOCKED</c>. The cases then see tpm2-pkcs11's answer
    /// to each PIN, as on any token.
    /// </summary>
    private static unsafe void DisableDictionaryAttackLockout(string tcti)
    {
        const uint EsysTrNone = 0xfff, EsysTrPassword = 0x0ff, EsysTrRhLockout = 0x10a;
        IntPtr tctiLoader = NativeLibrary.Load("libtss2-tctildr.so.0");
        IntPtr esys = NativeLibrary.Load("libtss2-esys.so.0");
        try
        {
            var tctiInitialize = (delegate* unmanaged<byte*, IntPtr*, uint>)NativeLibrary.GetExport(tctiLoader, "Tss2_TctiLdr_Initialize");
            var tctiFinalize = (delegate* unmanaged<IntPtr*, void>)NativeLibrary.GetExport(tctiLoader, "Tss2_TctiLdr_Finalize");
            var initialize = (delegate* unmanaged<IntPtr*, IntPtr, IntPtr, uint>)NativeLibrary.GetExport(esys, "Esys_Initialize");
            var parameters = (delegate* unmanaged<IntPtr, uint, uint, uint, uint, uint, uint, uint, uint>)NativeLibrary.GetExport(esys, "Esys_DictionaryAttackParameters");
            var finalize = (delegate* unmanaged<IntPtr*, void>)NativeLibrary.GetExport(esys, "Esys_Finalize");

            IntPtr tctiContext = IntPtr.Zero;
            byte[] conf = System.Text.Encoding.UTF8.GetBytes(tcti + "\0");
            uint rc;
            fixed (byte* name = conf)
                rc = tctiInitialize(name, &tctiContext);
            if (rc != 0)
                throw new InvalidOperationException($"Tss2_TctiLdr_Initialize failed: TSS2_RC 0x{rc:X}.");
            try
            {
                IntPtr context = IntPtr.Zero;
                rc = initialize(&context, tctiContext, IntPtr.Zero);
                if (rc != 0)
                    throw new InvalidOperationException($"Esys_Initialize failed: TSS2_RC 0x{rc:X}.");
                rc = parameters(context, EsysTrRhLockout, EsysTrPassword, EsysTrNone, EsysTrNone, 32, 0, 0);
                finalize(&context);
                if (rc != 0)
                    throw new InvalidOperationException($"Esys_DictionaryAttackParameters failed: TSS2_RC 0x{rc:X}.");
            }
            finally
            {
                tctiFinalize(&tctiContext);
            }
        }
        finally
        {
            NativeLibrary.Free(esys);
            NativeLibrary.Free(tctiLoader);
        }
    }

    private static void SetEnv(string name, string value)
    {
        Environment.SetEnvironmentVariable(name, value);
        KryopticBackendFixture.SetNativeEnv(name, value);
    }

    public void Dispose()
    {
        Library?.Dispose();
        _tpm?.Dispose();
        DeleteStore();
    }

    private void DeleteStore()
    {
        if (_storeDirectory.Length == 0) return;
        try
        {
            Directory.Delete(_storeDirectory, recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Best effort: it is a temporary directory.
        }
    }

    // === Object handles that name nothing (BL-227) ===

    /// <summary>
    /// Reported upstream: tpm2-software/tpm2-pkcs11#966; fix proposed in PR #969, not yet merged. False while
    /// tpm2-pkcs11 answers <c>C_GetAttributeValue</c>, <c>C_SetAttributeValue</c> and <c>C_DestroyObject</c> (not
    /// <c>C_GetObjectSize</c> or <c>C_CopyObject</c>, which e9ba66a added) of a handle that names no object
    /// (CK_INVALID_HANDLE, 0xFFFFFFFF, the largest CK_ULONG) with <c>CKR_KEY_HANDLE_INVALID</c>, where PKCS#11 v3.2
    /// §5.1.6 has <c>CKR_OBJECT_HANDLE_INVALID</c>. Pinned by the recorded answer in
    /// <c>OperationContractTests_Tpm2Pkcs11.HandleThatNamesNothing_IsObjectHandleInvalid</c>, which fails once the
    /// module answers the spec's code, and by <c>Tpm2Pkcs11QuirkTests.UnknownObjectHandle_QuirkStillPresent</c>. The
    /// same code answers a destroyed object's handle (<c>token_find_tobject</c> in src/lib/token.c), and a session
    /// object read by another session just as its own session closes. The library raises <see
    /// cref="Exceptions.Pkcs11ObjectException"/> for both codes.
    /// </summary>
    public const bool Tpm2Pkcs11NamesAnObjectHandleInvalid = false;

    // === Another process ===

    /// <summary>
    /// False while a token object another process makes on the same store is not found here, and one it destroys still
    /// is (and <c>C_DestroyObject</c> of it answers <c>CKR_GENERAL_ERROR</c>): the module searches the list of objects
    /// it read when it loaded the token (<c>tok-&gt;tobjects</c>, <c>src/lib/token.c</c>) and does not read the store
    /// again. PKCS#11 v3.2 §4.4: a token object is visible to every application with the token open. Fix proposed
    /// upstream in tpm2-software/tpm2-pkcs11 PR #983, not yet merged.
    /// </summary>
    public const bool Tpm2Pkcs11SeesAnotherProcessesTokenObjects = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> of a private key with <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c>, with the template
    /// <c>{ CKA_PRIVATE = FALSE }</c>, answers <c>CKR_OK</c> and makes a public, always-authenticate copy:
    /// <c>object_copy</c> runs <c>check_attr_change</c> (<c>src/lib/object.c</c>) on each template
    /// attribute alone: <c>CKA_PRIVATE</c> may change in a copy, and nothing weighs it against <c>CKA_ALWAYS_AUTHENTICATE</c>.
    /// Seen on every TPM and backend leg.
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> "may only be set to CK_TRUE when CKA_PRIVATE is also CK_TRUE" (PKCS#11 v3.2 §4.10), and a
    /// copy template value "incompatible with other existing attributes of the object" fails with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>, creating nothing (§5.7.2)
    /// (ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused). Fix proposed upstream in
    /// tpm2-software/tpm2-pkcs11 PR #984, not yet merged.
    /// Tpm2Pkcs11QuirkTests.PublicAlwaysAuthenticateCopy_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool Tpm2Pkcs11RefusesAPublicAlwaysAuthenticateCopy = false;

    /// <summary>Gate for the two-process cases: see <see cref="Tpm2Pkcs11SeesAnotherProcessesTokenObjects"/>.</summary>
    public static bool SharedTokenAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11SeesAnotherProcessesTokenObjects;

    /// <summary>
    /// False while <c>C_EncryptInit(CKM_RSA_PKCS_OAEP)</c> with a NULL <c>pSourceData</c> behind <c>ulSourceDataLen</c>
    /// 8 answers <c>CKR_HOST_MEMORY</c>. PKCS#11 v3.2 §6.1.7: <c>ulSourceDataLen</c> must be 0 when <c>pSourceData</c>
    /// is NULL, so the parameter is <c>CKR_MECHANISM_PARAM_INVALID</c>, or <c>CKR_ARGUMENTS_BAD</c> for the NULL
    /// pointer (§5.1.6). Not yet reported upstream. Tpm2Pkcs11QuirkTests.NullOaepLabel_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool Tpm2Pkcs11RefusesANullOaepLabelAsInvalid = false;

    /// <summary>Gate for the NULL OAEP label case: see <see cref="Tpm2Pkcs11RefusesANullOaepLabelAsInvalid"/>.</summary>
    public static bool NullOaepLabelRefusalAvailable => Tpm2Pkcs11Available && Tpm2Pkcs11RefusesANullOaepLabelAsInvalid;
}

/// <summary>xUnit collection definition for the tpm2-pkcs11 backend.</summary>
[CollectionDefinition("Tpm2Pkcs11")]
public sealed class Tpm2Pkcs11BackendCollection : ICollectionFixture<Tpm2Pkcs11BackendFixture>
{ }
