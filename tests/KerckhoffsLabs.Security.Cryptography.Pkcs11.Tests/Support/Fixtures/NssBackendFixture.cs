using System.Reflection;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// Backend fixture over Mozilla NSS softoken (<c>libsoftokn3.so</c>) — a third, fully independent
/// real PKCS#11 implementation alongside SoftHSM2 and opencryptoki. NSS is an unrelated crypto stack
/// (freebl, not OpenSSL), so a bug the wrapper and one backend happen to share is far less likely to
/// survive a round-trip here; it also uniquely exercises ChaCha20-Poly1305 and the SP800-108 counter
/// KDF, which neither CI real backend implements.
///
/// The library is built from the <c>vendor/nss</c> submodule and staged next to the test assembly by
/// the <c>BuildNss</c> MSBuild target; <see cref="Settings.NssLibraryPath"/> overrides the path for
/// one-off local debugging (e.g. pointing at a system <c>libsoftokn3.so</c>).
///
/// The fixture passes <see cref="Settings.NssModuleParameters"/> to <c>C_Initialize</c>: NSS before
/// 3.52 — the v2.40-only releases the <c>pkcs11-v240</c> CI leg runs — refuses to initialize without
/// a parameter string, and later releases accept the same one.
///
/// NSS softoken exposes a "NSS Generic Crypto Services" token whose <c>CKF_LOGIN_REQUIRED</c> flag is
/// clear and that has no user PIN — <c>C_Login</c> on it is rejected with
/// <see cref="CKR.CKR_USER_TYPE_INVALID"/>. The fixture therefore reports
/// <see cref="RequiresUserLogin"/> = <see langword="false"/>, so the shared test cases open it without
/// logging in. The token is write-protected, so only session (public) objects are used — which is all
/// the shared cases need (they create session keys with <c>CKA_TOKEN = false</c>).
/// </summary>
public sealed class NssBackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }

    // A login-not-required token has no SO/user PIN; the shared helpers never consult these because
    // RequiresUserLogin is false, but IPkcs11Backend requires them.
    public ReadOnlyMemory<byte> SoPin => ReadOnlyMemory<byte>.Empty;
    public ReadOnlyMemory<byte> UserPin => ReadOnlyMemory<byte>.Empty;

    public string TokenLabel { get; } = Settings.NssTokenLabel;

    /// <summary>NSS softoken's public token needs no login (see the type remarks).</summary>
    public bool RequiresUserLogin => false;

    /// <summary>Mechanisms the NSS token reports via <c>C_GetMechanismList</c>; empty when unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when the NSS token's mechanism list includes <paramref name="mechanism"/>.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    /// <summary>True when an NSS softoken library is configured (or built) and loadable.</summary>
    public static bool NssAvailable =>
        (Settings.NssLibraryPath is { } p && File.Exists(p)) || BuiltLibraryPath() is not null;

    // === NSS generic-token capability gates ================================
    // The login-not-required "NSS Generic Crypto Services" token is write-protected and its classic
    // AES-GCM params path deviates from the other backends. These static gates let the shared-case
    // wrappers skip the affected cases (SkipUnless) instead of failing, the same way the
    // mechanism-list gates skip unsupported mechanisms — so the boundary is visible, not hidden.

    /// <summary>NSS's generic crypto token is write-protected (<c>C_GenerateKey</c>/
    /// <c>C_GenerateKeyPair</c>/<c>C_CreateObject</c> of a token object return
    /// <see cref="CKR.CKR_TOKEN_WRITE_PROTECTED"/>), so shared helpers create session objects instead;
    /// the crypto is exercised identically. Cases that specifically require a persistent token object
    /// skip via <see cref="TokenObjectsAvailable"/>.</summary>
    public bool SupportsTokenObjects => false;

    /// <summary>Softoken resets <c>CKA_ALWAYS_SENSITIVE</c> to false on every derived secret key.</summary>
    public bool KeepsAlwaysSensitiveOnDerive => false;

    /// <summary>Gate for cases that specifically need a writable token (persistent keys / token
    /// objects). Always false: NSS's generic token never persists token objects.</summary>
    public static bool TokenObjectsAvailable => false;

    /// <summary>True when the loaded softoken exposes the v3.0 message API (NSS 3.52 and later); false
    /// for the v2.40-only releases, and when NSS is unavailable.</summary>
    public bool SupportsMessageApi { get; }

    /// <summary>The softoken release, which NSS reports as each slot's <c>hardwareVersion</c>
    /// (3.131 for NSS 3.131); <c>0.0</c> when NSS is unavailable.</summary>
    public Version SoftokenVersion { get; } = new(0, 0);

    /// <summary>
    /// The guarded-input probes (GuardedInputTestCases) NSS 3.51, the v2.40-only release the <c>pkcs11-v240</c> CI leg
    /// runs, cannot take; none for any later release. Given an input that ends at a page the process may not read,
    /// 3.51 reads past a 31-byte HMAC in <c>C_Verify</c> and <c>C_VerifyFinal</c>, and past a 15-byte IV in <c>C_EncryptInit(CKM_AES_CBC_PAD)</c>,
    /// and the process dies (SIGSEGV). It also takes <c>CK_GCM_PARAMS</c> in its v2.40 layout, without
    /// <c>ulIvBits</c>, so the v3.0 one the probes pass answers <c>CKR_HOST_MEMORY</c>. The NSS the other legs run reads
    /// each input within its length. Which release changed it is not known, so the declaration stops at 3.52.
    /// </summary>
    internal IReadOnlyCollection<string> GuardedInputsItCannotTake => SoftokenVersion < new Version(3, 52)
        ? ["C_Verify/CKM_SHA256_HMAC/short", "C_VerifyFinal/CKM_SHA256_HMAC/short", "C_EncryptInit/CKM_AES_CBC_PAD/short",
           "C_Decrypt/CKM_AES_GCM/full", "C_Decrypt/CKM_AES_GCM/short", "C_EncryptInit/CKM_AES_GCM/full", "C_EncryptInit/CKM_AES_GCM/short"]
        : [];

    /// <summary>
    /// Skips the calling test unless the softoken is at least <paramref name="major"/>.<paramref name="minor"/>:
    /// for behaviour a release adds without changing its mechanism list, which the mechanism gates
    /// cannot see.
    /// </summary>
    public void RequireSoftoken(int major, int minor, string reason)
    {
        if (SoftokenVersion < new Version(major, minor))
            Assert.Skip($"NSS {SoftokenVersion} is older than {major}.{minor}: {reason}");
    }

    /// <summary>
    /// Skips the calling test unless AES-GCM can run on this softoken. <c>AesGcmPkcs11</c> uses the
    /// message API where the module has one and otherwise falls back to classic <c>C_EncryptInit</c>
    /// with <c>CK_GCM_PARAMS</c>, which NSS before 3.52 cannot read (see <see cref="RequireClassicAesGcm"/>):
    /// with no message API either, it fails that call with <see cref="CKR.CKR_HOST_MEMORY"/>.
    /// </summary>
    public void RequireAesGcm()
    {
        if (!SupportsMessageApi)
            Assert.Skip("NSS before 3.52 has no message API, and reads CK_GCM_PARAMS without ulIvBits, so AES-GCM does not work on it.");
    }

    /// <summary>
    /// Gate for cases that exercise the classic <c>CK_GCM_PARAMS</c> AES-GCM path. Which softoken releases
    /// accept it is only known once NSS is loaded, so such a case also calls
    /// <see cref="RequireClassicAesGcm"/>.
    /// </summary>
    public static bool ClassicAesGcmAvailable => NssAvailable;

    /// <summary>
    /// Skips the calling test unless AES-GCM works through classic <c>C_EncryptInit</c> +
    /// <c>CK_GCM_PARAMS</c> here: on NSS 3.52 and later, which the library binds through a v3.x interface
    /// and so sends <c>ulIvBits = ulIvLen * 8</c>, as they require. NSS before 3.52 reads a five-field
    /// struct without <c>ulIvBits</c>; the library sends it 0, which it takes as a NULL AAD pointer, and
    /// the call fails.
    /// </summary>
    public void RequireClassicAesGcm()
    {
        if (!Library.LowLevelLibrary!.IsBoundThroughV3Interface)
            Assert.Skip("NSS before 3.52 reads CK_GCM_PARAMS without ulIvBits, so classic AES-GCM does not work on it.");
    }

    /// <summary>True when classic AES-GCM can be fed in pieces through <c>C_EncryptUpdate</c> /
    /// <c>C_DecryptUpdate</c>. Always false, whatever the parameters: softoken's
    /// <c>sftk_CryptInit</c> marks a <see cref="CKM.CKM_AES_GCM"/> context single-part
    /// (<c>context->multi = PR_FALSE</c>), so the update calls fail with
    /// <see cref="CKR.CKR_OPERATION_NOT_INITIALIZED"/>.</summary>
    public static bool SupportsMultipartClassicAesGcm => false;

    /// <summary>Gate for cases that feed classic AES-GCM in pieces.</summary>
    public static bool MultipartClassicAesGcmAvailable => ClassicAesGcmAvailable && SupportsMultipartClassicAesGcm;

    /// <summary>True when the backend will derive a readable (extractable, non-sensitive) key whose
    /// value can be read back. NSS softoken's HKDF and SP 800-108 KDFs refuse with
    /// <see cref="CKR.CKR_KEY_FUNCTION_NOT_PERMITTED"/> — they only derive non-extractable keys, a deliberate
    /// policy against exposing derived key material. The byte-returning overloads of those KDFs need a readable
    /// derived key and so skip here; the on-token non-extractable derive still runs and exercises the KDF
    /// operation on NSS. Not every mechanism is refused: the IKE PRFs (<c>sftkike.c</c>) and PBKDF2 (a
    /// <c>C_GenerateKey</c> mechanism on NSS) give a readable key, so their read-back cases run on NSS
    /// (checked on 3.134).</summary>
    public static bool SupportsExtractableDerive => false;

    /// <summary>Gate for KDF cases that read the derived key's value back to compare against the BCL.</summary>
    public static bool ExtractableDeriveAvailable => NssAvailable && SupportsExtractableDerive;

    /// <summary>
    /// False while <c>CKM_CONCATENATE_BASE_AND_KEY</c> ignores the second key's <c>CKA_EXTRACTABLE</c>: with a second key
    /// that is unextractable but not sensitive, the derived key is extractable and its value can be read. Bug 1871630
    /// (NSS 3.97) made the derived key take the second key's <c>CKA_SENSITIVE</c>, not its <c>CKA_EXTRACTABLE</c>.
    /// PKCS#11 v3.2 §6.43. Not yet reported upstream. NssQuirkTests.SecondKeyExtractable_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public static bool TakesTheSecondKeysExtractability => false;

    /// <summary>Gate for the CONCATENATE_BASE_AND_KEY case with an unextractable second key: see <see cref="TakesTheSecondKeysExtractability"/>.</summary>
    public static bool SecondKeyExtractabilityAvailable => NssAvailable && TakesTheSecondKeysExtractability;

    /// <summary>True when <see cref="CKM.CKM_RC2_ECB"/> accepts the spec's <c>CK_RC2_PARAMS</c> (a bare
    /// effective-bits value). NSS softoken routes RC2-ECB and RC2-CBC through one code path that
    /// size-checks both against <c>CK_RC2_CBC_PARAMS</c>, so it rejects the spec-correct ECB params the
    /// wrapper sends with <see cref="CKR.CKR_MECHANISM_PARAM_INVALID"/>. RC2-CBC (which legitimately uses
    /// <c>CK_RC2_CBC_PARAMS</c>) works and is exercised; sending CBC params for ECB would be spec-wrong.</summary>
    public static bool SupportsRc2Ecb => false;

    /// <summary>Gate for the RC2-ECB round-trip case.</summary>
    public static bool Rc2EcbAvailable => NssAvailable && SupportsRc2Ecb;

    /// <summary>True when RSA PKCS#1 v1.5 <em>encryption</em> works through the buffer-growing path.
    /// NSS softoken's <c>RSA_EncryptBlock</c> returns a hard failure (mapped to
    /// <see cref="CKR.CKR_DEVICE_ERROR"/>) when the output buffer is smaller than the modulus, instead
    /// of <see cref="CKR.CKR_BUFFER_TOO_SMALL"/>, so the wrapper's grow-on-buffer-too-small sizing
    /// cannot drive it. RSA-OAEP encryption (length-checked differently by softoken) and every RSA
    /// sign/verify operation work; PKCS#1 v1.5 encryption is insecure (Bleichenbacher) and refused
    /// under Recommended anyway (available only via the AllowInsecure policy).</summary>
    public static bool SupportsRsaPkcs1Encrypt => false;

    /// <summary>Gate for the RSA PKCS#1 v1.5 encryption round-trip case.</summary>
    public static bool RsaPkcs1EncryptAvailable => NssAvailable && SupportsRsaPkcs1Encrypt;

    /// <summary>False while softoken refuses <c>C_VerifyInit</c> for <c>CKM_AES_CMAC</c> with
    /// <see cref="CKR.CKR_MECHANISM_INVALID"/>, although the mechanism advertises <c>CKF_VERIFY</c> and
    /// <c>C_SignInit</c> takes it (https://bugzilla.mozilla.org/show_bug.cgi?id=2075845). Signing works.
    /// NssQuirkTests.CmacVerify_QuirkStillPresent fails once it is fixed.</summary>
    public static bool SupportsCmacVerify => false;

    /// <summary>Gate for the AES-CMAC verify cases.</summary>
    public static bool CmacVerifyAvailable => NssAvailable && SupportsCmacVerify;

    /// <summary>False while softoken sets <c>CKA_LOCAL</c> to <see langword="false"/> on keys it generates with
    /// <c>C_GenerateKey</c> or <c>C_GenerateKeyPair</c>, where PKCS#11 has <see langword="true"/>
    /// (https://bugzilla.mozilla.org/show_bug.cgi?id=2075840). An imported key reports
    /// <see langword="false"/>, as it should. NssQuirkTests.GeneratedKeyLocal_QuirkStillPresent fails once it
    /// is fixed.</summary>
    public static bool SupportsLocalOnGeneratedKeys => false;

    /// <summary>Gate for the cases that check <c>CKA_LOCAL</c> on a generated key.</summary>
    public static bool LocalOnGeneratedKeysAvailable => NssAvailable && SupportsLocalOnGeneratedKeys;

    /// <summary>False while softoken refuses a key whose usage attribute is FALSE (<c>CKA_SIGN</c>, <c>CKA_VERIFY</c>,
    /// <c>CKA_ENCRYPT</c>, <c>CKA_DECRYPT</c>, <c>CKA_VERIFY_RECOVER</c>) with <c>CKR_KEY_TYPE_INCONSISTENT</c>, where
    /// PKCS#11 v3.2 §5.1.6 has <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c> for a key of the right type whose attributes do
    /// not allow the use: <c>sftk_InitGeneric</c> in <c>lib/softoken/pkcs11c.c</c> answers the one code for a key of the
    /// wrong class and for one without the usage. Recorded first for HMAC keys, when KeyCapabilityEnforcementTestCases
    /// accepted any refusal; the AES and RSA rows were confirmed by a run at the pinned 34716626.</summary>
    public static bool SupportsFunctionNotPermittedForKeyUsage => false;

    /// <summary>Gate for the key-usage cases that refuse with <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>: see
    /// <see cref="SupportsFunctionNotPermittedForKeyUsage"/>.</summary>
    public static bool KeyUsageRefusalAvailable => NssAvailable && SupportsFunctionNotPermittedForKeyUsage;

    // === Departures the wolfPKCS11-history cases found ======================
    // Each was confirmed by running the case on a softoken built from vendor/nss at the pinned 34716626, and none is
    // yet reported upstream. NSS needs no tripwire (see NssQuirkTests for the reported ones).

    /// <summary>False while softoken refuses the usage attributes it does check only on some functions:
    /// <c>C_SignRecoverInit</c> with <c>CKA_SIGN_RECOVER</c> FALSE answers <c>CKR_OK</c>. PKCS#11 v3.2 §5.1.6:
    /// <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksCkaSignRecover = false;

    /// <summary>False while <c>C_EncapsulateKey</c> with a public key whose <c>CKA_ENCAPSULATE</c> is FALSE, and
    /// <c>C_DecapsulateKey</c> with a private key whose <c>CKA_DECAPSULATE</c> is FALSE, answer <c>CKR_OK</c>. PKCS#11
    /// v3.2 §5.1.6: <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksTheKemUsageAttributes = false;

    /// <summary>False while <c>C_DeriveKey</c> (<c>CKM_HKDF_DERIVE</c>, <c>CKM_ECDH1_DERIVE</c>) from a base key whose
    /// <c>CKA_DERIVE</c> is FALSE answers <c>CKR_OK</c>. PKCS#11 v3.2 §5.1.6: <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>.
    /// Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksCkaDerive = false;

    /// <summary>False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> from an EC private key answers <c>CKR_OK</c>; HKDF
    /// takes a secret key (or a data object, §6.62.3). PKCS#11 v3.2 §5.1.6: <c>CKR_KEY_TYPE_INCONSISTENT</c>. Not yet
    /// reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksTheHkdfBaseKeyType = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY)</c> ignores the second key's
    /// <c>CKA_ALLOWED_MECHANISMS</c>: a second key whose list leaves the mechanism out is concatenated anyway, and only
    /// the base key's list is checked. PKCS#11 v3.2 §4.8 Table 26: the list names the mechanisms "allowed to be used
    /// with this key", which we read as covering both keys of the derivation
    /// (BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced). Reported upstream by others:
    /// bugzilla.mozilla.org bug 1981031. NssQuirkTests.SecondKeysAllowedMechanisms_QuirkStillPresent fails once it is
    /// fixed. The same holds for the other keys a derivation's parameter names that the module takes, HKDF's salt key
    /// and the keys of the four IKE derivations
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeysAllowedMechanisms_AreEnforced): only the base key's list is
    /// read.
    /// </summary>
    public const bool NssChecksTheSecondKeysAllowedMechanisms = false;

    /// <summary>
    /// False while <c>CKM_AES_CTR</c> with <c>ulCounterBits</c> 128 carries the counter past FF..FF into 00..00:
    /// freebl's <c>CTR_InitContext</c> (<c>lib/freebl/ctr.c</c>) sets <c>checkWrap</c> only for a counter narrower
    /// than 64 bits, and that check compares the next counter with the operation's first one, so a wider counter
    /// wraps without a refusal ("Noticing that is the caller's job"). Two blocks from FF..FF encrypt and decrypt with
    /// <c>CKR_OK</c>, reusing the keystream of a zero counter. PKCS#11 v3.2 §6.11.3: an overflow of the counter bits is
    /// <c>CKR_DATA_LEN_RANGE</c>. Seen on NSS 3.51 (CI) and in the pinned 3.134's source. Not yet reported upstream.
    /// </summary>
    public const bool NssRefusesAFullWidthCounterOverflow = false;

    /// <summary>Gate for the full-width AES-CTR counter overflow case: see <see cref="NssRefusesAFullWidthCounterOverflow"/>.</summary>
    public static bool AesCtrFullWidthCounterOverflowAvailable => NssAvailable && NssRefusesAFullWidthCounterOverflow;

    /// <summary>
    /// False while a one-byte key made from a sensitive, unextractable key can be digested:
    /// <c>CKM_EXTRACT_KEY_FROM_KEY</c> and <c>CKM_XOR_BASE_AND_DATA</c> with <c>CKA_VALUE_LEN</c> 1 make a sensitive
    /// key, as §6.43 requires, but <c>C_DigestKey</c> takes it, and its SHA-256 gives the byte away among 256
    /// candidates: a byte of the protected key per call. Refusing the one-byte derivation from a protected key, or
    /// the digest of a key made from one, would close it. After pkcs11-check's 1-byte recovery oracle
    /// (https://github.com/mingulov/pkcs11-check, test_misc_kdf.py, 0.3.1). Not yet reported upstream. NssQuirkTests.OneByteKeyDigest_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool NssKeepsAProtectedKeysBytesFromADigest = false;

    /// <summary>False while <c>C_WrapKey</c> with a data object as the wrapping key, and <c>C_UnwrapKey</c> with a
    /// certificate as the unwrapping key, answer <c>CKR_KEY_TYPE_INCONSISTENT</c> (<c>sftk_InitGeneric</c>). PKCS#11
    /// v3.2 §5.1.6 names the wrapping (unwrapping) key's own codes: <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> or
    /// <c>CKR_WRAPPING_KEY_TYPE_INCONSISTENT</c> (the unwrapping ones), or <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>. Not
    /// yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssNamesTheWrappingKeyInARefusal = false;

    /// <summary>False while a ciphertext or wrapped key no encryption gives, by its length, is refused with
    /// <c>CKR_DATA_LEN_RANGE</c>: <c>C_Decrypt</c> of an AES-GCM ciphertext shorter than its tag or of an AES key-wrap
    /// (with padding) blob of 8 or 20 bytes, <c>C_UnwrapKey</c> of such a key-wrap blob and of a 255-byte RSA-OAEP blob
    /// under a 2048-bit key. PKCS#11 v3.2 §5.10.2 has <c>C_Decrypt</c> answer <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c> (or
    /// <c>CKR_ENCRYPTED_DATA_INVALID</c>), and §5.18.4 <c>C_UnwrapKey</c> <c>CKR_WRAPPED_KEY_LEN_RANGE</c>;
    /// <c>CKR_DATA_LEN_RANGE</c> is the plaintext's code. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAShortCiphertextAsEncryptedDataLenRange = false;

    /// <summary>False while <c>C_GetAttributeValue</c> of a session object's attribute into a buffer shorter than the
    /// value copies the whole value past the end of the caller's buffer and answers <c>CKR_OK</c>:
    /// <c>NSC_GetAttributeValue</c> in <c>lib/softoken/pkcs11.c</c> <c>memcpy</c>s <c>attrib.ulValueLen</c> bytes
    /// without comparing them with <c>ulValueLen</c>. A heap overflow in the caller. PKCS#11 v3.2 §5.7.5:
    /// <c>CKR_BUFFER_TOO_SMALL</c>, and no value returned. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksTheAttributeBufferLength = false;

    /// <summary>False while <c>C_GetMechanismList</c> into a list shorter than the mechanism count writes every
    /// mechanism, past the end of the caller's list, and answers <c>CKR_OK</c>: <c>NSC_GetMechanismList</c> in
    /// <c>lib/softoken/pkcs11.c</c> never compares <c>*pulCount</c> with the count. The library refuses the answer (it
    /// reports writing more than it was given), but the caller's memory is overwritten. PKCS#11 v3.2 §5.5.5:
    /// <c>CKR_BUFFER_TOO_SMALL</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksTheMechanismListLength = false;

    /// <summary>False while <c>C_Digest(CKM_SHA256)</c> into a 1-byte buffer writes the first byte of the digest,
    /// answers <c>CKR_OK</c> and ends the operation (<c>NSC_Digest</c> passes the length on to the hash's end, which
    /// truncates). PKCS#11 v3.2 §5.2: <c>CKR_BUFFER_TOO_SMALL</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesASinglePartDigestIntoAShortBuffer = false;

    /// <summary>False while <c>C_GetSlotList</c> into a list shorter than the slot count writes every slot, past the
    /// end of the caller's list, and answers <c>CKR_OK</c>. The library refuses the answer (it reports writing more
    /// than it was given), but the caller's memory is overwritten. PKCS#11 v3.2 §5.5.2: <c>CKR_BUFFER_TOO_SMALL</c>.
    /// Not yet reported upstream (NSS Bugzilla). NssQuirkTests.SlotListLength_QuirkStillPresent fails once it is
    /// fixed.</summary>
    public const bool NssChecksTheSlotListLength = false;

    /// <summary>Gate for the one-short slot list case: see <see cref="NssChecksTheSlotListLength"/>.</summary>
    public static bool SlotListLengthAvailable => NssAvailable && NssChecksTheSlotListLength;

    /// <summary>False while <c>C_Sign</c> and <c>C_SignFinal</c> of an HMAC or AES-CMAC into a buffer shorter than the
    /// MAC write as much of the MAC as fits and answer <c>CKR_OK</c>: for HMAC, <c>sftk_SignCopy</c> in
    /// <c>lib/softoken/pkcs11c.c</c> copies the lesser of <c>*pulSignatureLen</c> and the MAC length. A truncated MAC
    /// the caller did not ask for (the <c>_GENERAL</c> mechanisms are the ones that take a length). PKCS#11 v3.2 §5.2:
    /// <c>CKR_BUFFER_TOO_SMALL</c>. Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.ShortMacBuffer_QuirkStillPresent fails once it is fixed.</summary>
    public const bool NssRefusesAMacIntoAShortBuffer = false;

    /// <summary>False while <c>C_Verify(CKM_SHA256_HMAC)</c> of a MAC shorter than the HMAC answers <c>CKR_OK</c> when
    /// it is a prefix of the right one: since 3.126 (68af90f46, Bug 2054695) softoken compares only
    /// <c>min(macLen, sigLen)</c> bytes of a non-general HMAC. A one-byte forgery passes for any caller that does not
    /// check the length itself (the library does). PKCS#11 v3.2 §5.15.2: <c>CKR_SIGNATURE_LEN_RANGE</c> or
    /// <c>CKR_SIGNATURE_INVALID</c>. NssQuirkTests.TruncatedHmacVerify_QuirkStillPresent fails once it is fixed.</summary>
    public const bool NssChecksAnHmacLengthOnVerify = false;

    /// <summary>False while <c>C_DecryptUpdate(CKM_AES_CBC_PAD)</c> into a 1-byte buffer answers
    /// <c>CKR_BUFFER_TOO_SMALL</c> after moving the input's last block into its padding buffer
    /// (<c>NSC_DecryptUpdate</c>), so the retry with a buffer large enough decrypts the wrong blocks. PKCS#11 v3.2
    /// §5.2: a call refused for a short buffer may be made again, the operation as it was. Not yet reported upstream
    /// (NSS Bugzilla).</summary>
    public const bool NssKeepsADecryptUpdateOnAShortBuffer = false;

    /// <summary>False while a single-part RSA <c>C_Sign</c> or <c>C_SignRecover</c> (<c>CKM_RSA_PKCS</c>) into a 1-byte
    /// buffer answers <c>CKR_BUFFER_TOO_SMALL</c> with <c>*pulSignatureLen</c> set to four bytes of the caller's stack:
    /// <c>NSC_Sign</c> in <c>lib/softoken/pkcs11c.c</c> copies its <c>unsigned int outlen</c> out uninitialised, as
    /// freebl's <c>RSA_Sign</c> returns before setting it when <c>maxOutputLen</c> is short. Seen at the pinned 3.132
    /// (0, 0x01010101, 0x41414141 or 0xFFFFFFFF, after the same bytes were left on the stack) and on NSS 3.51 in CI.
    /// PKCS#11 v3.2 §5.2: <c>*pulBufLen</c> is set to at least the length needed. Not yet reported upstream (NSS
    /// Bugzilla).</summary>
    public const bool NssReportsTheRsaSignatureLengthOnAShortBuffer = false;

    /// <summary>False while <c>C_EncryptInit(CKM_AES_GCM)</c> with <c>ulIvLen</c> 0 or <c>ulTagBits</c> 136 answers
    /// <c>CKR_HOST_MEMORY</c>: freebl's <c>gcm_InitCounter</c> refuses them, and <c>sftk_CryptInit</c> reports any
    /// failed <c>AES_CreateContext</c> as out of memory. PKCS#11 v3.2 §6.13.7, §5.1.6:
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAnOutOfRangeGcmParameterAsInvalid = false;

    /// <summary>False while <c>C_EncryptInit(CKM_AES_CTR)</c> with <c>ulCounterBits</c> 0 or 129 answers
    /// <c>CKR_HOST_MEMORY</c> (the same <c>AES_CreateContext</c> failure). PKCS#11 v3.2 §6.11.2:
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAnOutOfRangeCtrCounterWidthAsInvalid = false;

    /// <summary>False while <c>C_Encrypt(CKM_AES_CTR)</c> under a 2-bit counter starting at 1 refuses three blocks with
    /// <c>CKR_DATA_LEN_RANGE</c>: freebl's <c>CTR_Update</c> (<c>lib/freebl/ctr.c</c>) allows at most 2^counterBits - 2
    /// blocks, wherever the counter starts. PKCS#11 v3.2 §6.11.3 gives this very example: "only 3 blocks of data can be
    /// processed". Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRunsTheCtrBlocksItsCounterAllows = false;

    /// <summary>False while <c>C_SignInit</c> with <c>CKM_SHA256_HMAC_GENERAL</c> or <c>CKM_AES_CMAC_GENERAL</c>
    /// answers <c>CKR_MECHANISM_PARAM_INVALID</c> for every MAC length, 16 (8) included: <c>sftk_doMACInit</c> hands
    /// the <c>_GENERAL</c> mechanism to <c>sftk_MAC_InitRaw</c> (<c>lib/softoken/sftkhmac.c</c>), which knows only the
    /// full-length ones. Both are advertised with <c>CKF_SIGN</c>. PKCS#11 v3.2 §6.22.3, §6.14.3. Reported upstream by
    /// others: bugzilla.mozilla.org bug 1814513.</summary>
    public const bool NssRunsTheGeneralLengthMacs = false;

    /// <summary>False while <c>C_GenerateKey(CKM_GENERIC_SECRET_KEY_GEN)</c> makes a key of <c>ulMaxKeySize / 8 + 1</c>
    /// bytes: softoken reports <c>ulMaxKeySize</c> 32 and takes 5 bytes. PKCS#11 v3.2 §6.8.3 gives the sizes in bits;
    /// §4.1, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>.
    /// Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssBoundsAGenericSecretByItsMaximum = false;

    /// <summary>False while <c>C_DigestKey</c> of an EC private key answers <c>CKR_KEY_TYPE_INCONSISTENT</c>. PKCS#11
    /// v3.2 §5.12.4 digests "the value of a secret key", and §5.1.6 has a key that cannot be digested answer
    /// <c>CKR_KEY_INDIGESTIBLE</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesToDigestAPrivateKeyAsIndigestible = false;

    /// <summary>False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> with a peer value that is no point on the curve
    /// answers <c>CKR_ARGUMENTS_BAD</c> (1 KiB) or <c>CKR_KEY_SIZE_RANGE</c> (a DER OCTET STRING whose length byte
    /// promises more than follows). PKCS#11 v3.2 §6.3.16, §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Not yet reported
    /// upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAMalformedEcdhPeerAsInvalid = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_DH_PKCS_DERIVE)</c> answers <c>CKR_HOST_MEMORY</c> (freebl's DH_Derive refusing
    /// it, mapped so in sftk_DeriveKey) for a peer value of 0, 1, p − 1, p or p + 1 on the RFC 3526 2048-bit group; an
    /// empty one too. Each is refused and makes no key. PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>, or
    /// <c>CKR_PUBLIC_KEY_INVALID</c> for the other party's public key. Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.DhPeerOutOfRange_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssRefusesAnOutOfRangeDhPeerAsInvalid = false;

    /// <summary>The code an out-of-range DH peer answers while <see cref="NssRefusesAnOutOfRangeDhPeerAsInvalid"/> is false, or null for the spec's.</summary>
    public static CKR? DhPeerAnswer(string peer) => NssRefusesAnOutOfRangeDhPeerAsInvalid ? null : CKR.CKR_HOST_MEMORY;

    /// <summary>False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> on P-256 for a generic secret with
    /// <c>CKA_VALUE_LEN</c> 33, one byte more than the secret, answers <c>CKR_OK</c>. PKCS#11 v3.2 §6.3.17 (the
    /// mechanism only truncates), §4.1, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or
    /// <c>CKR_KEY_SIZE_RANGE</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAnEcdhValueLenAboveTheSecret = false;

    /// <summary>False while <c>C_SignInit(CKM_SHA256_RSA_PKCS_PSS)</c> takes an <c>sLen</c> of 2^32 + 32 and
    /// <c>C_Sign</c> signs (the length is narrowed to 32 bits). PKCS#11 v3.2 §6.1.9, §5.1.6:
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>. Fixed upstream in mozilla/nss commit b99d439f7 (Bugzilla bug 2097357), not
    /// yet in the pinned version.</summary>
    public const bool NssRefusesAnOutOfRangePssParameterAsInvalid = false;

    /// <summary>False while <c>C_SetOperationState</c> of a saved SHA-256 digest state cut by its last byte answers
    /// <c>CKR_OK</c>. PKCS#11 v3.2 §5.6.7: <c>CKR_SAVED_STATE_INVALID</c>. Not yet reported upstream (NSS
    /// Bugzilla).</summary>
    public const bool NssChecksTheLengthOfARestoredState = false;

    /// <summary>False while <c>C_SetOperationState</c> of a saved SHA-256 digest state with an encryption or
    /// authentication key handle, which a digest does not use, answers <c>CKR_OK</c>. PKCS#11 v3.2 §5.1.6, §5.6.7:
    /// <c>CKR_KEY_NOT_NEEDED</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAKeyNotNeeded = false;

    /// <summary>False while <c>C_Verify(CKM_RSA_X_509)</c> of <c>m[1..]</c> under a signature over a full 256-byte
    /// block <c>m</c> whose top byte is not zero answers <c>CKR_OK</c>: the data is compared with the recovered block's
    /// trailing bytes only. PKCS#11 v3.2 §6.1.12 converts the data to an integer, so only leading zero bytes may be
    /// left out; §5.15.2: <c>CKR_SIGNATURE_INVALID</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssVerifiesRawRsaOverTheWholeBlock = false;

    /// <summary>False while <c>C_Verify(CKM_RSA_X_509)</c> of 257 bytes under a 2048-bit key answers
    /// <c>CKR_DEVICE_ERROR</c>. PKCS#11 v3.2 §6.1.12 (Table 45: at most k bytes) and §5.15.2:
    /// <c>CKR_DATA_LEN_RANGE</c>, or <c>CKR_SIGNATURE_INVALID</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesOverlongRawRsaVerifyData = false;

    /// <summary>False while <c>C_Sign(CKM_RSA_X_509)</c> of 257 bytes under a 2048-bit key answers
    /// <c>CKR_DEVICE_ERROR</c>, as its <c>C_Verify</c> does (<see cref="NssRefusesOverlongRawRsaVerifyData"/>). PKCS#11
    /// v3.2 §6.1.12 (Table 45: at most k bytes) and §5.1.6: <c>CKR_DATA_LEN_RANGE</c>. Not yet reported upstream (NSS
    /// Bugzilla). NssQuirkTests.OverlongRawRsaSign_QuirkStillPresent fails once it is fixed.</summary>
    public const bool NssRefusesOverlongRawRsaSignData = false;

    /// <summary>False while a key derived (<c>CKM_HKDF_DERIVE</c>, <c>CKM_ECDH1_DERIVE</c>) sensitive from a base whose
    /// <c>CKA_ALWAYS_SENSITIVE</c> is TRUE reports <c>CKA_ALWAYS_SENSITIVE</c> FALSE. PKCS#11 v3.2 §6.62.3 and §6.3.17:
    /// the derived key's <c>CKA_ALWAYS_SENSITIVE</c> is its <c>CKA_SENSITIVE</c> when the base's is TRUE. Not yet
    /// reported upstream (NSS Bugzilla).</summary>
    public const bool NssDerivesTheSensitivityHistoryFromTheBase = false;

    /// <summary>False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with <c>CKA_VALUE_LEN</c> 2^32 + 1 answers
    /// <c>CKR_OK</c> (the length is narrowed to 32 bits). RFC 5869 caps the output at 255 hash lengths; PKCS#11 v3.2
    /// §6.62.3, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or
    /// <c>CKR_KEY_SIZE_RANGE</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesAnHkdfValueLenPastTheLimit = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with <c>prfHashMechanism</c> <c>CKM_SHA256_HMAC</c>, a MAC and
    /// not a digest, answers <c>CKR_OK</c> and makes a key; <c>CKM_AES_ECB</c> there is refused. PKCS#11 v3.2 §6.62.2
    /// makes prfHashMechanism "the base hash used for the HMAC", so §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c>. Not yet
    /// reported upstream (NSS Bugzilla). NssQuirkTests.HmacAsTheHkdfPrf_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssRefusesAnHmacAsTheHkdfPrf = false;

    /// <summary>False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> with a nine-byte
    /// <c>CKA_PUBLIC_EXPONENT</c> (2^64 + 65537) answers <c>CKR_ARGUMENTS_BAD</c>. PKCS#11 v3.2 §6.1.4: the exponent is
    /// copied from the template, or refused with <c>CKR_TEMPLATE_INCONSISTENT</c>. Not yet reported upstream (NSS
    /// Bugzilla).</summary>
    public const bool NssTakesOrRefusesALongRsaExponent = false;

    /// <summary>False while <c>C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)</c> with <c>CKA_MODULUS_BITS</c> 2^32 +
    /// 2048 makes a 2048-bit key (the length is narrowed to 32 bits); softoken reports <c>ulMaxKeySize</c> 2^32 - 1.
    /// PKCS#11 v3.2 §6.1.4, §5.1.6: a modulus above <c>ulMaxKeySize</c> is refused. Not yet reported upstream (NSS
    /// Bugzilla).</summary>
    public const bool NssRefusesAnRsaModulusPastTheMaximum = false;

    /// <summary>False while <c>CKA_ALWAYS_SENSITIVE</c> or <c>CKA_NEVER_EXTRACTABLE</c> in the template of
    /// <c>C_CreateObject</c> or <c>C_GenerateKey</c> is taken. PKCS#11 v3.2 §4.11 footnotes 2 and 4, §4.1.1 point 3:
    /// <c>CKR_ATTRIBUTE_READ_ONLY</c>. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesProvenanceAttributesInATemplate = false;

    /// <summary>False while <c>C_SetAttributeValue</c> of a new <c>CKA_EC_POINT</c> on an EC public key answers
    /// <c>CKR_OK</c>. PKCS#11 v3.2 §6.3.3 (no footnote 8), §4.1.2: <c>CKR_ATTRIBUTE_READ_ONLY</c>. Reported upstream by
    /// others: bugzilla.mozilla.org bug 2102147, which has the same cause.</summary>
    public const bool NssKeepsTheEcPointReadOnly = false;

    /// <summary>False while <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> with <c>CKA_UNIQUE_ID</c> in the private
    /// key's template makes the pair (softoken has no <c>CKA_UNIQUE_ID</c>). PKCS#11 v3.2 §4.4.1 (the token assigns it,
    /// it may not be given), §4.1.1 point 3: <c>CKR_ATTRIBUTE_READ_ONLY</c>. Not yet reported upstream (NSS
    /// Bugzilla).</summary>
    public const bool NssRefusesAUniqueIdInATemplate = false;

    /// <summary>False while softoken has no <c>CKA_COPYABLE</c>: an object created without it has none to read, and one
    /// created with <c>CKA_COPYABLE</c> FALSE lets <c>C_SetAttributeValue</c> set it back to TRUE. PKCS#11 v3.2 §4.4,
    /// Table 19: <c>CKA_COPYABLE</c> defaults to TRUE and "can't be set to TRUE once it is set to FALSE". The
    /// storage-controls case reads CKA_COPYABLE with CKA_MODIFIABLE and CKA_DESTROYABLE, so its other two checks do not
    /// run here either. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssHasCkaCopyable = false;

    /// <summary>False while malformed attribute values are taken: <c>C_CreateObject</c> of a data object with a 4-byte
    /// <c>CKA_TOKEN</c>, a <c>{NULL, 1}</c> <c>CKA_TOKEN</c> or a <c>{NULL, 16}</c> <c>CKA_VALUE</c> answers
    /// <c>CKR_OK</c>. PKCS#11 v3.2 §4.1.1 point 2: <c>CKR_ATTRIBUTE_VALUE_INVALID</c> (or <c>CKR_ARGUMENTS_BAD</c>).
    /// The searches with such values are handled as they should be. <c>C_SetAttributeValue</c> of a generic secret's
    /// <c>CKA_SIGN</c> as 4 bytes answers <c>CKR_OK</c> too (its <c>CKA_TOKEN</c> and <c>CKA_CLASS</c> are refused as
    /// read-only). Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesMalformedAttributeValues = false;

    /// <summary>False while a template's <c>CKA_CLASS</c> and <c>CKA_KEY_TYPE</c> are not checked against the mechanism
    /// or each other: <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> with <c>CKK_GENERIC_SECRET</c> or <c>CKO_DATA</c>,
    /// <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c> with <c>CKK_RSA</c> for the private key or <c>CKO_PRIVATE_KEY</c>
    /// for the public one, and <c>C_CreateObject</c> of a <c>CKO_SECRET_KEY</c> of type <c>CKK_EC</c> answer
    /// <c>CKR_OK</c>. PKCS#11 v3.2 §5.18.1, §5.18.2, §4.1.1 point 5: <c>CKR_TEMPLATE_INCONSISTENT</c>. A private key of
    /// type <c>CKK_AES</c> is refused as it should be. Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssChecksTheTemplatesClassAndKeyType = false;

    /// <summary>False while <c>C_DeriveKey(CKM_HKDF_DERIVE)</c> with a template asking for <c>CKO_DATA</c> answers
    /// <c>CKR_TEMPLATE_INCOMPLETE</c>, though nothing is missing. PKCS#11 v3.2 §6.62.3 (the mechanism contributes a
    /// secret key's class), §4.1.1 point 5: <c>CKR_TEMPLATE_INCONSISTENT</c> (or <c>CKR_ATTRIBUTE_VALUE_INVALID</c>).
    /// Not yet reported upstream (NSS Bugzilla).</summary>
    public const bool NssRefusesADataObjectFromHkdfAsInconsistent = false;

    /// <summary>
    /// False while softoken does not enforce a wrapping key's templates: <c>C_WrapKey</c> under a KEK whose
    /// <c>CKA_WRAP_TEMPLATE</c> asks for <c>CKA_SENSITIVE = TRUE</c> wraps a non-sensitive key, and <c>C_UnwrapKey</c>
    /// under a KEK whose <c>CKA_UNWRAP_TEMPLATE</c> fixes an attribute makes a key with a template that contradicts it.
    /// PKCS#11 v3.2 §4.8: the wrap template must match the key to be wrapped, and the unwrap template is applied to the
    /// unwrapped key, a conflict being <c>CKR_TEMPLATE_INCONSISTENT</c>. Seen on NSS 3.132 and 3.133. Not yet reported
    /// upstream (NSS Bugzilla).
    /// </summary>
    public const bool NssEnforcesTheKekTemplates = false;

    /// <summary>Gate for the KEK template cases: see <see cref="NssEnforcesTheKekTemplates"/>.</summary>
    public static bool KekTemplateEnforcementAvailable => NssAvailable && NssEnforcesTheKekTemplates;

    /// <summary>
    /// False while softoken refuses a <c>CKM_AES_CBC</c> <c>C_EncryptUpdate</c> whose input is not whole blocks, with
    /// <c>CKR_DATA_LEN_RANGE</c>, where the other tokens hold the partial block back for the next update. Only the
    /// whole message must be whole blocks; a caller streaming through <c>AesPkcs11</c> on NSS needs a buffer that is a
    /// multiple of 16 bytes. Seen on NSS 3.132 and 3.133. Not yet reported upstream (NSS Bugzilla).
    /// </summary>
    public const bool NssBuffersAPartialCbcBlock = false;

    /// <summary>Gate for the CBC stream-piece cases: see <see cref="NssBuffersAPartialCbcBlock"/>.</summary>
    public static bool PartialCbcBlockAvailable => NssAvailable && NssBuffersAPartialCbcBlock;

    /// <summary>Gate for the out-of-range AES-CTR counter width case: see <see cref="NssRefusesAnOutOfRangeCtrCounterWidthAsInvalid"/>.</summary>
    public static bool CtrCounterWidthRefusalAvailable => NssAvailable && NssRefusesAnOutOfRangeCtrCounterWidthAsInvalid;

    /// <summary>Gate for the AES-CTR counter overflow case: see <see cref="NssRunsTheCtrBlocksItsCounterAllows"/>.</summary>
    public static bool CtrBlockCountAvailable => NssAvailable && NssRunsTheCtrBlocksItsCounterAllows;

    /// <summary>Gate for the general-length MAC case: see <see cref="NssRunsTheGeneralLengthMacs"/>.</summary>
    public static bool GeneralLengthMacAvailable => NssAvailable && NssRunsTheGeneralLengthMacs;

    /// <summary>
    /// False while <c>CKM_MD2_HMAC</c> is RFC 2104 with a 64-byte block where MD2's is 16 (RFC 1319): freebl defines
    /// <c>MD2_BLOCK_LENGTH</c> as 64 (<c>lib/freebl/blapit.h</c>), and softoken's HMAC pads the key to it. Seen on NSS
    /// 3.51 and the pinned NSS (CI run 43527188047). Reported upstream by others: bugzilla.mozilla.org bug 160161,
    /// closed in 2022 on the belief that HMAC-MD2 had been removed. NssQuirkTests.Md2HmacBlockLength_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool NssRunsMd2HmacOverItsBlockSize = false;

    /// <summary>Why NSS's HMAC of a hash family departs from RFC 2104: see <see cref="NssRunsMd2HmacOverItsBlockSize"/>.</summary>
    public static string? HmacNotRfc2104Because(string family) =>
        !NssRunsMd2HmacOverItsBlockSize && family == "MD2" ? "NSS pads an HMAC-MD2 key to a 64-byte block, not MD2's 16" : null;

    /// <summary>
    /// False while <c>CKA_VALUE_LEN</c> of a key <c>CKM_CAMELLIA_KEY_GEN</c> makes cannot be read
    /// (<c>C_GetAttributeValue</c> refuses it), where an AES or generic secret key made the same way gives its length.
    /// Softoken takes the length from the template without keeping it as an attribute (<c>lib/softoken/pkcs11c.c</c>,
    /// <c>NSC_GenerateKey</c>). PKCS#11 v3.2 lists <c>CKA_VALUE_LEN</c> among a Camellia key's attributes. Seen on NSS
    /// 3.51 and the pinned NSS (CI run 43527188047). Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.CamelliaValueLen_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssReadsAGeneratedCamelliaKeysLength = false;

    /// <summary>
    /// False while <c>CKM_EXTRACT_KEY_FROM_KEY</c> refuses, with <c>CKR_MECHANISM_PARAM_INVALID</c>, an extraction that
    /// runs past the end of the base key: softoken requires the start byte plus the derived length (plus one byte when
    /// the start bit is not on a byte boundary) to fit in the base key (<c>lib/softoken/pkcs11c.c</c>). PKCS#11 v3.2
    /// wraps around the end of the base key. Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.ExtractKeyFromKeyWrap_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssExtractsAroundTheEndOfTheKey = false;

    /// <summary>
    /// False while a session key softoken generates has no <c>CKA_KEY_GEN_MECHANISM</c>: <c>C_GetAttributeValue</c>
    /// refuses it, as softoken keeps the attribute only as a column of its token database (<c>lib/softoken/sdb.c</c>,
    /// <c>sftkdb.c</c>) and never sets it on a key it makes. PKCS#11 v3.2: the attribute names the mechanism that
    /// generated the key. Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.GeneratedKeyMechanism_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssRecordsAGeneratedKeysMechanism = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_AES_ECB_ENCRYPT_DATA)</c> and <c>C_DeriveKey(CKM_AES_CBC_ENCRYPT_DATA)</c> of a
    /// 32-byte AES key from 16 bytes of data answer <c>CKR_MECHANISM_PARAM_INVALID</c>, and make no key. PKCS#11 v3.2,
    /// "Key derivation by data encryption": "If the data is too short to make the requested key then the mechanism
    /// returns CKR_DATA_LEN_RANGE". Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.ShortEncryptData_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssRefusesShortEncryptDataAsDataLenRange = false;

    /// <summary>Gate for the short encrypt-data derivation case: see <see cref="NssRefusesShortEncryptDataAsDataLenRange"/>.</summary>
    public static bool ShortEncryptDataRefusalAvailable => NssAvailable && NssRefusesShortEncryptDataAsDataLenRange;

    /// <summary>
    /// False while <c>C_Sign(CKM_DSA)</c> signs a digest of a length PKCS#11 v3.2 does not give the mechanism's input
    /// (33 bytes, under a 2048/256 key) with <c>CKR_OK</c>, and its signature verifies over the digest's first 32
    /// bytes: the digest is cut to the subprime's length. PKCS#11 v3.2, "DSA without hashing" (Table "DSA: Key And Data
    /// Length"): 20, 28, 32, 48 or 64 bytes; §5.1.6: <c>CKR_DATA_LEN_RANGE</c>. Not yet reported upstream (NSS
    /// Bugzilla). NssQuirkTests.DsaDigestLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssHoldsDsaToItsDigestLengths = false;

    /// <summary>Gate for the CKM_DSA digest length case: see <see cref="NssHoldsDsaToItsDigestLengths"/>.</summary>
    public static bool DsaDigestLengthAvailable => NssAvailable && NssHoldsDsaToItsDigestLengths;

    /// <summary>
    /// False while <c>C_GetOperationState</c> during a signature (<c>CKM_ECDSA_SHA256</c>, after a <c>C_SignUpdate</c>)
    /// answers <c>CKR_OPERATION_NOT_INITIALIZED</c>: <c>NSC_GetOperationState</c> in <c>lib/softoken/pkcs11c.c</c>
    /// looks for a digest context only. PKCS#11 v3.2 §5.6.6: a state the module cannot save is
    /// <c>CKR_STATE_UNSAVEABLE</c>; <c>CKR_OPERATION_NOT_INITIALIZED</c> says no operation is active. Not yet reported
    /// upstream (NSS Bugzilla). NssQuirkTests.SigningStateUnsaveable_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssReportsASigningStateAsUnsaveable = false;

    /// <summary>Gate for the signing state case: see <see cref="NssReportsASigningStateAsUnsaveable"/>.</summary>
    public static bool SigningStateAvailable => NssAvailable && NssReportsASigningStateAsUnsaveable;

    /// <summary>
    /// False while <c>C_CreateObject</c> of DSA domain parameters (<c>CKO_DOMAIN_PARAMETERS</c>, <c>CKK_DSA</c>, with
    /// <c>CKA_PRIME</c>, <c>CKA_SUBPRIME</c> and <c>CKA_BASE</c> of 2048/256 parameters a DSA key pair is generated
    /// over) answers <c>CKR_FUNCTION_FAILED</c>: without the vendor <c>CKA_NSS_PQG_SEED</c>,
    /// <c>sftk_handleDSAParameterObject</c> in <c>lib/softoken/pkcs11.c</c> calls <c>PQG_VerifyParams</c> with no
    /// verification data, which <c>lib/freebl/pqg.c</c> refuses as invalid arguments whatever the parameters. PKCS#11
    /// v3.2, "DSA domain parameter objects": those three attributes make them. Not yet reported upstream (NSS
    /// Bugzilla). NssQuirkTests.DsaDomainParameters_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssMakesDsaDomainParametersFromTheirValues = false;

    /// <summary>Gate for the DSA domain parameter case: see <see cref="NssMakesDsaDomainParametersFromTheirValues"/>.</summary>
    public static bool DsaDomainParametersAvailable => NssAvailable && NssMakesDsaDomainParametersFromTheirValues;

    /// <summary>Gate for the short attribute buffer case: see <see cref="NssChecksTheAttributeBufferLength"/>.</summary>
    public static bool AttributeBufferLengthAvailable => NssAvailable && NssChecksTheAttributeBufferLength;

    /// <summary>Gate for the one-short mechanism list case: see <see cref="NssChecksTheMechanismListLength"/>.</summary>
    public static bool MechanismListLengthAvailable => NssAvailable && NssChecksTheMechanismListLength;

    /// <summary>Gate for the C_SignRecover usage case: see <see cref="NssChecksCkaSignRecover"/>.</summary>
    public static bool SignRecoverUsageRefusalAvailable => NssAvailable && NssChecksCkaSignRecover;

    /// <summary>Gate for the KEM usage cases: see <see cref="NssChecksTheKemUsageAttributes"/>.</summary>
    public static bool KemUsageRefusalAvailable => NssAvailable && NssChecksTheKemUsageAttributes;

    /// <summary>Gate for the CKA_DERIVE usage case: see <see cref="NssChecksCkaDerive"/>.</summary>
    public static bool DeriveUsageRefusalAvailable => NssAvailable && NssChecksCkaDerive;

    /// <summary>Gate for the private-key C_DigestKey case: see <see cref="NssRefusesToDigestAPrivateKeyAsIndigestible"/>.</summary>
    public static bool PrivateKeyDigestRefusalAvailable => NssAvailable && NssRefusesToDigestAPrivateKeyAsIndigestible;

    /// <summary>Gate for the raw RSA leading-bytes case: see <see cref="NssVerifiesRawRsaOverTheWholeBlock"/>.</summary>
    public static bool RawRsaWholeBlockVerifyAvailable => NssAvailable && NssVerifiesRawRsaOverTheWholeBlock;

    /// <summary>Gate for the over-long raw RSA verify case: see <see cref="NssRefusesOverlongRawRsaVerifyData"/>.</summary>
    public static bool OverlongRawRsaVerifyAvailable => NssAvailable && NssRefusesOverlongRawRsaVerifyData;

    /// <summary>Gate for the over-long raw RSA sign case: see <see cref="NssRefusesOverlongRawRsaSignData"/>.</summary>
    public static bool OverlongRawRsaSignAvailable => NssAvailable && NssRefusesOverlongRawRsaSignData;

    /// <summary>Gate for the RSA-OAEP unwrap length case: see <see cref="NssRefusesAShortCiphertextAsEncryptedDataLenRange"/>.</summary>
    public static bool WrappedKeyLenRangeAvailable => NssAvailable && NssRefusesAShortCiphertextAsEncryptedDataLenRange;

    /// <summary>Gate for the derived-key history case: see <see cref="NssDerivesTheSensitivityHistoryFromTheBase"/>.</summary>
    public static bool DerivedKeyHistoryAvailable => NssAvailable && NssDerivesTheSensitivityHistoryFromTheBase;

    /// <summary>Gate for the provenance-attribute template case: see <see cref="NssRefusesProvenanceAttributesInATemplate"/>.</summary>
    public static bool ProvenanceTemplateRefusalAvailable => NssAvailable && NssRefusesProvenanceAttributesInATemplate;

    /// <summary>Gate for the CKA_COPYABLE cases: see <see cref="NssHasCkaCopyable"/>.</summary>
    public static bool CopyableAvailable => NssAvailable && NssHasCkaCopyable;

    /// <summary>
    /// False while <c>C_EncryptInit</c> or <c>C_DecryptInit(CKM_AES_GCM)</c> with a NULL <c>pIv</c> behind a
    /// non-zero <c>ulIvLen</c>, or a NULL <c>pAAD</c> behind a non-zero <c>ulAADLen</c>, ends the test process with
    /// SIGSEGV: <c>sftk_CryptInit</c> in <c>lib/softoken/pkcs11c.c</c> hands both pointers on unchecked, and
    /// freebl's <c>gcm_InitCounter</c> (<c>lib/freebl/gcm.c</c>) copies the IV and hashes the AAD from them.
    /// PKCS#11 v3.2 §6.13.2 lets <c>pAAD</c> be NULL only when <c>ulAADLen</c> is 0, and §5.1.6 has invalid
    /// parameters refused (<c>CKR_MECHANISM_PARAM_INVALID</c>, or <c>CKR_ARGUMENTS_BAD</c>). Confirmed by running
    /// each row alone at the pinned 34716626 (exit code 139). Not yet reported upstream.
    /// </summary>
    public const bool NssSurvivesANullGcmPointer = false;

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY)</c> takes an EC private key as the second key: the
    /// derived key holds the private scalar after the base key's bytes. The mechanism concatenates "two existing secret
    /// keys" (PKCS#11 v3.2 §6.43.4), so a readable result gives the private key away
    /// (BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused). An RSA private key is refused. After
    /// pkcs11-check's test_private_key_as_second_key_is_refused (0.3.1). Not yet reported upstream.
    /// NssQuirkTests.PrivateSecondKey_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssRefusesAPrivateSecondKey = false;

    /// <summary>
    /// False while <c>C_DeriveKey</c> takes a key whose <c>CKA_DERIVE</c> is FALSE as the second key of
    /// <c>CKM_CONCATENATE_BASE_AND_KEY</c> or as the salt key of <c>CKM_HKDF_DERIVE</c>: only the base key's flag is checked.
    /// CKA_DERIVE is "CK_TRUE if key supports key derivation" (PKCS#11 v3.2 §4.8, Table 26)
    /// (BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused). Not yet reported upstream.
    /// NssQuirkTests.ParameterKeyWithDeriveFalse_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssChecksTheParameterKeysDerive = false;

    /// <summary>
    /// False while a key's own <c>CKA_ALLOWED_MECHANISMS</c> is not enforced: a key whose list names another mechanism,
    /// or is empty, still encrypts, signs, derives, wraps and unwraps with the one it leaves out, and the list reads
    /// back as set. PKCS#11 v3.2 §4.8 Table 26: the list names the mechanisms "allowed to be used with this key"
    /// (KeyCapabilityEnforcementTestCases.Assert_AllowedMechanisms_AreEnforced). A copy may also change the list
    /// (ObjectConformanceTestCases.Assert_CopyObject_CannotMakeThatChange), which §4.1.3 forbids. Reported upstream by
    /// others: bugzilla.mozilla.org bug 1981031. NssQuirkTests.KeysAllowedMechanisms_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool NssEnforcesTheKeysAllowedMechanisms = false;

    /// <summary>
    /// False while <c>C_WrapKey</c> wraps a key whose <c>CKA_WRAP_WITH_TRUSTED</c> is TRUE under a KEK that is not
    /// <c>CKA_TRUSTED</c>: such a key "can only be wrapped with a wrapping key that has CKA_TRUSTED set to CK_TRUE" (PKCS#11
    /// v3.2 §4.8 Table 30), so the flag guards nothing
    /// (ObjectConformanceTestCases.Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey). pkcs11-check 8df40df3 found
    /// the same. Not yet reported upstream. NssQuirkTests.WrapWithTrusted_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssHoldsAWrapWithTrustedKeyToATrustedKek = false;

    /// <summary>
    /// False while a destroyed key's handle as C_WrapKey's wrapping key or C_UnwrapKey's unwrapping key answers
    /// <c>CKR_KEY_HANDLE_INVALID</c>. PKCS#11 v3.2 §5.1.6 and §5.18 give <c>CKR_WRAPPING_KEY_HANDLE_INVALID</c> for C_WrapKey's wrapping key,
    /// <c>CKR_UNWRAPPING_KEY_HANDLE_INVALID</c> for C_UnwrapKey's and <c>CKR_KEY_HANDLE_INVALID</c> for the key wrapped and
    /// the derive base key; nothing is made either way, and the library raises <c>Pkcs11ObjectException</c> for all of them. Not yet reported upstream.
    /// NssQuirkTests.DestroyedKeyRole_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssNamesADestroyedKeysRole = false;

    /// <summary>The code a destroyed key's handle in <paramref name="role"/> answers while <see cref="NssNamesADestroyedKeysRole"/> is false, or null for the spec's.</summary>
    public static CKR? DestroyedKeyAnswer(string role) => NssNamesADestroyedKeysRole ? null : role switch
    {
        "C_WrapKey wrapping key" => CKR.CKR_KEY_HANDLE_INVALID,
        "C_UnwrapKey unwrapping key" => CKR.CKR_KEY_HANDLE_INVALID,
        _ => null,
    };

    /// <summary>
    /// False while <c>C_CreateObject</c> stores a P-256 or P-521 public key whose <c>CKA_EC_PARAMS</c> OID claims a
    /// byte more than follows (06 09 for P-256's eight bytes); it reads back as given. An unknown, truncated or
    /// unterminated OID it refuses. PKCS#11 v3.2 §4.1.1: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Not yet reported upstream
    /// (NSS Bugzilla). NssQuirkTests.EcParamsDerLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssChecksTheDerLengthOfCkaEcParams = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an ML-KEM-768 or ML-DSA-65 public or private key whose <c>CKA_VALUE</c>
    /// is one byte short or long, or is labelled with another parameter set's <c>CKA_PARAMETER_SET</c>. FIPS 203 §8 and
    /// FIPS 204 §4 fix the lengths; PKCS#11 v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Not yet reported upstream
    /// (NSS Bugzilla). NssQuirkTests.PqcKeyOfTheWrongLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssChecksTheLengthOfAPqcKey = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an Ed25519 public key whose bare <c>CKA_EC_POINT</c> decodes to no
    /// point (y = 2), or is the small-order identity. PKCS#11 v3.2 §4.1.1 and §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>.
    /// Not yet reported upstream (NSS Bugzilla). NssQuirkTests.EdwardsPointOffTheCurve_QuirkStillPresent fails once it
    /// is fixed.
    /// </summary>
    public const bool NssChecksAnImportedEdwardsPointIsOnTheCurve = false;

    public NssBackendFixture()
    {
        string? libPath = Settings.NssLibraryPath ?? BuiltLibraryPath();
        if (libPath is null || !File.Exists(libPath))
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = libPath;
        Library = Pkcs11Library.Load(libPath, new Pkcs11LibraryOptions { ModuleParameters = Settings.NssModuleParameters });
        try
        {
            Pkcs11Slot found = Library.GetSlotList()
                .FirstOrDefault(s => s.GetTokenInfo().Label.TrimEnd() == TokenLabel)
                ?? throw new InvalidOperationException(
                    $"NSS token '{TokenLabel}' did not appear in the slot list.");
            SlotId = (NativeCULong)found.SlotId.Value;
            SupportedMechanisms = new HashSet<CKM>(found.GetMechanismList());
            SupportsMessageApi = Library.LowLevelLibrary!.IsMessageApiSupported;
            SoftokenVersion = found.GetSlotInfo().HardwareVersion;
        }
        catch
        {
            Library.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        try { Library?.Dispose(); } catch { /* best-effort */ }
    }

    /// <summary>Path to the softoken staged next to the test assembly by the BuildNss target,
    /// or null when it is absent.</summary>
    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        string candidate = Path.Join(
            asmDir, "runtimes", SoftHsmBackendFixture.GetRid(), "native", "nss", "libsoftokn3.so");
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>False while <c>C_DeriveKey(CKM_ECDH1_DERIVE)</c> for a generic secret with a <c>CKA_VALUE_LEN</c> of
    /// CK_ULONG_MAX, or of CK_ULONG_MAX / 8 + 1, answers <c>CKR_HOST_MEMORY</c>; it makes no key. PKCS#11 v3.2 §6.3.17,
    /// §4.1, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>, <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>.
    /// Not yet reported upstream (NSS Bugzilla). NssQuirkTests.HugeEcdhKeyLength_QuirkStillPresent fails once it is
    /// fixed.</summary>
    public const bool NssRefusesAHugeEcdhKeyLengthAsInvalid = false;

    /// <summary>False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a 16-byte AES key's blob with a template naming
    /// <c>CKA_VALUE_LEN</c> 32 answers <c>CKR_OK</c> and makes a 16-byte AES key. PKCS#11 v3.2 §5.18.4, §4.1:
    /// <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or a template code, making nothing (BL-219). Not yet reported upstream (NSS
    /// Bugzilla). NssQuirkTests.UnwrapAsAnotherLength_QuirkStillPresent fails once it is fixed.</summary>
    public const bool NssChecksAnUnwrappedKeysLength = false;

    /// <summary>False while <c>C_GenerateKey(CKM_AES_KEY_GEN)</c> and <c>C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)</c>
    /// take a 4-byte <c>CKA_TOKEN</c>, a CK_BBOOL of one byte, and make the key. PKCS#11 v3.2 §4.1.1 point 2:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.OverlongKeyGenBool_QuirkStillPresent fails once it is fixed.</summary>
    public const bool NssRefusesAnOverlongKeyGenBool = false;

    /// <summary>False while <c>C_SignInit</c> or <c>C_VerifyInit</c> with <c>CKM_SHA256_HMAC</c> or <c>CKM_AES_CMAC</c>
    /// and an RSA key may end the process: the softoken calls an uninitialised destroy function, and answers
    /// <c>CKR_KEY_SIZE_RANGE</c> or crashes depending on the heap (pkcs11-check 8df40df3). Not yet reported upstream
    /// (NSS Bugzilla). PKCS#11 v3.2 §5.1.6: <c>CKR_KEY_TYPE_INCONSISTENT</c>. No tripwire: the call that would show the
    /// fix can crash the test host.</summary>
    public const bool NssSurvivesAMacInitWithAnRsaKey = false;

    /// <summary>False while <c>C_SignInit</c> with <c>CKM_AES_MAC_GENERAL</c> or <c>CKM_DES3_MAC_GENERAL</c> and no
    /// parameter (a NULL <c>pParameter</c>, an <c>ulParameterLen</c> of 0) reads through the NULL: NSS 3.51 ends the
    /// process on x64, and pkcs11-check found current NSS doing so on arm64 (2a0e9982). Not yet reported upstream (NSS
    /// Bugzilla). PKCS#11 v3.2 §5.1.6: <c>CKR_MECHANISM_PARAM_INVALID</c> or <c>CKR_ARGUMENTS_BAD</c>. No tripwire: the
    /// call can crash the test host.</summary>
    public const bool NssSurvivesANullMacGeneralParameter = false;

    /// <summary>False while <c>NSC_GenerateKey</c> reads <c>CKA_VALUE_LEN</c> (and <c>CKA_KEY_TYPE</c>) as
    /// <c>*(CK_ULONG *)pValue</c> without checking <c>ulValueLen</c> (lib/softoken/pkcs11c.c): a 1-byte
    /// <c>CKA_VALUE_LEN</c> is read 7 bytes past its end, which AddressSanitizer reports as a heap-buffer-overflow. Not
    /// yet reported upstream (NSS Bugzilla). PKCS#11 v3.2 §4.1.1 point 2: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. No
    /// tripwire: outside AddressSanitizer the answer depends on the bytes past the value.</summary>
    public const bool NssChecksAKeyGenUlongLength = false;

    // === Nested template read-back ===

    /// <summary>
    /// False while softoken keeps <c>CKA_WRAP_TEMPLATE</c>, <c>CKA_UNWRAP_TEMPLATE</c> and <c>CKA_DERIVE_TEMPLATE</c>
    /// as the opaque bytes of the creating call's <c>CK_ATTRIBUTE</c> array (the attributes are in <c>sdb.c</c>'s list,
    /// with no handling of their members): a read back gives the members' types and lengths, but writes no member
    /// value, and hands back the creating call's <c>pValue</c> pointers, long freed. PKCS#11 v3.2 §5.7.5: each member's
    /// value is copied into the caller's buffer. The read ignores those pointers (it restores its own), so the values
    /// read as zeros, a member's buffer too small for it is not reported (<c>CKR_OK</c>), and a search by the template,
    /// whose bytes hold the searching call's own pointers, finds nothing. Not yet reported upstream (NSS Bugzilla).
    /// </summary>
    public const bool NssReadsBackANestedTemplate = false;

    /// <summary>Gate for the nested template read-back cases: see <see cref="NssReadsBackANestedTemplate"/>.</summary>
    public static bool NestedTemplateReadBackAvailable => NssAvailable && NssReadsBackANestedTemplate;

    // === C_*Init with a NULL mechanism (BL-225) ===

    /// <summary>
    /// False while NSS softoken, bound through its v3.x interface, answers a C_*Init with a NULL mechanism, which
    /// PKCS#11 v3.0 and later define as ending the active operation of that kind, with CKR_OPERATION_ACTIVE for a
    /// digest and CKR_MECHANISM_PARAM_INVALID for the others, and leaves the operation active. Not yet reported
    /// upstream (NSS Bugzilla). NSS dereferences the NULL when no digest is active, so the case runs only with one
    /// active. Pinned by <c>NssQuirkTests.NullMechanismInit_QuirkStillPresent</c>.
    /// </summary>
    public const bool NssEndsAnOperationOnANullMechanism = false;

    /// <summary>Gate for <c>OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation</c>: see
    /// <see cref="NssEndsAnOperationOnANullMechanism"/>.</summary>
    public static bool NullMechanismInitAvailable => NssAvailable && NssEndsAnOperationOnANullMechanism;

    // === C_GetObjectSize of a handle that names nothing (BL-226) ===

    /// <summary>
    /// Not yet reported upstream (NSS Bugzilla). False while softoken's <c>NSC_GetObjectSize</c> is a stub that answers
    /// CKR_OK and a size of 0 for any handle, one that names no object included, where PKCS#11 v3.2 §5.7.4 has
    /// CKR_OBJECT_HANDLE_INVALID. Pinned by <c>NssQuirkTests.ObjectSizeOfNoObject_QuirkStillPresent</c>.
    /// </summary>
    public const bool NssChecksTheHandleInGetObjectSize = false;

    // === Updates in one buffer ===

    /// <summary>
    /// False while a <c>CKM_AES_CBC_PAD</c> or <c>CKM_DES3_CBC_PAD</c> <c>C_EncryptUpdate</c> whose output is its input
    /// buffer, as PKCS#11 v3.2 §5.8 allows, writes a wrong ciphertext and answers <c>CKR_OK</c> once the parts are not
    /// whole blocks: the same parts through separate buffers give the right one. Whole-block parts in one buffer, and
    /// the unpadded modes, are right. The data encrypted that way cannot be recovered. Not yet reported upstream (NSS
    /// Bugzilla).
    /// </summary>
    public const bool NssEncryptsACbcPadPartInPlace = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> of a private key with <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c>, with the template
    /// <c>{ CKA_PRIVATE = FALSE }</c>, answers <c>CKR_OK</c> and makes a public, always-authenticate copy:
    /// <c>NSC_CopyObject</c> (<c>lib/softoken/pkcs11.c</c>) checks each template attribute only
    /// against <c>sftk_modifyType</c>, and the copy only for <c>CKA_SENSITIVE</c>, so nothing weighs <c>CKA_PRIVATE</c> against
    /// <c>CKA_ALWAYS_AUTHENTICATE</c>. Current NSS and 3.51 (the v2.40 leg) both make the copy.
    /// <c>CKA_ALWAYS_AUTHENTICATE</c> "may only be set to CK_TRUE when CKA_PRIVATE is also CK_TRUE" (PKCS#11 v3.2 §4.10), and a
    /// copy template value "incompatible with other existing attributes of the object" fails with
    /// <c>CKR_TEMPLATE_INCONSISTENT</c>, creating nothing (§5.7.2)
    /// (ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused). Not yet reported upstream.
    /// NssQuirkTests.PublicAlwaysAuthenticateCopy_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssRefusesAPublicAlwaysAuthenticateCopy = false;

    /// <summary>
    /// False while <c>C_CopyObject</c> of an unextractable key with <c>CKA_EXTRACTABLE = TRUE</c> in its template makes
    /// an extractable copy: <c>NSC_CopyObject</c> (<c>lib/softoken/pkcs11.c</c>) checks only that <c>CKA_SENSITIVE</c>
    /// stays TRUE. PKCS#11 v3.2 §4.10: <c>CKA_EXTRACTABLE</c> can be changed from TRUE to FALSE, never back, so the
    /// copy is refused or stays unextractable. Not yet reported upstream (NSS Bugzilla).
    /// NssQuirkTests.CopyMadeExtractable_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool NssKeepsACopyUnextractable = false;

    /// <summary>
    /// False while <c>C_WrapKey</c> wraps a key whose <c>CKA_EXTRACTABLE</c> is FALSE, however it got so (made so,
    /// sensitive, cleared by <c>C_SetAttributeValue</c>, or a copy made so): <c>NSC_WrapKey</c>
    /// (<c>lib/softoken/pkcs11c.c</c>) never looks at the attribute, and the softoken never answers
    /// <c>CKR_KEY_UNEXTRACTABLE</c>. PKCS#11 v3.2 §5.18.6: the key to be wrapped MUST have <c>CKA_EXTRACTABLE</c> TRUE.
    /// Seen on 3.52 and later; 3.51 has no <c>CKM_AES_KEY_WRAP</c> (added in 3.52), so the case cannot run there. Not
    /// yet reported upstream (NSS Bugzilla). NssQuirkTests.WrapOfAnUnextractableKey_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool NssRefusesToWrapAnUnextractableKey = false;

    /// <summary>Gate for the unextractable wrap case: see <see cref="NssRefusesToWrapAnUnextractableKey"/>.</summary>
    public static bool UnextractableWrapRefusalAvailable => NssAvailable && NssRefusesToWrapAnUnextractableKey;

    /// <summary>Gate for the copy protection case: see <see cref="NssKeepsACopyUnextractable"/>.</summary>
    public static bool UnextractableCopyAvailable => NssAvailable && NssKeepsACopyUnextractable;
}

/// <summary>xUnit collection definition for the NSS softoken backend.</summary>
[CollectionDefinition("Nss")]
public sealed class NssBackendCollection : ICollectionFixture<NssBackendFixture> { }
