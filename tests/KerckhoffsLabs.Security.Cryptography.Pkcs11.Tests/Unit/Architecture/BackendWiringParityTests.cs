using System.Reflection;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Architecture;

/// <summary>
/// Guards the shared-case convention: a <c>*TestCases</c> class holds the logic, and each backend's thin wrapper
/// (<c>*Tests.SoftHsm2.cs</c>, <c>*Tests.Nss.cs</c>, ...) calls its <c>Assert_*</c> methods. A case a wrapper never
/// calls compiles, and every test that exists still passes, so a case left off a backend is coverage lost with no
/// signal. A case that does not apply to a backend gates itself at run time (<c>RequireMechanisms</c>, a fixture
/// quirk flag) and skips there: it is still wired. What may legitimately be left out is stated in the tables below,
/// each entry with its reason, and an entry the wiring no longer needs fails too, so the tables stay true.
/// </summary>
/// <remarks>
/// The wiring is read from the IL, not the source: a call from a wrapper's method, from a lambda in it or from a
/// method-group conversion all count, whatever the formatting. A class is a backend's wrapper when its name ends in
/// that backend's suffix (<see cref="TestCollectionConventionTests.BackendNameSuffixes"/>, minus pkcs11-mock, whose
/// classes test the mock's own contract rather than run the shared cases). <c>_Managed</c>, the in-process fake, is
/// held to parity only on the suites it wraps.
/// </remarks>
public sealed class BackendWiringParityTests
{
    private const string Managed = "Managed";

    /// <summary>Every native backend a shared suite runs on, unless <see cref="SuiteNotWired"/> says otherwise.</summary>
    private static readonly string[] Backends =
        [.. TestCollectionConventionTests.BackendNameSuffixes.Select(s => s.Collection).Where(c => c != "Mock")];

    // -----------------------------------------------------------------------------------------
    // The reviewed exceptions
    // -----------------------------------------------------------------------------------------

    /// <summary>A whole suite with no wrapper on these backends.</summary>
    private static readonly (string Suite, string[] Backends, string Reason)[] SuiteNotWired =
    [
        ("AesCcmPkcs11TestCases", ["Nss"],
            "NSS softoken has no CKM_AES_CCM."),
        ("AesCmacTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 has no CKM_AES_CMAC."),
        ("AesCtrParamsTestCases", ["WolfPkcs11"],
            "wolfPKCS11 has no CKM_AES_CTR."),
        ("DhDeriveTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 has no Diffie-Hellman."),
        ("DualFunctionTestCases", ["SoftHsm", "Nss", "OpenCryptoki", "Kryoptic", "BouncyHsm", "FreeHsm", "WolfPkcs11"],
            "Dual-function operations are optional (PKCS#11 v3.2 §5.13), and these fixtures do not opt in to SupportsDualFunctionCrypto."),
        ("HashPqcSignTestCases", ["Nss", "SoftHsm"],
            "No CKM_HASH_ML_DSA or CKM_HASH_SLH_DSA."),
        ("HkdfPkcs11TestCases", ["SoftHsm", "OpenCryptoki"],
            "No CKM_HKDF_DERIVE."),
        ("HkdfTestCases", ["SoftHsm", "OpenCryptoki"],
            "No CKM_HKDF_DERIVE."),
        ("HssTestCases", ["SoftHsm", "Nss", "OpenCryptoki", "Kryoptic", "CratonHsm", "FreeHsm", "WolfPkcs11", "Tpm2Pkcs11"],
            "Only BouncyHsm lists CKM_HSS."),
        ("IkeDeriveTestCases", ["SoftHsm", "OpenCryptoki"],
            "No CKM_IKE_PRF_DERIVE."),
        ("Pkcs5Pbkd2ReferenceVectorTestCases", ["SoftHsm", "OpenCryptoki"],
            "No CKM_PKCS5_PBKD2."),
        ("PqcImportTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 has no ML-DSA or SLH-DSA."),
        ("RawChaCha20TestCases", ["SoftHsm", "OpenCryptoki"],
            "No CKM_CHACHA20."),
        ("RawSalsa20TestCases", ["SoftHsm", "Nss", "OpenCryptoki", "Kryoptic", "CratonHsm", "FreeHsm", "Tpm2Pkcs11"],
            "No CKM_SALSA20: only BouncyHsm and wolfPKCS11 wrap the suite."),
        ("Sha3SignatureTestCases", ["Nss"],
            "NSS softoken has no CKM_ECDSA_SHA3_* or CKM_SHA3_*_RSA_PKCS_PSS."),
        ("Sha512TruncatedTestCases", ["Nss", "SoftHsm"],
            "No CKM_SHA512_224 or CKM_SHA512_256."),
        ("SignEdDsaContextTestCases", ["Nss", "WolfPkcs11", "Tpm2Pkcs11"],
            "No Ed25519ctx or Ed25519ph: NSS takes CKM_EDDSA without a parameter only (C_SignInit answers CKR_MECHANISM_PARAM_INVALID), and wolfPKCS11 and tpm2-pkcs11 have no CKM_EDDSA."),
        ("SignHashMlDsaTestCases", ["SoftHsm", "Nss", "CratonHsm", "WolfPkcs11", "Tpm2Pkcs11"],
            "No CKM_HASH_ML_DSA_SHA256."),
        ("SignMlDsaDeterministicHedgeTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 has no ML-DSA."),
        ("SlhDsaPkcs11TestCases", ["Nss"],
            "NSS softoken has no SLH-DSA."),
        ("Sp800108ChainedKdfTestCases", ["SoftHsm", "OpenCryptoki", "CratonHsm", "Tpm2Pkcs11"],
            "No SP 800-108 feedback or double-pipeline KDF."),
        ("TokenAdministrationTestCases", ["Nss", "OpenCryptoki", "WolfPkcs11", "Tpm2Pkcs11"],
            "The fixture has no scratch token (ScratchSlotId) to reinitialize."),
        ("WycheproofEcdsaTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 imports no EC public key (Tpm2Pkcs11ImportsPrivateAndEcKeys), and every vector group imports one."),
        ("WycheproofEdDsaTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 has no CKM_EDDSA."),
        ("WycheproofRsaPssTestCases", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 has no CKM_RSA_PKCS_PSS."),
    ];

    /// <summary>A case a backend's wrapper for its suite does not call.</summary>
    private static readonly (string Case, string[] Backends, string Reason)[] NotWired =
    [
        ("BclDifferentialTestCases.Assert_Hmac_MatchesBcl", ["Tpm2Pkcs11"],
            "tpm2-pkcs11 refuses some of the random HMAC keys at import: CKR_GENERAL_ERROR for 76- and 92-byte keys, CKR_ATTRIBUTE_VALUE_INVALID past the TPM's 128 bytes."),
        ("ECDsaPkcs11TestCases.Assert_Secp256k1_RPlusNPastTheField_ReturnsFalse", ["Kryoptic", "WolfPkcs11"],
            "No secp256k1: the public key import answers CKR_ATTRIBUTE_VALUE_INVALID, a code the case does not take as a missing curve."),
        ("ECDsaPkcs11TestCases.Assert_SignHash_OrderLongerThanField_RoundTrips", ["OpenCryptoki", "Tpm2Pkcs11"],
            "No secp160r1 or secp224k1, though both lie inside the CKM_EC_KEY_PAIR_GEN size range the module lists, so the case cannot skip."),
        ("ECDsaPkcs11TestCases.Assert_VerifyHash_DerSignature_OrderLongerThanField_Verifies", ["OpenCryptoki"],
            "No secp160r1 or secp224k1: the import answers CKR_FUNCTION_FAILED inside the CKM_ECDSA size range the module lists."),
        ("ECDsaPkcs11TestCases.Assert_VerifyHash_DerZeroSignature_ReturnsFalse", ["OpenCryptoki"],
            "No secp160r1: the import answers CKR_FUNCTION_FAILED inside the CKM_ECDSA size range the module lists."),
        ("ECDsaPkcs11TestCases.Assert_VerifyHash_P1363_OrderLongerThanField_TakesTheOrdersLength", ["OpenCryptoki"],
            "No secp160r1 or secp224k1: the import answers CKR_FUNCTION_FAILED inside the CKM_ECDSA size range the module lists."),
        ("GenerateEcKeyPairTestCases.Assert_EcKeyGen_CurveOidNotACurve_IsRefused", ["Managed"],
            "ManagedBackend answers a malformed curve OID with CKR_GENERAL_ERROR, not CKR_CURVE_NOT_SUPPORTED or CKR_DOMAIN_PARAMS_INVALID; a bug in the fake, left for its own change."),
        ("IkeDeriveTestCases.Assert_IkePrf_RejectsGenericSecretBaseKey", ["Nss"],
            "NSS's sftkike.c never checks the base key's type; the case documents itself as Kryoptic's."),
        ("KnownAnswerTestCases.Assert_ChaCha20Poly1305_Multipart_Kat", ["Nss", "SoftHsm"],
            "Single-part AEAD only: NSS answers C_EncryptUpdate with CKR_OPERATION_NOT_INITIALIZED, and SoftHSM refuses the multi-part C_EncryptInit."),
        ("KnownAnswerTestCases.Assert_RsaOaep_Kat", ["CratonHsm"],
            "The vector is OAEP with SHA-1, which Craton HSM refuses with CKR_MECHANISM_PARAM_INVALID."),
        ("ObjectConformanceTestCases.Assert_CopyObject_KeepsTheAllowedMechanisms", ["CratonHsm"],
            "The case encrypts under the original's IV to compare the copy's ciphertext, and Craton HSM refuses a CBC IV already used under the same key value (check_iv_reuse, CKR_MECHANISM_PARAM_INVALID)."),
        ("ObjectConformanceTestCases.Assert_DsaDomainParameters_AreMadeAndGenerated", ["SoftHsm"],
            "SoftHSM refuses CKA_PRIME_BITS with CKR_ATTRIBUTE_TYPE_INVALID."),
        ("ObjectConformanceTestCases.Assert_KeyDates_RoundTrip", ["SoftHsm"],
            "SoftHSM answers the dates with CKR_GENERAL_ERROR."),
        ("ObjectConformanceTestCases.Assert_UndestroyableObject_RefusesDestruction", ["Nss"],
            "NSS ignores CKA_DESTROYABLE."),
        ("OperationContractTestCases.Assert_AesCtr_LengthQuery_ReportsTheInputLength", ["Tpm2Pkcs11"],
            "Fails inside the operation on tpm2-pkcs11, and C_DestroyObject of the key then answers CKR_FUNCTION_FAILED (Tpm2Pkcs11DestroysAKeyAnOperationHolds), which hides the first failure. Not yet triaged."),
        ("OperationContractTestCases.Assert_CbcPad_MultipartDecrypt_MatchesBcl", ["Kryoptic"],
            "latchset/kryoptic#543."),
        ("ProfileDiscoveryTestCases.Assert_ProfileObject_IsFoundAndReadsBack", ["SoftHsm", "Nss", "Kryoptic", "BouncyHsm", "FreeHsm", "WolfPkcs11", "Tpm2Pkcs11"],
            "The module takes no CKO_PROFILE object from C_CreateObject (CKR_ATTRIBUTE_VALUE_INVALID, CKR_ATTRIBUTE_TYPE_INVALID, CKR_TEMPLATE_INCONSISTENT or CKR_TEMPLATE_INCOMPLETE)."),
        ("RSAPkcs11TestCases.Assert_Decrypt_Pkcs1InvalidPadding_BehavesAsDeclared", ["CratonHsm"],
            "Craton HSM does not decrypt with CKM_RSA_PKCS (C_DecryptInit answers CKR_MECHANISM_INVALID)."),
        ("RSAPkcs11TestCases.Assert_SignHash_Pss_InteropsWithSignDataAndBcl", ["CratonHsm"],
            "Craton HSM refuses raw CKM_RSA_PKCS_PSS with CKR_MECHANISM_PARAM_INVALID."),
        ("RSAPkcs11TestCases.Assert_VerifyHash_Sha3_256Pkcs1_WycheproofVectors", ["CratonHsm"],
            "Craton HSM has no CKM_SHA3_256_RSA_PKCS (C_VerifyInit answers CKR_MECHANISM_INVALID)."),
        ("SessionConformanceTestCases.Assert_InitToken_WithASessionOpen_IsSessionExists", ["Nss", "BouncyHsm", "CratonHsm"],
            "NSS's fixture token has an empty PIN; BouncyHsm and Craton HSM check the SO PIN before the open sessions and answer CKR_PIN_INCORRECT (#344)."),
        ("SessionConformanceTestCases.Assert_LoginStateMachine_AnswersAsSpecified", ["Nss"],
            "NSS's fixture token has no login: C_Login(CKU_USER) answers CKR_USER_TYPE_INVALID."),
        ("SessionConformanceTestCases.Assert_So_ReachesNoneOfTheUsersPrivateObjects", ["Kryoptic", "BouncyHsm", "WolfPkcs11"],
            "Not a PKCS#11 requirement, so only a backend that keeps the SO from private objects runs it: Kryoptic's SO finds them, BouncyHsm answers a hidden handle with CKR_USER_NOT_LOGGED_IN, and wolfPKCS11's token handles (bit 28 set) put the sweep past 2^30 handles."),
        ("SessionConformanceTestCases.Assert_WrongPin_IsPinIncorrect_AndTheRightOneStillLogsIn", ["Nss", "CratonHsm"],
            "NSS's fixture PIN is empty, so there is no wrong one to send; Craton HSM rate-limits and then locks the PIN (CKR_PIN_LOCKED), breaking every later class."),
        ("SessionConformanceTestCases.Assert_WrongPin_ThenTheRightOne_ResetsTheRetryCounter", ["Nss", "CratonHsm"],
            "NSS's fixture PIN is empty, so there is no wrong one to send; Craton HSM rate-limits and then locks the PIN (CKR_PIN_LOCKED), breaking every later class."),
        ("SignEdDsaTestCases.Assert_Ed448_RoundTrip", ["CratonHsm"],
            "Craton HSM implements Ed25519 only and refuses Ed448 with CKR_CURVE_NOT_SUPPORTED."),
        ("TokenAdministrationTestCases.Assert_FirstInitToken_TakesAnSoPinOfTheMinimumLength", ["BouncyHsm"],
            "BouncyHsm's fixture has no never-initialized slot (FreshSlotId)."),
        ("TripleDESPkcs11TestCases.Assert_TwoKeyDes3_EncryptCbc_KnownAnswer_MatchesReferenceVector", ["FreeHsm"],
            "FreeHSM has no CKK_DES2 key."),
        ("WrapUnwrapKeyTestCases.Assert_AesKeyWrap_KeyOver256Bytes_RoundTrips", ["Nss"],
            "NSS holds an unwrapped symmetric key of at most 256 bytes (MAX_KEY_LEN)."),
        ("WrapUnwrapKeyTestCases.Assert_Unwrap_AppliesSecureDefaults", ["Nss"],
            "NSS answers the minimal unwrap template with CKR_ATTRIBUTE_READ_ONLY."),
        ("WrapUnwrapKeyTestCases.Assert_Unwrap_ExplicitExtractable_IsAllowed", ["Nss"],
            "NSS answers the minimal unwrap template with CKR_ATTRIBUTE_READ_ONLY."),
    ];

    /// <summary>A case about one backend's own behavior, wired on exactly these backends and no other.</summary>
    private static readonly (string Case, string[] Backends, string Reason)[] OnlyOn =
    [
        ("TokenLoginTestCases.Assert_WriteProtectedToken_OpensReadOnly", ["Nss"],
            "Only NSS's fixture token is write-protected (CKF_WRITE_PROTECTED)."),
    ];

    /// <summary>
    /// Cases that state the different answers modules give to one question: each backend wires the one its module
    /// gives, and never two. <c>Name</c> stands for the group in <see cref="NotWired"/>.
    /// </summary>
    private static readonly (string Name, string[] Cases, string Reason)[] Variants =
    [
        ("OperationStateMixingTestCases.Assert_Digest_SinglePartAfterUpdate_*",
            ["OperationStateMixingTestCases.Assert_Digest_SinglePartAfterUpdate_Throws", "OperationStateMixingTestCases.Assert_Digest_SinglePartAfterUpdate_TreatsAsContinuation", "OperationStateMixingTestCases.Assert_Digest_SinglePartAfterUpdate_DiscardsTheUpdate"],
            "A single-part C_Digest while a multi-part one is active: the module refuses it, takes it as the operation's continuation, or discards the update."),
        ("OperationStateMixingTestCases.Assert_Encrypt_SinglePartAfterUpdate_*",
            ["OperationStateMixingTestCases.Assert_Encrypt_SinglePartAfterUpdate_Throws", "OperationStateMixingTestCases.Assert_Encrypt_SinglePartAfterUpdate_TreatsAsContinuation", "OperationStateMixingTestCases.Assert_Encrypt_SinglePartAfterUpdate_DiscardsTheUpdate"],
            "A single-part C_Encrypt while a multi-part one is active: the module refuses it, takes it as the operation's continuation, or discards the update."),
        ("OperationStateMixingTestCases.Assert_Sign_SinglePartAfterUpdate_*",
            ["OperationStateMixingTestCases.Assert_Sign_SinglePartAfterUpdate_Throws", "OperationStateMixingTestCases.Assert_Sign_SinglePartAfterUpdate_TreatsAsContinuation", "OperationStateMixingTestCases.Assert_Sign_SinglePartAfterUpdate_DiscardsTheUpdate"],
            "A single-part C_Sign while a multi-part one is active: the module refuses it, takes it as the operation's continuation, or discards the update."),
        ("OperationStateMixingTestCases.Assert_Verify_SinglePartAfterUpdate_*",
            ["OperationStateMixingTestCases.Assert_Verify_SinglePartAfterUpdate_Throws", "OperationStateMixingTestCases.Assert_Verify_SinglePartAfterUpdate_TreatsAsContinuation", "OperationStateMixingTestCases.Assert_Verify_SinglePartAfterUpdate_DiscardsTheUpdate"],
            "A single-part C_Verify while a multi-part one is active: the module refuses it, takes it as the operation's continuation, or discards the update."),
    ];

    // -----------------------------------------------------------------------------------------
    // Rules
    // -----------------------------------------------------------------------------------------

    /// <summary>Every suite that runs on a native backend runs on all of them, or says why not.</summary>
    [Fact]
    public void EverySharedSuite_HasAWrapperOnEveryBackend()
    {
        Wiring wiring = Wiring.Read();
        HashSet<(string, string)> excused = [.. SuiteNotWired.SelectMany(e => e.Backends.Select(b => (e.Suite, b)))];
        var offenders = new List<string>();

        foreach (Type suite in wiring.Suites.Where(s => wiring.WrappedOn(s).Any(Backends.Contains)))
        {
            foreach (string backend in Backends.Where(b => !wiring.WrappedOn(suite).Contains(b)))
            {
                if (!excused.Contains((suite.Name, backend)))
                    offenders.Add($"{suite.Name} has no {backend} wrapper. Add {WrapperFileHint(suite, backend)}, or list it in {nameof(SuiteNotWired)} with the reason.");
            }
        }

        AssertNoOffenders(offenders);
    }

    /// <summary>
    /// A backend that wraps a suite calls every one of its cases, or the tables say why not. A case no native wrapper
    /// calls at all is not a backend case (the reference self-checks, the cases about pkcs11-mock), and is left alone.
    /// </summary>
    [Fact]
    public void EveryBackendThatWrapsASuite_CallsEveryOneOfItsCases()
    {
        Wiring wiring = Wiring.Read();
        HashSet<(string, string)> excused = [.. NotWired.SelectMany(e => e.Backends.Select(b => (e.Case, b)))];
        Dictionary<string, string[]> onlyOn = OnlyOn.ToDictionary(e => e.Case, e => e.Backends);
        Dictionary<string, string> groupOf = Variants
            .SelectMany(v => v.Cases.Select(c => (Case: c, v.Name)))
            .ToDictionary(x => x.Case, x => x.Name);
        var offenders = new List<string>();

        foreach (Type suite in wiring.Suites)
        {
            string[] wrappedOn = [.. wiring.WrappedOn(suite)];
            if (!wrappedOn.Any(Backends.Contains)) continue;

            foreach (string name in wiring.CasesOf(suite))
            {
                string key = $"{suite.Name}.{name}";
                if (onlyOn.ContainsKey(key)) continue;

                if (groupOf.TryGetValue(key, out string? group))
                {
                    string[] members = Variants.Single(v => v.Name == group).Cases;
                    if (members[0] != key) continue; // the group is checked once, through its first member
                    foreach (string backend in wrappedOn)
                    {
                        string[] wired = [.. members.Where(m => wiring.Calls(backend, m))];
                        if (wired.Length > 1)
                            offenders.Add($"{backend} wires {string.Join(" and ", wired)}, which answer the same question differently. Keep the one its module gives.");
                        else if (wired.Length == 0 && !excused.Contains((group, backend)))
                            offenders.Add($"{backend} wires none of {group}. Wire the one its module gives, or list ({group}, {backend}) in {nameof(NotWired)} with the reason.");
                    }
                    continue;
                }

                if (!wiring.CalledByAnyBackend(key, Backends)) continue;

                foreach (string backend in wrappedOn.Where(b => !wiring.Calls(b, key)))
                {
                    if (!excused.Contains((key, backend)))
                        offenders.Add($"{key} is not wired on {backend}. Call it from {WrapperFileHint(suite, backend)}, or list it in {nameof(NotWired)} with the reason.");
                }
            }
        }

        AssertNoOffenders(offenders);
    }

    /// <summary>
    /// A case nothing calls never runs, on any backend. A variant no module gives is the exception: it records an
    /// answer a module gave once, and is kept for the one that gives it again.
    /// </summary>
    [Fact]
    public void EveryCase_IsCalledFromSomewhere()
    {
        Wiring wiring = Wiring.Read();
        HashSet<string> variants = [.. Variants.SelectMany(v => v.Cases)];
        var offenders = new List<string>();

        foreach (Type suite in wiring.Suites)
        {
            foreach (string name in wiring.CasesOf(suite))
            {
                string key = $"{suite.Name}.{name}";
                if (!wiring.CalledAtAll(key) && !variants.Contains(key))
                    offenders.Add($"{key} is called by no test, so it never runs. Wire it, or delete it.");
            }
        }

        AssertNoOffenders(offenders);
    }

    /// <summary>
    /// Every entry in the tables is still needed and still true: its suite and cases exist, and the wiring it excuses
    /// is still missing. An entry left behind after the gap closed would excuse the next gap without review.
    /// </summary>
    [Fact]
    public void EveryTableEntry_IsStillNeeded()
    {
        Wiring wiring = Wiring.Read();
        var offenders = new List<string>();
        HashSet<string> knownBackends = [.. Backends, Managed];

        foreach ((string suiteName, string[] backends, string reason) in SuiteNotWired)
        {
            CheckReason(offenders, suiteName, reason);
            if (wiring.SuiteNamed(suiteName) is not { } suite)
            {
                offenders.Add($"{nameof(SuiteNotWired)}: no suite named {suiteName}.");
                continue;
            }
            foreach (string backend in backends)
            {
                if (!knownBackends.Contains(backend))
                    offenders.Add($"{nameof(SuiteNotWired)}: {suiteName} names an unknown backend {backend}.");
                else if (wiring.WrappedOn(suite).Contains(backend))
                    offenders.Add($"{nameof(SuiteNotWired)}: {suiteName} now has a {backend} wrapper. Drop {backend} from the entry.");
            }
        }

        Dictionary<string, string[]> groups = Variants.ToDictionary(v => v.Name, v => v.Cases);
        foreach ((string key, string[] backends, string reason) in NotWired)
        {
            CheckReason(offenders, key, reason);
            string[] members = groups.TryGetValue(key, out string[]? cases) ? cases : [key];
            if (!members.All(wiring.CaseExists))
            {
                offenders.Add($"{nameof(NotWired)}: no case or variant group named {key}.");
                continue;
            }
            Type suite = wiring.SuiteOf(members[0]);
            foreach (string backend in backends)
            {
                if (!knownBackends.Contains(backend))
                    offenders.Add($"{nameof(NotWired)}: {key} names an unknown backend {backend}.");
                else if (!wiring.WrappedOn(suite).Contains(backend))
                    offenders.Add($"{nameof(NotWired)}: {key} on {backend}, which has no {suite.Name} wrapper at all. The suite-level gap is {nameof(SuiteNotWired)}'s.");
                else if (members.Any(m => wiring.Calls(backend, m)))
                    offenders.Add($"{nameof(NotWired)}: {key} is wired on {backend} now. Drop {backend} from the entry.");
            }
        }

        foreach ((string key, string[] backends, string reason) in OnlyOn)
        {
            CheckReason(offenders, key, reason);
            if (!wiring.CaseExists(key))
            {
                offenders.Add($"{nameof(OnlyOn)}: no case named {key}.");
                continue;
            }
            string[] actual = [.. knownBackends.Where(b => wiring.Calls(b, key)).Order(StringComparer.Ordinal)];
            string[] expected = [.. backends.Order(StringComparer.Ordinal)];
            if (!actual.SequenceEqual(expected))
                offenders.Add($"{nameof(OnlyOn)}: {key} is wired on [{string.Join(", ", actual)}], not [{string.Join(", ", expected)}]. Correct the entry, or the wiring.");
        }

        foreach ((string name, string[] cases, string reason) in Variants)
        {
            CheckReason(offenders, name, reason);
            if (cases.Length < 2)
                offenders.Add($"{nameof(Variants)}: {name} has fewer than two cases.");
            foreach (string key in cases.Where(c => !wiring.CaseExists(c)))
                offenders.Add($"{nameof(Variants)}: {name} names no case {key}.");
            if (cases.Where(wiring.CaseExists).Select(wiring.SuiteOf).Distinct().Count() > 1)
                offenders.Add($"{nameof(Variants)}: {name} spans more than one suite.");
        }

        string[] listedTwice =
        [
            .. NotWired.Select(e => e.Case).Concat(OnlyOn.Select(e => e.Case)).Concat(Variants.SelectMany(v => v.Cases))
                .GroupBy(k => k).Where(g => g.Count() > 1).Select(g => g.Key),
        ];
        foreach (string key in listedTwice)
            offenders.Add($"{key} is listed more than once across {nameof(NotWired)}, {nameof(OnlyOn)} and {nameof(Variants)}.");

        AssertNoOffenders(offenders);
    }

    /// <summary>
    /// Anti-vacuity guard: the rules above are worth something only if the IL scan sees the wiring. A scan that
    /// missed every call would find no suite wrapped anywhere, and every rule would pass.
    /// </summary>
    [Fact]
    public void TheScan_SeesTheWiring()
    {
        Wiring wiring = Wiring.Read();

        Assert.True(wiring.Suites.Count > 50, $"Only {wiring.Suites.Count} *TestCases classes found.");
        Type ecdsa = typeof(Algorithms.ECDsaPkcs11TestCases);
        Assert.Equal([.. Backends.Order(StringComparer.Ordinal)], [.. wiring.WrappedOn(ecdsa).Order(StringComparer.Ordinal)]);
        // An expression-bodied wrapper and a block-bodied one.
        Assert.True(wiring.Calls("Kryoptic", "ECDsaPkcs11TestCases.Assert_Ctor_NonEcKey_Throws"));
        Assert.True(wiring.Calls("Nss", "AesGcmPkcs11TestCases.Assert_ByteArrayOverloads_MatchBcl"));
        Assert.True(wiring.Calls(Managed, "AlgorithmLawTestCases.Assert_AesGcm_OpensWhatItSeals_RejectsAnyBitFlip"));
    }

    // -----------------------------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------------------------

    private static string WrapperFileHint(Type suite, string backend)
    {
        string stem = suite.Name[..^"TestCases".Length] + "Tests";
        string file = backend switch
        {
            "SoftHsm" => "SoftHsm2",
            _ => backend,
        };
        return $"{stem}.{file}.cs";
    }

    private static void CheckReason(List<string> offenders, string key, string reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
            offenders.Add($"{key}: the entry gives no reason.");
    }

    private static void AssertNoOffenders(List<string> offenders) =>
        Assert.True(offenders.Count == 0, string.Join(Environment.NewLine, ["", .. offenders.Order(StringComparer.Ordinal)]));

    /// <summary>Which classes call which cases, read once from the test assembly's IL.</summary>
    private sealed class Wiring
    {
        private static readonly Lazy<Wiring> Instance = new(Build);

        private readonly Dictionary<string, Type> _suiteByName;
        private readonly Dictionary<Type, string[]> _cases;
        private readonly Dictionary<string, HashSet<string>> _callersByBackend; // backend -> "Suite.Assert_X"
        private readonly HashSet<string> _calledAnywhere;

        private Wiring(
            Dictionary<string, Type> suiteByName,
            Dictionary<Type, string[]> cases,
            Dictionary<string, HashSet<string>> callersByBackend,
            HashSet<string> calledAnywhere)
        {
            _suiteByName = suiteByName;
            _cases = cases;
            _callersByBackend = callersByBackend;
            _calledAnywhere = calledAnywhere;
        }

        public static Wiring Read() => Instance.Value;

        public IReadOnlyCollection<Type> Suites => _cases.Keys;

        public IEnumerable<string> CasesOf(Type suite) => _cases[suite];

        public Type? SuiteNamed(string name) => _suiteByName.GetValueOrDefault(name);

        public Type SuiteOf(string key) => _suiteByName[key[..key.IndexOf('.', StringComparison.Ordinal)]];

        public bool CaseExists(string key) =>
            key.IndexOf('.', StringComparison.Ordinal) is var dot and > 0
            && _suiteByName.TryGetValue(key[..dot], out Type? suite)
            && _cases[suite].Contains(key[(dot + 1)..]);

        public bool Calls(string backend, string key) =>
            _callersByBackend.TryGetValue(backend, out HashSet<string>? called) && called.Contains(key);

        public bool CalledByAnyBackend(string key, IEnumerable<string> backends) => backends.Any(b => Calls(b, key));

        public bool CalledAtAll(string key) => _calledAnywhere.Contains(key);

        /// <summary>The backends whose wrappers call at least one case of <paramref name="suite"/>.</summary>
        public IEnumerable<string> WrappedOn(Type suite) =>
            _callersByBackend.Where(kv => _cases[suite].Any(c => kv.Value.Contains($"{suite.Name}.{c}"))).Select(kv => kv.Key);

        private static Wiring Build()
        {
            Assembly assembly = typeof(BackendWiringParityTests).Assembly;
            Type[] types = assembly.GetTypes();

            Type[] suites =
            [
                .. types.Where(t => t is { IsClass: true, DeclaringType: null } && t.Name.EndsWith("TestCases", StringComparison.Ordinal)),
            ];
            Dictionary<Type, string[]> cases = suites.ToDictionary(
                s => s,
                s => s.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)
                    .Select(m => m.Name)
                    .Where(n => n.StartsWith("Assert_", StringComparison.Ordinal))
                    .Distinct()
                    .Order(StringComparer.Ordinal)
                    .ToArray());
            HashSet<Type> suiteSet = [.. suites];

            string[] backendsAndManaged = [.. Backends, Managed];
            var callersByBackend = new Dictionary<string, HashSet<string>>();
            var calledAnywhere = new HashSet<string>();

            foreach (Type type in types)
            {
                Type outermost = type;
                while (outermost.DeclaringType is { } declaring)
                    outermost = declaring;

                string? backend = backendsAndManaged.FirstOrDefault(b => outermost.Name.EndsWith("_" + b, StringComparison.Ordinal));
                const BindingFlags All = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

                foreach (MethodBase method in type.GetMethods(All).Cast<MethodBase>().Concat(type.GetConstructors(All)))
                {
                    foreach (MethodBase target in LayerDependencies.IlReferences(method).OfType<MethodBase>())
                    {
                        if (target.DeclaringType is not { } suite || !suiteSet.Contains(suite)) continue;
                        if (!target.Name.StartsWith("Assert_", StringComparison.Ordinal)) continue;

                        string key = $"{suite.Name}.{target.Name}";
                        calledAnywhere.Add(key);
                        // A case calling a sibling helper is the suite's own structure, not a backend's wiring.
                        if (backend is not null)
                        {
                            if (!callersByBackend.TryGetValue(backend, out HashSet<string>? called))
                                callersByBackend[backend] = called = [];
                            called.Add(key);
                        }
                    }
                }
            }

            return new Wiring(suites.ToDictionary(s => s.Name), cases, callersByBackend, calledAnywhere);
        }
    }
}
