using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// xUnit collection fixture wrapping FreeHSM — another fully independent real PKCS#11 implementation
/// alongside SoftHSM2, opencryptoki, NSS softoken, Kryoptic, BouncyHsm and Craton HSM. A C11 PKCS#11
/// v3.2 soft HSM on OpenSSL 3, with ML-KEM, ML-DSA and SLH-DSA, written to FIPS 140-3 discipline.
///
/// Uses the library built from the vendor/freehsm submodule and placed next to the test assembly by
/// the BuildFreeHsm MSBuild target; <see cref="Settings.FreeHsmLibraryPath"/> may override the path for
/// local debugging. Linux-only for now (see build-freehsm.sh).
///
/// Like Kryoptic, FreeHSM implements <c>C_InitToken</c>/<c>C_InitPIN</c> directly, so the token is
/// provisioned through the library under test. Everything the module writes (the token file, the
/// audit log and its key) goes to a fresh temporary directory named by <c>FHSM_TOKENS_DIR</c>, so every
/// run starts from a factory-state token and leaves nothing behind. Its configuration file
/// (<c>FHSM_CONF</c>) selects the permissive mode, in which the non-approved mechanisms the build
/// dispatches (RSA PKCS#1 v1.5, SHA-1, ...) run instead of being refused. The shared fixture PINs meet
/// its PIN rule (4 to 64 bytes); five wrong PINs in a row lock the PIN, so nothing here logs in with one.
/// </summary>
public sealed class FreeHsmBackendFixture : IPkcs11Backend, IDisposable
{
    public string LibraryPath { get; }
    public Pkcs11Library Library { get; } = null!;
    public NativeCULong SlotId { get; }
    public ReadOnlyMemory<byte> SoPin { get; } = Encoding.UTF8.GetBytes(Settings.SoPin);
    public ReadOnlyMemory<byte> UserPin { get; } = Encoding.UTF8.GetBytes(Settings.UserPin);
    public string TokenLabel { get; } = "phase1-test-token";

    /// <summary>The set of <see cref="CKM"/> mechanisms exposed by the token (from <c>C_GetMechanismList</c>).
    /// Populated at fixture construction. Empty when FreeHSM is unavailable.</summary>
    public IReadOnlySet<CKM> SupportedMechanisms { get; } = new HashSet<CKM>();

    /// <summary>True when <paramref name="mechanism"/> appears in the token's mechanism list.</summary>
    public bool Supports(CKM mechanism) => SupportedMechanisms.Contains(mechanism);

    private const int SlotNumber = 0;

    // FreeHSM offers four slots; the second is TokenAdministrationTestCases' to initialize at will.
    private const int ScratchSlotNumber = 1;

    /// <inheritdoc/>
    public NativeCULong? ScratchSlotId { get; }

    // The last of the four slots, whose token nothing initializes but TokenAdministrationTestCases' first-C_InitToken
    // case, once per fixture.
    private const int FreshSlotNumber = 3;

    /// <summary>A slot whose token was never initialized, for the case that initializes it the first time; null when
    /// the module offers no such slot.</summary>
    public NativeCULong? FreshSlotId { get; }

    /// <summary>
    /// False while the session table departs from the limit <c>C_GetTokenInfo</c> advertises: it holds 127 sessions
    /// across all slots (<c>fhsm_session_open</c> in <c>src/fhsm_session.c</c> leaves handle 0 unused) though
    /// <c>ulMaxSessionCount</c> and <c>ulMaxRwSessionCount</c> are 128; the next <c>C_OpenSession</c> answers
    /// <c>CKR_HOST_MEMORY</c>; and <c>ulSessionCount</c> and <c>ulRwSessionCount</c> are 0 whatever is open. PKCS#11 v3.2
    /// §5.6.1: an open beyond the token's limit is <c>CKR_SESSION_COUNT</c>; CK_TOKEN_INFO counts the sessions the
    /// application has open. FreeHsmQuirkTests.SessionLimit_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool FreeHsmEnforcesItsAdvertisedSessionLimit = false;

    /// <summary>Gate for the session limit case: see <see cref="FreeHsmEnforcesItsAdvertisedSessionLimit"/>.</summary>
    public static bool SessionLimitAvailable => FreeHsmAvailable && FreeHsmEnforcesItsAdvertisedSessionLimit;

    /// <summary>
    /// False while <c>C_CloseAllSessions</c> takes slot 0 alone and ignores the slot it is given: any other slot is
    /// <c>CKR_SLOT_ID_INVALID</c>, though <c>C_OpenSession</c> opens sessions there, and slot 0 closes the sessions of
    /// every slot (<c>C_CloseAllSessions</c> in <c>src/fhsm_pkcs11.c</c>). PKCS#11 v3.2 §5.6.3: it closes all the
    /// application's sessions with the token in the slot given. FreeHsmQuirkTests.CloseAllSessions_QuirkStillPresent
    /// fails once it is fixed.
    /// </summary>
    public const bool FreeHsmClosesTheSessionsOfTheSlotGiven = false;

    /// <summary>Gate for the C_CloseAllSessions case: see <see cref="FreeHsmClosesTheSessionsOfTheSlotGiven"/>.</summary>
    public static bool CloseAllSessionsAvailable => FreeHsmAvailable && FreeHsmClosesTheSessionsOfTheSlotGiven;

    private readonly string _stateDir = string.Empty;

    // libfreehsm.so held loaded for the life of the test process, never freed. Unloading it runs its destructor,
    // which frees the module's own OSSL_LIB_CTX (FreeHSM runs its OpenSSL calls in one from 2.9.0). A thread-pool
    // thread that made a FreeHSM call keeps OpenSSL per-thread state for that context, and when the thread retires
    // later in the run, after the fixture was disposed, OpenSSL's thread-exit handler reads the freed context
    // (init_thread_destructor, rand_delete_thread_state, CRYPTO_THREAD_get_local) and the test host dies with
    // SIGSEGV, as a whole-suite run did once the FreeHSM collection finished minutes before the others. With this
    // handle the fixture's Dispose still finalizes the module, and the unload waits for the process to exit.
    private static IntPtr s_keptLoaded;

    /// <summary>Loads <paramref name="libraryPath"/> once more for the process and never frees that load (see
    /// <see cref="s_keptLoaded"/>). The first fixture's call keeps it; a racing one frees its own extra load.</summary>
    private static void KeepLoaded(string libraryPath)
    {
        if (Volatile.Read(ref s_keptLoaded) != IntPtr.Zero)
            return;
        IntPtr kept = NativeLibrary.Load(libraryPath);
        if (Interlocked.CompareExchange(ref s_keptLoaded, kept, IntPtr.Zero) != IntPtr.Zero)
            NativeLibrary.Free(kept);
    }

    public static bool FreeHsmAvailable =>
        (Settings.FreeHsmLibraryPath is { } p && File.Exists(p)) ||
        BuiltLibraryPath() is not null;

    /// <summary>
    /// False while <c>C_CreateObject</c> stores an Ed25519 public key whose <c>CKA_EC_POINT</c> decodes to no point
    /// (y = 2), or is the small-order identity; its P-256 and P-521 points it checks. PKCS#11 v3.2 §4.1.1 and §5.7:
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. The key is refused at first use.
    /// ObjectConformanceTests_FreeHsm.MalformedEcPublicKey_IsRefused fails once it is fixed.
    /// </summary>
    public const bool FreeHsmChecksAnImportedEdwardsPointIsOnTheCurve = false;

    /// <summary>
    /// False while <c>C_CreateObject</c> of an ML-KEM or ML-DSA private key with a <c>CKA_VALUE</c> takes any
    /// <c>CKA_SEED</c> beside it: one byte short or long, or the seed of another key. FIPS 203 §7.1 and FIPS 204 §6.1 fix
    /// the seed's length (64 and 32 bytes) and the key it expands to; PKCS#11 v3.2 §5.7: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>
    /// or <c>CKR_TEMPLATE_INCONSISTENT</c>. The key acts as its CKA_VALUE. FreeHSM makes no key from a seed alone.
    /// PqcImportTests_FreeHsm.PqcPrivateKey_BadSeed_IsRefused fails once it is fixed.
    /// </summary>
    public const bool FreeHsmChecksTheSeedOfAnImportedPqcKey = false;

    /// <summary>
    /// False: FreeHSM refuses <c>C_SetAttributeValue</c> of a generic secret's <c>CKA_SIGN</c> given as 4 bytes with
    /// <c>CKR_ATTRIBUTE_TYPE_INVALID</c>, which says the key has no such attribute, where §4.1.1 has
    /// <c>CKR_ATTRIBUTE_VALUE_INVALID</c>. The value is kept. The width is not the cause: every usage attribute
    /// (<c>CKA_ENCRYPT</c> through <c>CKA_DERIVE</c>) falls to <c>C_SetAttributeValue</c>'s default arm, so a valid
    /// 1-byte value answers the same, where §4.1.2 has the change made or <c>CKR_ATTRIBUTE_READ_ONLY</c>. Reported
    /// upstream as https://github.com/afchine1337/freehsm/issues/82; still present on master e8a4de5.
    /// </summary>
    public const bool FreeHsmRefusesAWrongWidthValueAsInvalid = false;

    public FreeHsmBackendFixture()
    {
        string? libPath = Settings.FreeHsmLibraryPath ?? BuiltLibraryPath();

        if (libPath is null)
        {
            LibraryPath = string.Empty;
            return;
        }

        LibraryPath = libPath;

        // Owner-only by construction (CreateTempSubdirectory makes it 0700), which the module wants for
        // the directory holding its tokens and its audit-log key.
        _stateDir = Directory.CreateTempSubdirectory("kl-freehsm-").FullName;
        string configPath = Path.Join(_stateDir, "freehsm.conf");
        File.WriteAllText(configPath, "mode = permissive\n");

        // libfreehsm.so reads these through getenv() at C_Initialize time; as for Kryoptic, .NET's
        // Environment.SetEnvironmentVariable does not reach native getenv() on Linux, so setenv() too.
        SetEnv("FHSM_CONF", configPath);
        SetEnv("FHSM_TOKENS_DIR", _stateDir);

        // A signed module (build-freehsm.sh signs it) loads the OpenSSL FIPS provider at C_Initialize
        // and fails without one; the test OpenSSL has none. FHSM_INTEGRITY_ALLOW_UNSIGNED is upstream's
        // development switch for running test harnesses against such a build: the module runs on the
        // default provider instead. The boot integrity self-test and the known-answer tests still run.
        SetEnv("FHSM_INTEGRITY_ALLOW_UNSIGNED", "1");

        KeepLoaded(LibraryPath);

        Library = Pkcs11Library.Load(LibraryPath);
        try
        {
            // tokenPresent: false. FreeHSM leaves a slot whose token was never initialized out of the
            // tokenPresent list, although C_GetSlotInfo reports CKF_TOKEN_PRESENT for it.
            Pkcs11Slot slot = Library.GetSlotList(tokenPresent: false).FirstOrDefault(s => s.SlotId.Value == SlotNumber)
                ?? throw new InvalidOperationException($"FreeHSM slot {SlotNumber} did not appear in the slot list.");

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
            if (_stateDir.Length > 0)
                Directory.Delete(_stateDir, recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Best effort: a leftover directory under the temp path holds only throwaway test state.
        }
    }

    /// <summary>
    /// A private instance of the module with a token directory of its own, for a case that restarts the module
    /// (<see cref="IsolatedModule"/>); its slots hold no token until the case initializes one. It shares the fixture's
    /// configuration file (FHSM_CONF).
    /// </summary>
    internal IsolatedModule CreateIsolatedModule() => new(LibraryPath, directory =>
        new Dictionary<string, string> { ["FHSM_TOKENS_DIR"] = directory });

    private static void SetEnv(string name, string value)
    {
        Environment.SetEnvironmentVariable(name, value);
        KryopticBackendFixture.SetNativeEnv(name, value);
    }

    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        string candidate = Path.Join(asmDir, "runtimes", KryopticBackendFixture.GetRid(), "native", "libfreehsm.so");
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>
    /// False while <c>C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA)</c> for a generic secret with a <c>CKA_VALUE_LEN</c>
    /// of CK_ULONG_MAX, or of CK_ULONG_MAX / 8 + 1, answers <c>CKR_OK</c> and makes a key of another length. The key is at most the
    /// base key and the data long; PKCS#11 v3.2 §4.1, §5.1.6: <c>CKR_ATTRIBUTE_VALUE_INVALID</c>,
    /// <c>CKR_TEMPLATE_INCONSISTENT</c> or <c>CKR_KEY_SIZE_RANGE</c>. Not yet reported upstream (BL-221).
    /// FreeHsmQuirkTests.HugeConcatenatedKeyLength_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool FreeHsmBoundsAConcatenatedKeyLength = false;

    /// <summary>
    /// False while <c>C_UnwrapKey(CKM_AES_KEY_WRAP)</c> of a 16-byte AES key's blob with a <c>CKK_DES</c> template
    /// answers <c>CKR_OK</c> and makes a DES key of CKA_VALUE_LEN 16, where a DES key takes 8 bytes (the
    /// <c>CKK_DES3</c> row is refused, with <c>CKR_KEY_TYPE_INCONSISTENT</c>). PKCS#11 v3.2 §5.18.4, §4.1:
    /// <c>CKR_WRAPPED_KEY_LEN_RANGE</c> or a template code, making nothing. Not yet reported upstream (BL-219).
    /// FreeHsmQuirkTests.UnwrapAsAnotherShape_QuirkStillPresent fails once it is fixed.
    /// </summary>
    public const bool FreeHsmChecksAnUnwrappedKeysShape = false;

    // === Unload with other threads alive ===

    /// <summary>
    /// False while unloading libfreehsm.so with other threads alive that made FreeHSM calls crashes the process when one
    /// of them exits: the module's destructor frees its <c>OSSL_LIB_CTX</c>, and OpenSSL's thread-exit handler then reads
    /// it (see <see cref="s_keptLoaded"/>). <c>C_Finalize</c> alone leaves such threads safe. PKCS#11 says nothing of
    /// unloading; <see cref="Pkcs11Library.Dispose"/> unloads the module after the last load's <c>C_Finalize</c>, so an
    /// application that keeps its threads is exposed.
    /// </summary>
    public const bool FreeHsmUnloadLeavesOtherThreadsSafe = false;

    // === C_*Init with a NULL mechanism (BL-225) ===

    /// <summary>
    /// False while FreeHSM, bound through its v3.x interface, answers a C_*Init with a NULL mechanism, which PKCS#11
    /// v3.0 and later define as ending the active operation of that kind, with CKR_ARGUMENTS_BAD, and leaves the operation
    /// active. Pinned by <c>FreeHsmQuirkTests.NullMechanismInit_QuirkStillPresent</c>.
    /// </summary>
    public const bool FreeHsmEndsAnOperationOnANullMechanism = false;

    /// <summary>Gate for <c>OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation</c>: see
    /// <see cref="FreeHsmEndsAnOperationOnANullMechanism"/>.</summary>
    public static bool NullMechanismInitAvailable => FreeHsmAvailable && FreeHsmEndsAnOperationOnANullMechanism;
}

/// <summary>xUnit collection definition for the FreeHSM backend.</summary>
[CollectionDefinition("FreeHsm")]
public sealed class FreeHsmBackendCollection : ICollectionFixture<FreeHsmBackendFixture>
{ }
