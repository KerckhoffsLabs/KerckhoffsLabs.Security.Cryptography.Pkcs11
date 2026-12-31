using System.Reflection;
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
/// provisioned through the library under test. Everything the module writes (the token file, the lock file
/// beside it that every change and login takes from 2.12.0, <c>&lt;token file&gt;.lock</c>, the audit log and its
/// key) goes to a fresh temporary directory named by <c>FHSM_TOKENS_DIR</c>, so every run starts from a
/// factory-state token and leaves nothing behind. A process the suite starts on the same token (LifecycleProbe)
/// inherits that directory and shares the lock. A fresh token is never a store 2.5.0 sealed under an all-zero key,
/// which 2.12.0's login leaves alone (<c>store_zero_key</c>), so the fixture sets no
/// <c>FHSM_RECOVER_ZERO_KEY_STORE</c>, the one-login recovery switch. Its configuration file
/// (<c>FHSM_CONF</c>) selects the permissive mode, in which the non-approved mechanisms the build
/// dispatches (RSA PKCS#1 v1.5, SHA-1, ...) run instead of being refused, and a 4 MiB secure heap (see the
/// constructor). The shared fixture PINs meet
/// its PIN rule (4 to 64 bytes); five wrong PINs in a row lock the PIN, so nothing here logs in with one.
///
/// From 2.12.0 the module is linked with <c>-z nodelete</c> and stays mapped after the last unload, so a thread
/// that used it can end after <see cref="Pkcs11Library.Dispose"/> without OpenSSL's thread-exit handler reading the
/// module's freed library context (UnloadWithLiveThreads probes it). Before, the fixture held a load of its own for
/// the life of the test process.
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

    private readonly string _stateDir = string.Empty;

    public static bool FreeHsmAvailable =>
        (Settings.FreeHsmLibraryPath is { } p && File.Exists(p)) ||
        BuiltLibraryPath() is not null;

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
        // secure_heap_kb: the module's secure heap is an arena it locks in memory, and it refuses one it cannot lock.
        // Its default, 8192 kB, is the whole of the usual 8 MiB RLIMIT_MEMLOCK, so a single page another module in
        // this process has locked (Craton HSM locks some while it works) stopped C_Initialize with CKR_HOST_MEMORY
        // when the backends ran together. Half the limit leaves room, and holds every key the suite makes.
        File.WriteAllText(configPath, "mode = permissive\nsecure_heap_kb = 4096\n");

        // libfreehsm.so reads these through getenv() at C_Initialize time; as for Kryoptic, .NET's
        // Environment.SetEnvironmentVariable does not reach native getenv() on Linux, so setenv() too.
        SetEnv("FHSM_CONF", configPath);
        SetEnv("FHSM_TOKENS_DIR", _stateDir);

        // A signed module (build-freehsm.sh signs it) loads the OpenSSL FIPS provider at C_Initialize
        // and fails without one; the test OpenSSL has none. FHSM_INTEGRITY_ALLOW_UNSIGNED is upstream's
        // development switch for running test harnesses against such a build: the module runs on the
        // default provider instead. The boot integrity self-test and the known-answer tests still run.
        SetEnv("FHSM_INTEGRITY_ALLOW_UNSIGNED", "1");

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

    /// <summary>
    /// False while <c>C_CopyObject</c> of an AES key made without <c>CKA_DECRYPT</c>, whose template asks for
    /// <c>CKA_DECRYPT = TRUE</c>, answers <c>CKR_ATTRIBUTE_TYPE_INVALID</c>, a code for an attribute the object cannot
    /// have. The refusal itself is the spec's (§4.1.3); its code is <c>CKR_ATTRIBUTE_READ_ONLY</c> or
    /// <c>CKR_TEMPLATE_INCONSISTENT</c> (PKCS#11 v3.2 §5.7.2), as FreeHSM answers a private key made public. Not
    /// reported upstream: a return-code difference only. FreeHsmQuirkTests.CopyUsageRefusal_QuirkStillPresent fails
    /// once it is fixed.
    /// </summary>
    public const bool FreeHsmRefusesAUsageChangeInACopyAsReadOnly = false;

    internal static string? BuiltLibraryPath()
    {
        string asmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".";
        string candidate = Path.Join(asmDir, "runtimes", KryopticBackendFixture.GetRid(), "native", "libfreehsm.so");
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>
    /// False while <c>CKM_ML_KEM</c> takes a mechanism parameter on <c>C_EncapsulateKey</c> and
    /// <c>C_DecapsulateKey</c>, and answers a ciphertext one byte short or long with
    /// <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c>. PKCS#11 v3.2 §6.68.5: the mechanism has no parameter
    /// (<c>CKR_MECHANISM_PARAM_INVALID</c>), and §5.18.9 lists <c>CKR_WRAPPED_KEY_LEN_RANGE</c> for a ciphertext of the
    /// wrong length. Not yet reported upstream; afchine1337/freehsm PR #25 chose <c>CKR_ENCRYPTED_DATA_LEN_RANGE</c>
    /// for a ciphertext of the wrong length. FreeHsmQuirkTests.MlKemMalformedInput_QuirkStillPresent fails once it is
    /// fixed.
    /// </summary>
    public const bool FreeHsmRefusesMalformedMlKemInput = false;

    /// <summary>Gate for the malformed ML-KEM input case: see <see cref="FreeHsmRefusesMalformedMlKemInput"/>.</summary>
    public static bool MlKemMalformedInputRefusalAvailable => FreeHsmAvailable && FreeHsmRefusesMalformedMlKemInput;
}

/// <summary>xUnit collection definition for the FreeHSM backend.</summary>
[CollectionDefinition("FreeHsm")]
public sealed class FreeHsmBackendCollection : ICollectionFixture<FreeHsmBackendFixture>
{ }
