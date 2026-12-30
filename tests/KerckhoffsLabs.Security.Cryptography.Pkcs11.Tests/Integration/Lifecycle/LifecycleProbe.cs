using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>What <see cref="LifecycleProbeChild"/> does with the module, in a process of its own.</summary>
internal enum ProbeScenario
{
    /// <summary>
    /// Workers use the token and wait; the library is disposed (<c>C_Finalize</c>, the module held loaded); then the
    /// workers exit.
    /// </summary>
    FinalizeWithLiveThreads,

    /// <summary>The control: the workers exit before the library is disposed.</summary>
    FinalizeAfterTheThreadsExit,

    /// <summary>
    /// As <see cref="FinalizeWithLiveThreads"/>, but with no other load of the module held, so disposing the library
    /// (<c>C_Finalize</c>, then the last <c>dlclose</c>) unloads the module unless it stays mapped; then the workers
    /// exit. Reports <see cref="LifecycleProbe.MappedAfterUnload"/> when the module is still mapped after the unload.
    /// Linux only (it reads <c>/proc/self/maps</c>).
    /// </summary>
    UnloadWithLiveThreads,

    /// <summary>Load, use, dispose, twice, checking after each disposal that <c>C_Finalize</c> took effect.</summary>
    Reinitialize,

    /// <summary>
    /// The crash check's own control: native code (<c>memcmp</c>) reads every byte of a <see cref="GuardedMemory"/>
    /// buffer and none past it. Completes.
    /// </summary>
    NativeReadWithinAGuardedBuffer,

    /// <summary>
    /// The crash check's own test: native code (<c>memcmp</c>) reads one byte past a <see cref="GuardedMemory"/>
    /// buffer, into its guard page, as a module that over-reads its caller's buffer does. Kills the process.
    /// </summary>
    NativeReadPastAGuardPage,

    /// <summary>
    /// A <c>CKM_SHA256_HMAC</c> verification with no <c>C_VerifyUpdate</c>: <c>C_VerifyInit</c> under an imported generic
    /// secret key, then <c>C_VerifyFinal</c> of the empty message's MAC, through the raw dispatch. tpm2-pkcs11 dies in the
    /// <c>C_VerifyFinal</c> (Tpm2Pkcs11BackendFixture.Tpm2Pkcs11VerifiesTheHmacOfNothing); a conformant module answers
    /// CKR_OK.
    /// </summary>
    HmacVerifyFinalOfNothing,

    /// <summary>
    /// The <see cref="GuardedInputProbes"/> of one <see cref="GuardedInputFamily"/>: the module's calls given inputs that
    /// each end at a guard page, so a read past one kills the process in the call's step.
    /// </summary>
    GuardedInputs,

    /// <summary>
    /// One change to, or one look at, a token the parent process has open too, named by
    /// <see cref="LifecycleProbeChild.ChangeVariable"/>: <c>create</c> a token data object with the label
    /// <see cref="LifecycleProbeChild.LabelVariable"/>, <c>destroy</c> every object with that label, or <c>count</c> the
    /// objects of each of the labels it lists (separated by <c>;</c>), on the fixture's token; or, on the slot
    /// <see cref="LifecycleProbeChild.SlotVariable"/> names, <c>set-pin</c> (the user logs in with the first PIN on the
    /// input and sets the second), <c>login</c> (the user logs in with the first PIN), or <c>wrong-pins</c> (the number
    /// <see cref="LifecycleProbeChild.LabelVariable"/> holds of user logins with a wrong PIN). Reports what it found
    /// and each call's answer, one line each.
    /// </summary>
    ChangeTheToken,
}

/// <summary>How a <see cref="LifecycleProbe"/> child process ended.</summary>
/// <param name="Scenario">What the child did.</param>
/// <param name="ExitCode">The child's exit code: 128 + the signal's number when a signal ended it on Linux and macOS,
/// the NTSTATUS that ended it on Windows, -1 when it hung and was killed.</param>
/// <param name="Result">What the child last wrote to its result file: <see cref="LifecycleProbe.Completed"/> (and, on the
/// lines after it, what the scenario reports), a step it started (<see cref="LifecycleProbe.StepPrefix"/>) and did not
/// finish, or empty when nothing.</param>
/// <param name="Output">The child's standard output and error.</param>
internal readonly record struct ProbeOutcome(ProbeScenario Scenario, int ExitCode, string Result, string Output)
{
    /// <summary>The child ran its scenario to the end and exited cleanly.</summary>
    public bool Completed => ExitCode == 0 && Result.Split('\n')[0].TrimEnd() == LifecycleProbe.Completed;

    /// <summary>What a completed scenario reported after <see cref="LifecycleProbe.Completed"/>, one line each.</summary>
    public IReadOnlyList<string> Report => Completed ? [.. Result.Split('\n').Skip(1).Select(line => line.TrimEnd())] : [];

    /// <summary>The step the child was in when it ended, when it ended in one.</summary>
    public string? LastStep => Result.StartsWith(LifecycleProbe.StepPrefix, StringComparison.Ordinal) ? Result[LifecycleProbe.StepPrefix.Length..] : null;

    /// <summary>
    /// The fault that ended the child, when one did: a signal a fault raises (SIGSEGV, SIGBUS, SIGILL, SIGFPE, or the
    /// SIGABRT of a runtime that aborts on one) on Linux and macOS, an access violation or a fail-fast on Windows.
    /// <see langword="null"/> when the child exited, or was killed for hanging.
    /// </summary>
    public string? Fault => OperatingSystem.IsWindows()
        ? unchecked((uint)ExitCode) switch
        {
            0xC0000005 => "STATUS_ACCESS_VIOLATION",
            0xC000001D => "STATUS_ILLEGAL_INSTRUCTION",
            0xC0000409 => "STATUS_STACK_BUFFER_OVERRUN (a fail-fast)",
            _ => null,
        }
        : (ExitCode - 128) switch
        {
            4 => "SIGILL",
            6 => "SIGABRT",
            7 when !OperatingSystem.IsMacOS() => "SIGBUS",
            8 => "SIGFPE",
            10 when OperatingSystem.IsMacOS() => "SIGBUS",
            11 => "SIGSEGV",
            _ => null,
        };

    /// <summary>How the child ended, its last step and the tail of its output, for a failure message.</summary>
    public string Describe()
    {
        string end = ExitCode == -1 ? "hung and was killed" : Fault is { } fault ? $"died on {fault} (exit code {ExitCode})" : $"exited with code {ExitCode}";
        string where = LastStep is { } step ? $" in {step}" : Result.Length > 0 ? $", result '{Result}'" : ", with no result";
        return $"The {Scenario} probe process {end}{where}:\n{LifecycleProbe.Tail(Output)}";
    }
}

/// <summary>
/// Runs <see cref="LifecycleProbeChild"/> in a child process: this test assembly, running that one test, over a
/// backend's module, which the child loads afresh. For what cannot run beside the fixture's own load of the module
/// (finalizing it), or can kill the process: a module that crashes when a thread exits after <c>C_Finalize</c>, or
/// one that reads past its caller's buffer. A crash then fails the test that started the child, naming the step the
/// child was in, instead of taking the test host down; and a crash a backend is known for can have a tripwire,
/// <see cref="Assert_Crashes(ProbeOutcome, string)"/>, that fails once the crash is fixed.
/// </summary>
internal static class LifecycleProbe
{
    /// <summary>What the child writes to its result file when the scenario ran to the end.</summary>
    internal const string Completed = "completed";

    /// <summary>What precedes a step's name in the result file while the child is in it (<see cref="LifecycleProbeChild.Step"/>).</summary>
    internal const string StepPrefix = "step: ";

    /// <summary>What <see cref="ProbeScenario.UnloadWithLiveThreads"/> reports when the module is still mapped after its
    /// last unload.</summary>
    internal const string MappedAfterUnload = "the module is mapped after its last unload";

    /// <summary>Asserts the child ran <paramref name="scenario"/> to the end and exited cleanly.</summary>
    /// <param name="backend">The backend whose module the child loads.</param>
    /// <param name="scenario">What the child does.</param>
    /// <param name="moduleParameters">The module's C_Initialize parameters (NSS's configuration string).</param>
    /// <param name="makesKeys">False for a token that cannot make a session AES key or EC key pair, whose workers
    /// then use only sessions and the RNG.</param>
    /// <param name="environment">Variables the child gets on top of this process's environment: the module's
    /// configuration where another fixture can set the same process-wide variable.</param>
    internal static void Assert_Completes(IPkcs11Backend backend, ProbeScenario scenario, string? moduleParameters = null, bool makesKeys = true,
        IReadOnlyDictionary<string, string>? environment = null)
        => Assert_Completes(Run(backend, scenario, moduleParameters, makesKeys, environment));

    /// <summary>Asserts the child ran its scenario to the end and exited cleanly.</summary>
    internal static void Assert_Completes(ProbeOutcome outcome)
        => Assert.True(outcome.Completed, outcome.Describe());

    /// <summary>
    /// Asserts the child died of a fault (<see cref="ProbeOutcome.Fault"/>) in a step whose name contains
    /// <paramref name="inStep"/>: the tripwire of a crash a backend is known for. It fails once the crash is fixed, the
    /// scenario then completing, and when the child fails or crashes anywhere else, which would otherwise pass for the
    /// known crash.
    /// </summary>
    /// <param name="backend">The backend whose module the child loads.</param>
    /// <param name="scenario">What the child does.</param>
    /// <param name="inStep">Part of the name of the step the crash is expected in (<see cref="LifecycleProbeChild.Step"/>).</param>
    /// <param name="moduleParameters">The module's C_Initialize parameters (NSS's configuration string).</param>
    /// <param name="environment">Variables the child gets on top of this process's environment.</param>
    internal static void Assert_Crashes(IPkcs11Backend backend, ProbeScenario scenario, string inStep, string? moduleParameters = null,
        IReadOnlyDictionary<string, string>? environment = null)
        => Assert_Crashes(Run(backend, scenario, moduleParameters, environment: environment), inStep);

    /// <summary>Asserts the child died of a fault in a step whose name contains <paramref name="inStep"/>.</summary>
    internal static void Assert_Crashes(ProbeOutcome outcome, string inStep)
    {
        Assert.True(outcome.Fault is not null && outcome.LastStep?.Contains(inStep, StringComparison.Ordinal) == true,
            $"Expected the {outcome.Scenario} probe process to die of a fault in a step naming '{inStep}'. {outcome.Describe()}");
    }

    /// <summary>Runs the child over the backend's module.</summary>
    /// <param name="backend">The backend whose module the child loads.</param>
    /// <param name="scenario">What the child does.</param>
    /// <param name="moduleParameters">The module's C_Initialize parameters (NSS's configuration string).</param>
    /// <param name="makesKeys">False for a token that cannot make a session AES key or EC key pair.</param>
    /// <param name="environment">Variables the child gets on top of this process's environment.</param>
    /// <param name="initializesToken">True for a module that keeps its tokens in memory (Craton HSM): the child's own
    /// instance has no fixture token, so the child initializes the fixture's slot with its label, SO PIN and user PIN.</param>
    /// <param name="pins">More PINs for the scenario (<see cref="ProbeScenario.ChangeTheToken"/>), sent down the pipe after
    /// the fixture's, one line each.</param>
    internal static ProbeOutcome Run(IPkcs11Backend backend, ProbeScenario scenario, string? moduleParameters,
        bool makesKeys = true, IReadOnlyDictionary<string, string>? environment = null, bool initializesToken = false,
        IReadOnlyList<byte[]>? pins = null)
    {
        string resultPath = Path.Join(Path.GetTempPath(), $"lifecycle-probe-{Guid.NewGuid():N}.txt");
        List<string> arguments = [typeof(LifecycleProbeChild).Assembly.Location];
        // The coverage leg builds the Microsoft.Testing.Platform entry point, whose options differ from the in-process
        // console runner's.
#if MTP_RUNNER
        arguments.AddRange(["--filter-method", $"{typeof(LifecycleProbeChild).FullName}.{nameof(LifecycleProbeChild.Run)}", "--no-ansi"]);
#else
        arguments.AddRange(["-method", $"{typeof(LifecycleProbeChild).FullName}.{nameof(LifecycleProbeChild.Run)}", "-noColor"]);
#endif
        // The child inherits the fixture's environment (the module's configuration), plus what it is to probe.
        var variables = new Dictionary<string, string>
        {
            [LifecycleProbeChild.LibraryVariable] = backend.LibraryPath,
            [LifecycleProbeChild.TokenVariable] = backend.TokenLabel,
            [LifecycleProbeChild.LoginVariable] = backend.RequiresUserLogin ? "1" : "0",
            [LifecycleProbeChild.AesVariable] = makesKeys && backend.Supports(CKM.CKM_AES_KEY_GEN) ? "1" : "0",
            [LifecycleProbeChild.EcdsaVariable] = makesKeys && backend.Supports(CKM.CKM_EC_KEY_PAIR_GEN) && backend.Supports(CKM.CKM_ECDSA) ? "1" : "0",
            [LifecycleProbeChild.ScenarioVariable] = scenario.ToString(),
            [LifecycleProbeChild.ResultVariable] = resultPath,
        };
        if (moduleParameters is not null)
            variables[LifecycleProbeChild.ParametersVariable] = moduleParameters;
        if (initializesToken)
        {
            variables[LifecycleProbeChild.InitializeTokenVariable] = "1";
            variables[LifecycleProbeChild.SlotVariable] = ((ulong)backend.SlotId).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        foreach ((string name, string value) in environment ?? new Dictionary<string, string>())
            variables[name] = value;

        byte[] input = [.. backend.RequiresUserLogin ? [.. backend.UserPin.Span, (byte)'\n'] : Array.Empty<byte>(),
            .. initializesToken ? [.. backend.SoPin.Span, (byte)'\n'] : Array.Empty<byte>(),
            .. (pins ?? []).SelectMany(pin => (byte[])[.. pin, (byte)'\n'])];
        try
        {
            // The child inherits no handle but its pipes (ChildProcess): on Windows it would otherwise hold whatever file
            // another backend's test had open at that moment, and that test's C_DestroyObject would fail. The PINs go
            // down a pipe, one line each, not through the environment, which other processes can read.
            ChildProcessResult child = ChildProcess.Run(DotnetHost(), arguments, variables, input, TimeSpan.FromMinutes(2));
            return new ProbeOutcome(scenario, child.TimedOut ? -1 : child.ExitCode, ReadResult(resultPath), child.Output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            File.Delete(resultPath);
        }
    }

    private static string ReadResult(string path) => File.Exists(path) ? File.ReadAllText(path).Trim() : string.Empty;

    /// <summary>The last <paramref name="lines"/> lines of a child's output, for a failure message.</summary>
    internal static string Tail(string output, int lines = 40)
        => string.Join('\n', output.Split('\n').TakeLast(lines));

    // The dotnet host that runs this assembly: the process itself under `dotnet <dll>`, otherwise the one that
    // `dotnet test` names, the one under DOTNET_ROOT, or the one on PATH.
    private static string DotnetHost()
    {
        string executable = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet";
        if (Environment.ProcessPath is { } self && Path.GetFileName(self) == executable)
            return self;
        if (Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host && File.Exists(host))
            return host;
        if (Environment.GetEnvironmentVariable("DOTNET_ROOT") is { Length: > 0 } root && File.Exists(Path.Join(root, executable)))
            return Path.Join(root, executable);
        return executable;
    }
}

/// <summary>
/// The child side of <see cref="LifecycleProbe"/>: skips unless <see cref="LifecycleProbe.Run"/> started this process.
/// </summary>
[NoBackendCollection("Runs only in the child process LifecycleProbe starts, where no fixture loads the module.")]
public sealed class LifecycleProbeChild
{
    internal const string LibraryVariable = "PKCS11_TEST_LIFECYCLE_PROBE_LIBRARY";
    internal const string TokenVariable = "PKCS11_TEST_LIFECYCLE_PROBE_TOKEN";
    internal const string LoginVariable = "PKCS11_TEST_LIFECYCLE_PROBE_LOGIN";
    internal const string AesVariable = "PKCS11_TEST_LIFECYCLE_PROBE_AES";
    internal const string EcdsaVariable = "PKCS11_TEST_LIFECYCLE_PROBE_ECDSA";
    internal const string ScenarioVariable = "PKCS11_TEST_LIFECYCLE_PROBE_SCENARIO";
    internal const string ResultVariable = "PKCS11_TEST_LIFECYCLE_PROBE_RESULT";
    internal const string ParametersVariable = "PKCS11_TEST_LIFECYCLE_PROBE_PARAMETERS";
    internal const string InitializeTokenVariable = "PKCS11_TEST_LIFECYCLE_PROBE_INITIALIZE_TOKEN";
    internal const string SlotVariable = "PKCS11_TEST_LIFECYCLE_PROBE_SLOT";
    internal const string GuardedFamilyVariable = "PKCS11_TEST_GUARDED_INPUT_FAMILY";
    internal const string GuardedSkipVariable = "PKCS11_TEST_GUARDED_INPUT_SKIP";
    internal const string GuardedOnlyVariable = "PKCS11_TEST_GUARDED_INPUT_ONLY";
    internal const string GuardedChecksVariable = "PKCS11_TEST_GUARDED_INPUT_CHECKS";
    internal const string ChangeVariable = "PKCS11_TEST_TOKEN_CHANGE";
    internal const string LabelVariable = "PKCS11_TEST_TOKEN_CHANGE_LABEL";

    private const int Workers = 4;

    private string _libraryPath = string.Empty;
    private string _tokenLabel = string.Empty;
    private bool _aes;
    private bool _ecdsa;
    private string? _parameters;
    private byte[] _pin = [];
    private byte[] _soPin = [];
    private bool _initializeToken;
    private string _resultPath = string.Empty;
    private readonly List<string> _report = [];

    [Fact]
    public void Run()
    {
        string? libraryPath = Environment.GetEnvironmentVariable(LibraryVariable);
        string? resultPath = Environment.GetEnvironmentVariable(ResultVariable);
        if (string.IsNullOrEmpty(libraryPath) || string.IsNullOrEmpty(resultPath))
            Assert.Skip("Runs only as the child process of LifecycleProbe.");

        _libraryPath = libraryPath;
        _tokenLabel = Environment.GetEnvironmentVariable(TokenVariable) ?? string.Empty;
        _aes = Environment.GetEnvironmentVariable(AesVariable) == "1";
        _ecdsa = Environment.GetEnvironmentVariable(EcdsaVariable) == "1";
        _parameters = Environment.GetEnvironmentVariable(ParametersVariable);
        _resultPath = resultPath;
        var scenario = Enum.Parse<ProbeScenario>(Environment.GetEnvironmentVariable(ScenarioVariable) ?? string.Empty);
        if (Environment.GetEnvironmentVariable(LoginVariable) == "1")
            _pin = Encoding.UTF8.GetBytes(Console.In.ReadLine() ?? string.Empty);
        _initializeToken = Environment.GetEnvironmentVariable(InitializeTokenVariable) == "1";
        if (_initializeToken)
            _soPin = Encoding.UTF8.GetBytes(Console.In.ReadLine() ?? string.Empty);

        try
        {
            // Held, never freed: a module whose unload frees state that other threads still hold would otherwise crash
            // this process whatever the scenario. Not for the scenario that unloads it.
            IntPtr image = scenario == ProbeScenario.UnloadWithLiveThreads ? IntPtr.Zero : NativeLibrary.Load(libraryPath);
            switch (scenario)
            {
                case ProbeScenario.Reinitialize:
                    Reinitialize(image);
                    break;
                case ProbeScenario.FinalizeWithLiveThreads or ProbeScenario.FinalizeAfterTheThreadsExit or ProbeScenario.UnloadWithLiveThreads:
                    FinalizeWithWorkers(scenario);
                    break;
                case ProbeScenario.NativeReadWithinAGuardedBuffer or ProbeScenario.NativeReadPastAGuardPage:
                    ReadAGuardedBuffer(pastTheEnd: scenario == ProbeScenario.NativeReadPastAGuardPage);
                    break;
                case ProbeScenario.HmacVerifyFinalOfNothing:
                    VerifyTheHmacOfNothing();
                    break;
                case ProbeScenario.GuardedInputs:
                    GuardedInputs();
                    break;
                case ProbeScenario.ChangeTheToken:
                    ChangeTheToken();
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(scenario), scenario, "No such probe scenario.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(_pin);
            CryptographicOperations.ZeroMemory(_soPin);
        }

        File.WriteAllLines(resultPath, [LifecycleProbe.Completed, .. _report]);
    }

    /// <summary>
    /// Records that the child is entering <paramref name="name"/>, a call that may crash it: written to the result file
    /// before the call, so a child that dies in it leaves the step's name for <see cref="ProbeOutcome.LastStep"/>. The
    /// next step, or the end of the scenario, overwrites it.
    /// </summary>
    internal void Step(string name) => File.WriteAllText(_resultPath, LifecycleProbe.StepPrefix + name);

    /// <summary>Adds a line to what the scenario reports once it completes (<see cref="ProbeOutcome.Report"/>).</summary>
    internal void Report(string line) => _report.Add(line);

    // memcmp of a GuardedMemory buffer against a copy: of its own length, or one byte more, which reads into its guard
    // page and faults in native code, as a module that over-reads a caller's buffer does.
    private unsafe void ReadAGuardedBuffer(bool pastTheEnd)
    {
        byte[] contents = [.. "a guarded buffer"u8, 0x00];
        using var guarded = GuardedMemory.Of(contents.AsSpan(0, contents.Length - 1));
        nuint length = (nuint)(pastTheEnd ? contents.Length : contents.Length - 1);
        Step($"memcmp of {length} bytes from a {guarded.Length}-byte guarded buffer");
        fixed (byte* copy = contents)
            Assert.Equal(0, GuardedMemory.NativeCompare(guarded.Address, (IntPtr)copy, length));
        Report($"read {length} bytes");
    }

    // C_VerifyInit(CKM_SHA256_HMAC), then C_VerifyFinal of HMAC(key, empty) with no C_VerifyUpdate between them, which
    // must answer CKR_OK. The key is a random one, imported for the probe and destroyed after it.
    private void VerifyTheHmacOfNothing()
    {
        using Pkcs11Library library = Load();
        (Pkcs11Slot slot, Pkcs11Login? login) = OpenToken(library);
        using (login)
        {
            using Pkcs11Session session = login?.OpenSession(SessionAccess.ReadWrite) ?? slot.OpenSession(SessionAccess.ReadWrite);
            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            ObjectHandle key = TestKeys.CreateGenericSecretKey(session.Core, rawKey);
            try
            {
                LowLevelPkcs11Library lowLevel = library.LowLevelLibrary!;
                var sid = (NativeCULong)session.Core.SessionId;
                CKR init;
                using (var scope = new MechanismParameterScope())
                {
                    CK_MECHANISM mechanism = new Mechanism(CKM.CKM_SHA256_HMAC).Marshal(scope, out _);
                    init = lowLevel.C_VerifyInit(sid, in mechanism, (NativeCULong)key.ObjectId);
                }
                Assert.Equal(CKR.CKR_OK, init);

                Step("C_VerifyFinal of the empty message's MAC, with no C_VerifyUpdate");
                CKR final = lowLevel.C_VerifyFinal(sid, HMACSHA256.HashData(rawKey, ReadOnlySpan<byte>.Empty));
                Report($"C_VerifyFinal answered {final}");
                Assert.Equal(CKR.CKR_OK, final);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawKey);
                session.Core.DestroyObject(key);
            }
        }
    }

    private Pkcs11Library Load()
        => Pkcs11Library.Load(_libraryPath, _parameters is null ? null : new Pkcs11LibraryOptions { ModuleParameters = _parameters });

    private (Pkcs11Slot Slot, Pkcs11Login? Login) OpenToken(Pkcs11Library library)
    {
        if (_initializeToken)
            InitializeToken(library);
        Pkcs11Slot slot = library.GetSlotList().FirstOrDefault(s => s.GetTokenInfo().Label == _tokenLabel)
            ?? throw new Xunit.Sdk.XunitException($"The module has no token '{_tokenLabel}'.");
        Pkcs11Login? login = _pin.Length > 0 ? slot.ShareOrLogin(LoginCredential.FromPinSource(() => new SecurePin(_pin))) : null;
        return (slot, login);
    }

    // The token a module that keeps its tokens in memory has only in the fixture's process: the SO initializes the
    // fixture's slot with its label, then sets the user PIN.
    private void InitializeToken(Pkcs11Library library)
    {
        ulong slotId = ulong.Parse(Environment.GetEnvironmentVariable(SlotVariable) ?? string.Empty, System.Globalization.CultureInfo.InvariantCulture);
        Pkcs11Slot slot = library.GetSlotList(tokenPresent: false).FirstOrDefault(s => s.SlotId.Value == slotId)
            ?? throw new Xunit.Sdk.XunitException($"The module has no slot {slotId}.");
        using (var soPin = new SecurePin(_soPin))
            slot.InitTokenWithPin(soPin, _tokenLabel);
        using var so = new SecurePin(_soPin);
        using Pkcs11Login login = slot.Login(TokenUser.SecurityOfficer, so);
        using var userPin = new SecurePin(_pin);
        login.InitUserPinWithPin(userPin);
    }

    // The guarded-input probes of one family (GuardedInputTestCases), each in a session of its own over the token.
    private void GuardedInputs()
    {
        var family = Enum.Parse<GuardedInputFamily>(Environment.GetEnvironmentVariable(GuardedFamilyVariable) ?? string.Empty);
        HashSet<string> skip = [.. (Environment.GetEnvironmentVariable(GuardedSkipVariable) ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries)];
        string? only = Environment.GetEnvironmentVariable(GuardedOnlyVariable) is { Length: > 0 } one ? one : null;
        bool checksAnswers = Environment.GetEnvironmentVariable(GuardedChecksVariable) != "0";

        using Pkcs11Library library = Load();
        (Pkcs11Slot slot, Pkcs11Login? login) = OpenToken(library);
        using (login)
        {
            using var probes = new GuardedInputProbes(library.LowLevelLibrary!, slot,
                () => login?.OpenSession(SessionAccess.ReadWrite) ?? slot.OpenSession(SessionAccess.ReadWrite), Step, Report, skip, only, checksAnswers);
            probes.Run(family);
        }
    }

    // One change to, or one look at, the token the parent has open too (ProbeScenario.ChangeTheToken).
    private void ChangeTheToken()
    {
        string change = Environment.GetEnvironmentVariable(ChangeVariable) ?? string.Empty;
        string label = Environment.GetEnvironmentVariable(LabelVariable) ?? string.Empty;
        using Pkcs11Library library = Load();
        if (change is "create" or "destroy" or "count")
        {
            (Pkcs11Slot slot, Pkcs11Login? login) = OpenToken(library);
            using (login)
            {
                using Pkcs11Session session = login?.OpenSession(SessionAccess.ReadWrite) ?? slot.OpenSession(SessionAccess.ReadWrite);
                switch (change)
                {
                    case "create":
                        using (var template = ObjectTemplate.ForData().Label(label).Value("made by another process"u8.ToArray())
                            .OnToken(true).Build())
                            session.CreateObject(template).Dispose();
                        Report("created");
                        break;
                    case "destroy":
                        int destroyed = 0;
                        using (var byLabel = new ObjectAttribute(CKA.CKA_LABEL, label))
                        {
                            foreach (ObjectHandle handle in session.Core.FindAllObjects([byLabel]))
                            {
                                session.Core.DestroyObject(handle);
                                destroyed++;
                            }
                        }
                        Report($"destroyed {destroyed}");
                        break;
                    default:
                        foreach (string one in label.Split(';'))
                        {
                            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, one);
                            Report($"{one}: {session.Core.FindAllObjects([attrLabel]).Count}");
                        }
                        break;
                }
            }
            return;
        }

        LowLevelPkcs11Library lowLevel = library.LowLevelLibrary!;
        var slotId = (NativeCULong)ulong.Parse(Environment.GetEnvironmentVariable(SlotVariable) ?? string.Empty, System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(CKR.CKR_OK, lowLevel.C_OpenSession(slotId, (NativeCULong)(CKF.CKF_SERIAL_SESSION | CKF.CKF_RW_SESSION), out NativeCULong sid));
        byte[] first = Encoding.UTF8.GetBytes(Console.In.ReadLine() ?? string.Empty);
        byte[] second = change == "set-pin" ? Encoding.UTF8.GetBytes(Console.In.ReadLine() ?? string.Empty) : [];
        byte[] wrong = Encoding.ASCII.GetBytes($"kl-wrong-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}");
        try
        {
            switch (change)
            {
                case "set-pin":
                    CKR login = lowLevel.C_Login(sid, CKU.CKU_USER, first);
                    Report($"C_Login {login}");
                    if (login == CKR.CKR_OK)
                    {
                        Report($"C_SetPIN {lowLevel.C_SetPIN(sid, first, second)}");
                        lowLevel.C_Logout(sid);
                    }
                    break;
                case "login":
                    CKR rv = lowLevel.C_Login(sid, CKU.CKU_USER, first);
                    Report($"C_Login {rv}");
                    if (rv == CKR.CKR_OK)
                        lowLevel.C_Logout(sid);
                    break;
                case "wrong-pins":
                    int tries = int.Parse(label, System.Globalization.CultureInfo.InvariantCulture);
                    for (int i = 0; i < tries; i++)
                        Report($"C_Login {lowLevel.C_Login(sid, CKU.CKU_USER, wrong)}");
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(change), change, "No such token change.");
            }
        }
        finally
        {
            lowLevel.C_CloseSession(sid);
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(second);
        }
    }

    // A session, the RNG and, where the token has them, an AES key and an ECDSA key pair that signs: the key
    // generation and the signature's nonce draw on the module's own RNG, as the token RNG may not. The session is
    // closed on return.
    private void UseTheToken(Pkcs11Slot slot, Pkcs11Login? login)
    {
        using Pkcs11Session session = login?.OpenSession(SessionAccess.ReadWrite) ?? slot.OpenSession(SessionAccess.ReadWrite);
        Assert.Equal(32, session.GenerateRandom(32).Length);
        if (_aes)
        {
            using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES).ValueLen(32).Encrypt().Decrypt().Build();
            using Pkcs11Key key = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template);
            using var read = session.Core.GetAttributeValue(key.PrivateHandle, [CKA.CKA_VALUE_LEN]);
            Assert.Equal(32UL, read[0].GetValueAsUlong());
        }
        if (_ecdsa)
        {
            using Pkcs11Key pair = session.GenerateEcSigningKeyPair();
            Assert.NotEmpty(pair.Sign(new Mechanism(CKM.CKM_ECDSA), SHA256.HashData("lifecycle probe"u8)));
        }
    }

    // Load, use, dispose (this load initialized the module, so its disposal finalizes it), twice. After each disposal
    // a C_Initialize straight through the module's function list must answer CKR_OK: CKR_CRYPTOKI_ALREADY_INITIALIZED
    // would say the C_Finalize took no effect (PKCS#11 v3.2 §5.4.1, §5.4.2). A Pkcs11Library cannot tell, as it takes
    // that answer for success.
    private void Reinitialize(IntPtr image)
    {
        for (int round = 1; round <= 2; round++)
        {
            using (Pkcs11Library library = Load())
            {
                (Pkcs11Slot slot, Pkcs11Login? login) = OpenToken(library);
                using (login)
                    UseTheToken(slot, login);
            }

            CKR initialize = Initialize(image, _parameters);
            Assert.True(initialize == CKR.CKR_OK,
                $"Round {round}: C_Initialize after the last load's C_Finalize answered {initialize}: the C_Finalize took no effect.");
            Assert.Equal(CKR.CKR_OK, Finalize(image));
        }
    }

    // Workers each open a session, use the token, close the session and wait. The library is then disposed while they
    // wait (or after they exit, for the control), and they exit.
    private void FinalizeWithWorkers(ProbeScenario scenario)
    {
        Pkcs11Library library = Load();
        (Pkcs11Slot slot, Pkcs11Login? login) = OpenToken(library);

        using var done = new CountdownEvent(Workers);
        using var release = new ManualResetEventSlim();
        Exception? failure = null;
        var threads = new Thread[Workers];
        for (int i = 0; i < Workers; i++)
        {
            threads[i] = new Thread(() =>
            {
                try
                {
                    UseTheToken(slot, login);
                }
                catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or ObjectDisposedException or Xunit.Sdk.XunitException)
                {
                    // Handed back to the main thread: an exception left on a worker would end the child unreported.
                    Interlocked.CompareExchange(ref failure, ex, null);
                }
                done.Signal();
                release.Wait(TestContext.Current.CancellationToken);
            })
            { IsBackground = true };
            threads[i].Start();
        }

        Assert.True(done.Wait(TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken), "The workers did not finish their work.");
        if (failure is not null)
            throw new InvalidOperationException("A worker failed.", failure);

        if (scenario == ProbeScenario.FinalizeAfterTheThreadsExit)
            ReleaseAndJoin(release, threads);

        login?.Dispose();
        Step("C_Finalize and the unload, with the workers alive");
        library.Dispose();
        if (scenario == ProbeScenario.UnloadWithLiveThreads && IsMapped(_libraryPath))
            Report(LifecycleProbe.MappedAfterUnload);

        if (scenario != ProbeScenario.FinalizeAfterTheThreadsExit)
        {
            Step("the workers' exit");
            ReleaseAndJoin(release, threads);
        }

        // A thread-exit handler that reads freed state crashes as the thread retires, so give it the time.
        Thread.Sleep(TimeSpan.FromSeconds(1));
    }

    // Whether a file mapping of the process is the module's (Linux: /proc/self/maps names each mapped file).
    private static bool IsMapped(string libraryPath)
    {
        string path = new FileInfo(libraryPath).ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? Path.GetFullPath(libraryPath);
        return File.ReadLines("/proc/self/maps").Any(line => line.EndsWith(" " + path, StringComparison.Ordinal));
    }

    private static void ReleaseAndJoin(ManualResetEventSlim release, Thread[] threads)
    {
        release.Set();
        foreach (Thread thread in threads)
            Assert.True(thread.Join(TimeSpan.FromSeconds(10)), "A worker did not exit.");
    }

    private static unsafe CKR Initialize(IntPtr image, string? moduleParameters)
    {
        IntPtr reserved = moduleParameters is null ? IntPtr.Zero : Marshal.StringToCoTaskMemUTF8(moduleParameters);
        try
        {
            var args = new CK_C_INITIALIZE_ARGS { Flags = (NativeCULong)CKF.CKF_OS_LOCKING_OK, Reserved = reserved };
            byte* block = stackalloc byte[Pkcs11Marshal.SizeOf<CK_C_INITIALIZE_ARGS>()];
            Pkcs11Marshal.WriteStructure((IntPtr)block, in args);
            return (CKR)(ulong)Table(image).C_Initialize((IntPtr)block);
        }
        finally
        {
            Marshal.FreeCoTaskMem(reserved);
        }
    }

    private static unsafe CKR Finalize(IntPtr image) => (CKR)(ulong)Table(image).C_Finalize(IntPtr.Zero);

    private static unsafe CryptokiTable Table(IntPtr image)
    {
        var getFunctionList = (delegate* unmanaged[Cdecl]<IntPtr*, NativeCULong>)NativeLibrary.GetExport(image, "C_GetFunctionList");
        IntPtr list;
        Assert.Equal(CKR.CKR_OK, (CKR)(ulong)getFunctionList(&list));
        return CryptokiTable.Read(list, 2);
    }
}
