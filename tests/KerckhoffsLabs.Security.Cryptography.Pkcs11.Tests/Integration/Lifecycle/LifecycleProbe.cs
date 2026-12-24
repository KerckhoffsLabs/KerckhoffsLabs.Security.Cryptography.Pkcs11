using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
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

    /// <summary>As <see cref="FinalizeWithLiveThreads"/>, but the disposal also unloads the module.</summary>
    UnloadWithLiveThreads,

    /// <summary>Load, use, dispose, twice, checking after each disposal that <c>C_Finalize</c> took effect.</summary>
    Reinitialize,
}

/// <summary>
/// Runs <see cref="LifecycleProbeChild"/> in a child process: this test assembly, running that one test, over a
/// backend's module, which the child loads afresh. For what cannot run beside the fixture's own load of the module
/// (finalizing it), or can kill the process (a module that crashes when a thread exits after <c>C_Finalize</c>).
/// </summary>
internal static class LifecycleProbe
{
    /// <summary>What the child writes to its result file when the scenario ran to the end.</summary>
    internal const string Completed = "completed";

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
    {
        (int exitCode, string result, string output) = Run(backend, scenario, moduleParameters, makesKeys, environment);
        Assert.True(exitCode == 0 && result == Completed,
            $"The {scenario} probe process ended with exit code {exitCode} and result '{result}':\n{Tail(output)}");
    }

    /// <summary>Runs the child over the backend's module.</summary>
    /// <returns>The child's exit code (128 + the signal's number when a signal ended it), what it wrote to its result
    /// file (empty when nothing), and its output.</returns>
    internal static (int ExitCode, string Result, string Output) Run(IPkcs11Backend backend, ProbeScenario scenario, string? moduleParameters,
        bool makesKeys = true, IReadOnlyDictionary<string, string>? environment = null)
    {
        string resultPath = Path.Join(Path.GetTempPath(), $"lifecycle-probe-{Guid.NewGuid():N}.txt");
        var start = new ProcessStartInfo(DotnetHost())
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(typeof(LifecycleProbeChild).Assembly.Location);
        // The coverage leg builds the Microsoft.Testing.Platform entry point, whose options differ from the in-process
        // console runner's.
#if MTP_RUNNER
        start.ArgumentList.Add("--filter-method");
        start.ArgumentList.Add($"{typeof(LifecycleProbeChild).FullName}.{nameof(LifecycleProbeChild.Run)}");
        start.ArgumentList.Add("--no-ansi");
#else
        start.ArgumentList.Add("-method");
        start.ArgumentList.Add($"{typeof(LifecycleProbeChild).FullName}.{nameof(LifecycleProbeChild.Run)}");
        start.ArgumentList.Add("-noColor");
#endif
        // The child inherits the fixture's environment (the module's configuration), plus what it is to probe.
        start.Environment[LifecycleProbeChild.LibraryVariable] = backend.LibraryPath;
        start.Environment[LifecycleProbeChild.TokenVariable] = backend.TokenLabel;
        start.Environment[LifecycleProbeChild.LoginVariable] = backend.RequiresUserLogin ? "1" : "0";
        start.Environment[LifecycleProbeChild.AesVariable] = makesKeys && backend.Supports(CKM.CKM_AES_KEY_GEN) ? "1" : "0";
        start.Environment[LifecycleProbeChild.EcdsaVariable] = makesKeys && backend.Supports(CKM.CKM_EC_KEY_PAIR_GEN) && backend.Supports(CKM.CKM_ECDSA) ? "1" : "0";
        start.Environment[LifecycleProbeChild.ScenarioVariable] = scenario.ToString();
        start.Environment[LifecycleProbeChild.ResultVariable] = resultPath;
        if (moduleParameters is not null)
            start.Environment[LifecycleProbeChild.ParametersVariable] = moduleParameters;
        foreach ((string name, string value) in environment ?? new Dictionary<string, string>())
            start.Environment[name] = value;

        try
        {
            using Process child = Process.Start(start) ?? throw new InvalidOperationException("The probe process did not start.");
            var output = new StringBuilder();
            child.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
            child.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
            // The PIN goes down a pipe, not through the environment, which other processes can read.
            if (backend.RequiresUserLogin)
                child.StandardInput.WriteLine(Encoding.UTF8.GetString(backend.UserPin.Span));
            child.StandardInput.Close();
            child.BeginOutputReadLine();
            child.BeginErrorReadLine();
            if (!child.WaitForExit(TimeSpan.FromMinutes(2)))
            {
                child.Kill(entireProcessTree: true);
                child.WaitForExit();
                lock (output)
                    return (-1, "hung", output.ToString());
            }
            child.WaitForExit(); // drains the redirected streams
            string result = File.Exists(resultPath) ? File.ReadAllText(resultPath).Trim() : string.Empty;
            lock (output)
                return (child.ExitCode, result, output.ToString());
        }
        finally
        {
            File.Delete(resultPath);
        }
    }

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

    private const int Workers = 4;

    private string _libraryPath = string.Empty;
    private string _tokenLabel = string.Empty;
    private bool _aes;
    private bool _ecdsa;
    private string? _parameters;
    private byte[] _pin = [];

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
        var scenario = Enum.Parse<ProbeScenario>(Environment.GetEnvironmentVariable(ScenarioVariable) ?? string.Empty);
        if (Environment.GetEnvironmentVariable(LoginVariable) == "1")
            _pin = Encoding.UTF8.GetBytes(Console.In.ReadLine() ?? string.Empty);

        try
        {
            // Held, never freed, unless the unload is what is probed: a module whose unload frees state that other
            // threads still hold would otherwise crash this process whatever the scenario.
            IntPtr image = scenario == ProbeScenario.UnloadWithLiveThreads ? IntPtr.Zero : NativeLibrary.Load(libraryPath);
            if (scenario == ProbeScenario.Reinitialize)
                Reinitialize(image);
            else
                FinalizeWithWorkers(scenario);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(_pin);
        }

        File.WriteAllText(resultPath, LifecycleProbe.Completed);
    }

    private Pkcs11Library Load()
        => Pkcs11Library.Load(_libraryPath, _parameters is null ? null : new Pkcs11LibraryOptions { ModuleParameters = _parameters });

    private (Pkcs11Slot Slot, Pkcs11Login? Login) OpenToken(Pkcs11Library library)
    {
        Pkcs11Slot slot = library.GetSlotList().FirstOrDefault(s => s.GetTokenInfo().Label == _tokenLabel)
            ?? throw new Xunit.Sdk.XunitException($"The module has no token '{_tokenLabel}'.");
        Pkcs11Login? login = _pin.Length > 0 ? slot.ShareOrLogin(LoginCredential.FromPinSource(() => new SecurePin(_pin))) : null;
        return (slot, login);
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
        library.Dispose();

        if (scenario != ProbeScenario.FinalizeAfterTheThreadsExit)
            ReleaseAndJoin(release, threads);

        // A thread-exit handler that reads freed state crashes as the thread retires, so give it the time.
        Thread.Sleep(TimeSpan.FromSeconds(1));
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
