using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>How a backend's child process for <see cref="GuardedInputTestCases"/> is set up.</summary>
internal sealed record GuardedInputOptions
{
    /// <summary>The module's C_Initialize parameters (NSS's configuration string).</summary>
    public string? ModuleParameters { get; init; }

    /// <summary>Variables the child gets on top of this process's environment (SoftHSM2's configuration).</summary>
    public IReadOnlyDictionary<string, string>? Environment { get; init; }

    /// <summary>The probes not to run: those the backend is known to crash on, which a tripwire runs alone.</summary>
    public IReadOnlyCollection<string> Skip { get; init; } = [];

    /// <summary>True for a module that keeps its tokens in memory (Craton HSM), whose fixture token the child's own
    /// instance of the module does not have: the child initializes it, with the fixture's label and PINs.</summary>
    public bool InitializesToken { get; init; }

    /// <summary>False for a module whose answers are canned (pkcs11-mock): only what it reads is checked.</summary>
    public bool ChecksAnswers { get; init; } = true;
}

/// <summary>
/// Every input the module reads ends at a page it may not read, on every backend: a signature or MAC (full-length and
/// one byte short), the data signed or verified, a ciphertext (whole and short), an IV, a mechanism parameter
/// (<c>CK_GCM_PARAMS</c>, <c>CK_RSA_PKCS_PSS_PARAMS</c>, <c>CK_RSA_PKCS_OAEP_PARAMS</c>), an attribute value and a wrapped
/// key. A module that reads past the length it is given then faults on every run, not only when the bytes past the end
/// happen to make a difference (opencryptoki's HMAC <c>C_Verify</c> was a one-in-256 flake, cbd038c7).
/// </summary>
/// <remarks>
/// The calls go through the low-level layer, which passes the caller's spans and parameter pointers on as they are, from
/// <see cref="GuardedInputProbes"/> in a child process (<see cref="LifecycleProbe"/>), one per
/// <see cref="GuardedInputFamily"/>: a fault kills the child, and the test fails naming the call it died in, instead of
/// taking the test host down. The unit tests over fake modules (<c>BufferBoundaryTests</c>) check the library's own
/// marshalling the same way; these check the modules.
/// </remarks>
internal static class GuardedInputTestCases
{
    public static TheoryData<GuardedInputFamily> Families => [.. Enum.GetValues<GuardedInputFamily>()];

    // Each probe of the family the token can run, in a child process, completes: no read past an input. A family the
    // token can run none of skips.
    internal static void Assert_GuardedInputs_AreReadWithinTheirLength(IPkcs11Backend backend, GuardedInputFamily family, GuardedInputOptions? options = null)
    {
        ProbeOutcome outcome = Run(backend, family, options ?? new GuardedInputOptions(), only: null);
        LifecycleProbe.Assert_Completes(outcome);
        foreach (string line in outcome.Report)
            TestContext.Current.TestOutputHelper?.WriteLine(line);
        if (!outcome.Report.Any(line => line.StartsWith(GuardedInputProbes.Ran, StringComparison.Ordinal)))
            Assert.Skip($"The token can run none of the {family} probes:\n{string.Join('\n', outcome.Report)}");
    }

    // The probe, run alone in a child process, kills it in its own call: the tripwire of a read past an input that a
    // backend is known for. It fails once the backend reads within the input, the probe then completing.
    internal static void Assert_GuardedInput_Crashes(IPkcs11Backend backend, GuardedInputFamily family, string probe, GuardedInputOptions? options = null)
        => LifecycleProbe.Assert_Crashes(Run(backend, family, options ?? new GuardedInputOptions(), only: probe), $"{probe}: ");

    private static ProbeOutcome Run(IPkcs11Backend backend, GuardedInputFamily family, GuardedInputOptions options, string? only)
    {
        var environment = new Dictionary<string, string>(options.Environment ?? new Dictionary<string, string>())
        {
            [LifecycleProbeChild.GuardedFamilyVariable] = family.ToString(),
            [LifecycleProbeChild.GuardedSkipVariable] = string.Join(';', options.Skip),
            [LifecycleProbeChild.GuardedOnlyVariable] = only ?? string.Empty,
            [LifecycleProbeChild.GuardedChecksVariable] = options.ChecksAnswers ? "1" : "0",
        };
        return LifecycleProbe.Run(backend, ProbeScenario.GuardedInputs, options.ModuleParameters, environment: environment,
            initializesToken: options.InitializesToken);
    }
}
