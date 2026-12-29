using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over opencryptoki — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("OpenCryptoki")]
public sealed class GuardedInputTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family)
    {
        // Without the probes it reads past, which OpenCryptokiQuirkTests runs alone (OpenCryptokiReadsAShortHmacWithinItsLength).
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family, new GuardedInputOptions { Skip = OpenCryptokiBackendFixture.GuardedInputsItReadsPast });
    }
}
