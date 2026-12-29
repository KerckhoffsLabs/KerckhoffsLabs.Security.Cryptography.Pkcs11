using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over FreeHSM — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("FreeHsm")]
public sealed class GuardedInputTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family) =>
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family);
}
