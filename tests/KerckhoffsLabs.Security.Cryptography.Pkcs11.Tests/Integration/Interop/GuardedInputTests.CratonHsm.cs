using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over Craton HSM — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("CratonHsm")]
public sealed class GuardedInputTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family)
    {
        // Craton HSM keeps its tokens in memory, so the child's instance of the module initializes the fixture's token.
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family, new GuardedInputOptions { InitializesToken = true });
    }
}
