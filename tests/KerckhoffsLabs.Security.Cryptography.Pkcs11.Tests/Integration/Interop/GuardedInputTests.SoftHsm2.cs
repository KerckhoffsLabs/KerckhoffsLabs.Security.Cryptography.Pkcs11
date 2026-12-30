using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over SoftHSM2 — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("SoftHsm")]
public sealed class GuardedInputTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family)
    {
        // The gate fixture points the process-wide SOFTHSM2_CONF at its own token store, so name this fixture's.
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family, new GuardedInputOptions
        {
            Environment = _backend.ChildEnvironment,
            Skip = SoftHsmBackendFixture.GuardedInputsItCannotTake,
        });
    }
}
