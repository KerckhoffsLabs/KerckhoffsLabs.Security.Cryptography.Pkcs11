using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over BouncyHsm — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("BouncyHsm")]
public sealed class GuardedInputTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family) =>
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family);
}
