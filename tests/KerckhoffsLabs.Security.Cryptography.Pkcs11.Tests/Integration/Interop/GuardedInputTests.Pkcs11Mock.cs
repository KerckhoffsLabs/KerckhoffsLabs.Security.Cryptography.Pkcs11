using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over pkcs11-mock — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("Mock")]
public sealed class GuardedInputTests_Pkcs11Mock(MockBackendFixture backend)
{
    private readonly MockBackendFixture _backend = backend;

    [Theory]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family)
    {
        // pkcs11-mock's answers are canned: only what it reads is checked.
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family, new GuardedInputOptions { ChecksAnswers = false });
    }
}
