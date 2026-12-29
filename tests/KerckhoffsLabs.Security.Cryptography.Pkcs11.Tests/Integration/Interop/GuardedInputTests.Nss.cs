using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>GuardedInput over NSS softoken — thin wrapper over <see cref="GuardedInputTestCases"/>, each family in a child process.</summary>
[Collection("Nss")]
public sealed class GuardedInputTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(GuardedInputTestCases.Families), MemberType = typeof(GuardedInputTestCases))]
    public void Inputs_AreReadWithinTheirLength(GuardedInputFamily family) =>
        GuardedInputTestCases.Assert_GuardedInputs_AreReadWithinTheirLength(_backend, family, new GuardedInputOptions
        {
            ModuleParameters = Settings.NssModuleParameters,
            Skip = _backend.GuardedInputsItCannotTake,
        });
}
