using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// What the library detects and learns about FreeHSM, against what its fixture declares — thin wrapper over <see cref="ModuleBehaviorTestCases"/>.
/// </summary>
[Collection("FreeHsm")]
public sealed class ModuleBehaviorTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ResolvesTheDeclaredBehavior()
        => ModuleBehaviorTestCases.Assert_ResolvesTheDeclaredBehavior(_backend, FreeHsmBackendFixture.DeclaredModuleBehavior);
}
