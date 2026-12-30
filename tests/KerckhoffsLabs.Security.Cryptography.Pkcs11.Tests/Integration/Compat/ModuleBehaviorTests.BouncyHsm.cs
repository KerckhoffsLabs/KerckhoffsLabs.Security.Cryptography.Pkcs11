using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// What the library detects and learns about BouncyHSM, against what its fixture declares — thin wrapper over <see cref="ModuleBehaviorTestCases"/>.
/// </summary>
[Collection("BouncyHsm")]
public sealed class ModuleBehaviorTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void ResolvesTheDeclaredBehavior()
        => ModuleBehaviorTestCases.Assert_ResolvesTheDeclaredBehavior(_backend, BouncyHsmBackendFixture.DeclaredModuleBehavior);
}
