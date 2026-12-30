using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// What the library detects and learns about SoftHSMv2, against what its fixture declares — thin wrapper over <see cref="ModuleBehaviorTestCases"/>.
/// </summary>
[Collection("SoftHsm")]
public sealed class ModuleBehaviorTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ResolvesTheDeclaredBehavior()
        => ModuleBehaviorTestCases.Assert_ResolvesTheDeclaredBehavior(_backend, SoftHsmBackendFixture.ExpectedModuleBehavior);
}
