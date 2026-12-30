using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Two processes on one SoftHSM2 token — thin wrapper over <see cref="SharedTokenTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class SharedTokenTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ObjectMadeByAnotherProcess_IsFoundAndKept() => SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend, new SharedTokenTestCases.Child(Environment: _backend.ChildEnvironment));

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ObjectDestroyedByAnotherProcess_StaysDestroyed() => SharedTokenTestCases.Assert_ObjectDestroyedByAnotherProcess_StaysDestroyed(_backend, new SharedTokenTestCases.Child(Environment: _backend.ChildEnvironment));
}
