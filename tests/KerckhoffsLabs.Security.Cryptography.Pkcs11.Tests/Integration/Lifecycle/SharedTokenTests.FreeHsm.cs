using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Two processes on one FreeHSM token — thin wrapper over <see cref="SharedTokenTestCases"/>.</summary>
[Collection("FreeHsm")]
public sealed class SharedTokenTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ObjectMadeByAnotherProcess_IsFoundAndKept() => SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ObjectDestroyedByAnotherProcess_StaysDestroyed() => SharedTokenTestCases.Assert_ObjectDestroyedByAnotherProcess_StaysDestroyed(_backend);
}
