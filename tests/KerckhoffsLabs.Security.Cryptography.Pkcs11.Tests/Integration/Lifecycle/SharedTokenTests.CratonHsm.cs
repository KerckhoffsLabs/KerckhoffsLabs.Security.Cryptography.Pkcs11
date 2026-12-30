using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Two processes on one Craton HSM token — thin wrapper over <see cref="SharedTokenTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class SharedTokenTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    private const string CrossProcessSkip =
        "The fixture keeps Craton HSM's tokens in this process's memory (persist_objects = false), so another process has tokens of its own: " +
        "since 0.11.6 Craton persists objects for a one-slot configuration only, and the fixture's has three.";

    [Fact(Skip = CrossProcessSkip)]
    public void ObjectMadeByAnotherProcess_IsFoundAndKept() => SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend);

    [Fact(Skip = CrossProcessSkip)]
    public void ObjectDestroyedByAnotherProcess_StaysDestroyed() => SharedTokenTestCases.Assert_ObjectDestroyedByAnotherProcess_StaysDestroyed(_backend);
}
