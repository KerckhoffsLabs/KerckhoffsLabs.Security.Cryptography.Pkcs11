using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Two processes on one wolfPKCS11 token — thin wrapper over <see cref="SharedTokenTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class SharedTokenTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.SharedTokenAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 reads its token store once")]
    public void ObjectMadeByAnotherProcess_IsFoundAndKept() => SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.SharedTokenAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 reads its token store once")]
    public void ObjectDestroyedByAnotherProcess_StaysDestroyed() => SharedTokenTestCases.Assert_ObjectDestroyedByAnotherProcess_StaysDestroyed(_backend);
}
