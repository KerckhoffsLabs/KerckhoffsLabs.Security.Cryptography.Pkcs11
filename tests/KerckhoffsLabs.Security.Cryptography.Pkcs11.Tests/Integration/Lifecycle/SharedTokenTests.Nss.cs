using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>Two processes on one NSS softoken token — thin wrapper over <see cref="SharedTokenTestCases"/>.</summary>
[Collection("Nss")]
public sealed class SharedTokenTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.TokenObjectsAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS's generic token is write-protected: it keeps no token object")]
    public void ObjectMadeByAnotherProcess_IsFoundAndKept() => SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend, new SharedTokenTestCases.Child(Settings.NssModuleParameters));

    [Fact(SkipUnless = nameof(NssBackendFixture.TokenObjectsAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS's generic token is write-protected: it keeps no token object")]
    public void ObjectDestroyedByAnotherProcess_StaysDestroyed() => SharedTokenTestCases.Assert_ObjectDestroyedByAnotherProcess_StaysDestroyed(_backend, new SharedTokenTestCases.Child(Settings.NssModuleParameters));
}
