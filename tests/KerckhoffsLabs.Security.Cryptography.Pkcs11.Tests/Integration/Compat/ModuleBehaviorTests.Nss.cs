using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// What the library detects and learns about NSS softoken, against what its fixture declares — thin wrapper over <see cref="ModuleBehaviorTestCases"/>.
/// </summary>
[Collection("Nss")]
public sealed class ModuleBehaviorTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void ResolvesTheDeclaredBehavior()
        => ModuleBehaviorTestCases.Assert_ResolvesTheDeclaredBehavior(_backend, _backend.ExpectedModuleBehavior,
            aesGcmWorks: _backend.SupportsMessageApi);
}
