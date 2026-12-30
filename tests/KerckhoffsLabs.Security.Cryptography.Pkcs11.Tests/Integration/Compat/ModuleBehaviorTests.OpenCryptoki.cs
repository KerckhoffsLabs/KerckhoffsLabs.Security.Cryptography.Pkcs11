using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// What the library detects and learns about opencryptoki, against what its fixture declares — thin wrapper over <see cref="ModuleBehaviorTestCases"/>.
/// </summary>
[Collection("OpenCryptoki")]
public sealed class ModuleBehaviorTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void ResolvesTheDeclaredBehavior()
        => ModuleBehaviorTestCases.Assert_ResolvesTheDeclaredBehavior(_backend, OpenCryptokiBackendFixture.DeclaredModuleBehavior);
}
