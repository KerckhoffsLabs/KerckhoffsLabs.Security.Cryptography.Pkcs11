using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ImportSecureDefaults over OpenCryptoki — thin wrapper over <see cref="ImportSecureDefaultsTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class ImportSecureDefaultsTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);
}
