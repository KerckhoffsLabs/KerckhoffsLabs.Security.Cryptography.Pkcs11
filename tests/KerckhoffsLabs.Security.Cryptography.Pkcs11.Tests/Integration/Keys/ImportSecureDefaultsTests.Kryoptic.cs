using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ImportSecureDefaults over Kryoptic — thin wrapper over <see cref="ImportSecureDefaultsTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class ImportSecureDefaultsTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);
}
