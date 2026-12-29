using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ImportSecureDefaults over BouncyHsm — thin wrapper over <see cref="ImportSecureDefaultsTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class ImportSecureDefaultsTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);
}
