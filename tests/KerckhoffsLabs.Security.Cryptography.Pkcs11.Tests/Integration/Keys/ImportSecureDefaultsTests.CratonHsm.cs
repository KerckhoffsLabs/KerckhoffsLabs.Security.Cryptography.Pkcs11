using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ImportSecureDefaults over Craton HSM — thin wrapper over <see cref="ImportSecureDefaultsTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class ImportSecureDefaultsTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);
}
