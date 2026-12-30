using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ImportSecureDefaults over wolfPKCS11 — thin wrapper over <see cref="ImportSecureDefaultsTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class ImportSecureDefaultsTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(ImportSecureDefaultsTestCases.Templates), MemberType = typeof(ImportSecureDefaultsTestCases))]
    public void ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(string template) => ImportSecureDefaultsTestCases.Assert_ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(_backend, template);
}
