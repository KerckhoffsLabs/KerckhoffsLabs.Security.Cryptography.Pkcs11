using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>KekTemplateEnforcement over wolfPKCS11 — thin wrapper over <see cref="KekTemplateEnforcementTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class KekTemplateEnforcementTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void Wrap_SensitiveTargetKey_Succeeds() => KekTemplateEnforcementTestCases.Assert_Wrap_SensitiveTargetKey_Succeeds(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void Wrap_NonSensitiveTargetKey_Throws() => KekTemplateEnforcementTestCases.Assert_Wrap_NonSensitiveTargetKey_Throws(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void Unwrap_ExplicitMatchingTemplate_Succeeds() => KekTemplateEnforcementTestCases.Assert_Unwrap_ExplicitMatchingTemplate_Succeeds(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void Unwrap_ExplicitConflictingTemplate_Throws() => KekTemplateEnforcementTestCases.Assert_Unwrap_ExplicitConflictingTemplate_Throws(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void Unwrap_OmittedAttributeTemplate_TreatsAsInherited() => KekTemplateEnforcementTestCases.Assert_Unwrap_OmittedAttributeTemplate_TreatsAsInherited(_backend);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    [MemberData(nameof(KekTemplateEnforcementTestCases.DuplicatesAgainstTheUnwrapTemplate), MemberType = typeof(KekTemplateEnforcementTestCases))]
    public void Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(string row) => KekTemplateEnforcementTestCases.Assert_Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(_backend, row);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void KekTemplates_ReadBackAsSet() => KekTemplateEnforcementTestCases.Assert_KekTemplates_ReadBackAsSet(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void DeriveTemplate_ReadsBackAsSet() => KekTemplateEnforcementTestCases.Assert_DeriveTemplate_ReadsBackAsSet(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WrapTemplateAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 refuses CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE in C_GenerateKey")]
    public void CopyOfTheKek_KeepsItsTemplates() => KekTemplateEnforcementTestCases.Assert_CopyOfTheKek_KeepsItsTemplates(_backend);
}
