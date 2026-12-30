using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>KekTemplateEnforcement over Craton HSM — thin wrapper over <see cref="KekTemplateEnforcementTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class KekTemplateEnforcementTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void Wrap_SensitiveTargetKey_Succeeds() => KekTemplateEnforcementTestCases.Assert_Wrap_SensitiveTargetKey_Succeeds(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void Wrap_NonSensitiveTargetKey_Throws() => KekTemplateEnforcementTestCases.Assert_Wrap_NonSensitiveTargetKey_Throws(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void Unwrap_ExplicitMatchingTemplate_Succeeds() => KekTemplateEnforcementTestCases.Assert_Unwrap_ExplicitMatchingTemplate_Succeeds(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void Unwrap_ExplicitConflictingTemplate_Throws() => KekTemplateEnforcementTestCases.Assert_Unwrap_ExplicitConflictingTemplate_Throws(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void Unwrap_OmittedAttributeTemplate_TreatsAsInherited() => KekTemplateEnforcementTestCases.Assert_Unwrap_OmittedAttributeTemplate_TreatsAsInherited(_backend);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(KekTemplateEnforcementTestCases.DuplicatesAgainstTheUnwrapTemplate), MemberType = typeof(KekTemplateEnforcementTestCases))]
    public void Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(string row) => KekTemplateEnforcementTestCases.Assert_Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(_backend, row);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.NestedTemplateReadBackAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Craton HSM reads back a wrap or unwrap template in its own encoding")]
    public void KekTemplates_ReadBackAsSet() => KekTemplateEnforcementTestCases.Assert_KekTemplates_ReadBackAsSet(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.DeriveTemplateReadBackAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Craton HSM drops CKA_DERIVE_TEMPLATE in C_GenerateKey")]
    public void DeriveTemplate_ReadsBackAsSet() => KekTemplateEnforcementTestCases.Assert_DeriveTemplate_ReadsBackAsSet(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CopyOfTheKek_KeepsItsTemplates() => KekTemplateEnforcementTestCases.Assert_CopyOfTheKek_KeepsItsTemplates(_backend);
}
