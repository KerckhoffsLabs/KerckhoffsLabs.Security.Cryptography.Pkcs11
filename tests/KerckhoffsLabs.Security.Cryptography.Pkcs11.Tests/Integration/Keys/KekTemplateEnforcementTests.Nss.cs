using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>KekTemplateEnforcement over NSS softoken — thin wrapper over <see cref="KekTemplateEnforcementTestCases"/>.</summary>
[Collection("Nss")]
public sealed class KekTemplateEnforcementTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Wrap_SensitiveTargetKey_Succeeds() => KekTemplateEnforcementTestCases.Assert_Wrap_SensitiveTargetKey_Succeeds(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.KekTemplateEnforcementAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS does not enforce a wrapping key\'s CKA_WRAP_TEMPLATE or CKA_UNWRAP_TEMPLATE")]
    public void Wrap_NonSensitiveTargetKey_Throws() => KekTemplateEnforcementTestCases.Assert_Wrap_NonSensitiveTargetKey_Throws(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Unwrap_ExplicitMatchingTemplate_Succeeds() => KekTemplateEnforcementTestCases.Assert_Unwrap_ExplicitMatchingTemplate_Succeeds(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.KekTemplateEnforcementAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS does not enforce a wrapping key\'s CKA_WRAP_TEMPLATE or CKA_UNWRAP_TEMPLATE")]
    public void Unwrap_ExplicitConflictingTemplate_Throws() => KekTemplateEnforcementTestCases.Assert_Unwrap_ExplicitConflictingTemplate_Throws(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Unwrap_OmittedAttributeTemplate_TreatsAsInherited() => KekTemplateEnforcementTestCases.Assert_Unwrap_OmittedAttributeTemplate_TreatsAsInherited(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.KekTemplateEnforcementAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS does not enforce a wrapping key's CKA_WRAP_TEMPLATE or CKA_UNWRAP_TEMPLATE")]
    [MemberData(nameof(KekTemplateEnforcementTestCases.DuplicatesAgainstTheUnwrapTemplate), MemberType = typeof(KekTemplateEnforcementTestCases))]
    public void Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(string row) => KekTemplateEnforcementTestCases.Assert_Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(_backend, row);

    [Fact(SkipUnless = nameof(NssBackendFixture.NestedTemplateReadBackAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS reads back a nested template without its members' values")]
    public void KekTemplates_ReadBackAsSet() => KekTemplateEnforcementTestCases.Assert_KekTemplates_ReadBackAsSet(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NestedTemplateReadBackAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS reads back a nested template without its members' values")]
    public void DeriveTemplate_ReadsBackAsSet() => KekTemplateEnforcementTestCases.Assert_DeriveTemplate_ReadsBackAsSet(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.KekTemplateEnforcementAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS does not enforce a wrapping key's CKA_WRAP_TEMPLATE or CKA_UNWRAP_TEMPLATE")]
    public void CopyOfTheKek_KeepsItsTemplates() => KekTemplateEnforcementTestCases.Assert_CopyOfTheKek_KeepsItsTemplates(_backend);
}
