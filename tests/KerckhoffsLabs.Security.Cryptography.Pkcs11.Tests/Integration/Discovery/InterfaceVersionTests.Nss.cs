using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface NSS softoken is bound through — thin wrapper over <see cref="InterfaceVersionTestCases"/>. NSS softoken offers the v3.2 interface; the v2.40 leg (NSS 3.51, before 3.52 added <c>C_GetInterface</c>) has only <c>C_GetFunctionList</c>.
/// </summary>
[Collection("Nss")]
public sealed class InterfaceVersionTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void BindsTheExpectedInterface()
        => InterfaceVersionTestCases.Assert_BindsTheExpectedInterface(_backend,
            NssV240ComplianceTests.ExpectV240 ? new Version(2, 40) : new Version(3, 2), NssV240ComplianceTests.ExpectV240 ? Pkcs11ApiSet.None : InterfaceVersionTestCases.V32);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CappedAtV240_BindsTheFunctionList() => InterfaceVersionTestCases.Assert_CappedAtV240_BindsTheFunctionList(_backend);
}
