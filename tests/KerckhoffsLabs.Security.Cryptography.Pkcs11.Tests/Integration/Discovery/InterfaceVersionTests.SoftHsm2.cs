using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface SoftHSMv2 is bound through — thin wrapper over <see cref="InterfaceVersionTestCases"/>. SoftHSM 2.7 offers the v3.2 interface; the v2.40 leg (SoftHSM 2.5) has only <c>C_GetFunctionList</c>.
/// </summary>
[Collection("SoftHsm")]
public sealed class InterfaceVersionTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void BindsTheExpectedInterface()
        => InterfaceVersionTestCases.Assert_BindsTheExpectedInterface(_backend,
            SoftHsmBackendFixture.IsV240Leg ? new Version(2, 40) : new Version(3, 2), SoftHsmBackendFixture.IsV240Leg ? Pkcs11ApiSet.None : InterfaceVersionTestCases.V32);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void CappedAtV240_BindsTheFunctionList() => InterfaceVersionTestCases.Assert_CappedAtV240_BindsTheFunctionList(_backend);
}
