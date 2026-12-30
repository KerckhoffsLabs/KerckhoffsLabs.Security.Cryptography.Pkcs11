using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface FreeHSM is bound through — thin wrapper over <see cref="InterfaceVersionTestCases"/>. FreeHSM offers the v3.2 interface, with every slot filled.
/// </summary>
[Collection("FreeHsm")]
public sealed class InterfaceVersionTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void BindsTheExpectedInterface()
        => InterfaceVersionTestCases.Assert_BindsTheExpectedInterface(_backend,
            new Version(3, 2), InterfaceVersionTestCases.V32);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void CappedAtV240_BindsTheFunctionList() => InterfaceVersionTestCases.Assert_CappedAtV240_BindsTheFunctionList(_backend);
}
