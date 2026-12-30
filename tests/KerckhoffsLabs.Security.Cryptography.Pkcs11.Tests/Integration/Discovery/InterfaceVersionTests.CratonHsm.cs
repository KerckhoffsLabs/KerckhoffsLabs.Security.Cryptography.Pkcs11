using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface Craton HSM is bound through — thin wrapper over <see cref="InterfaceVersionTestCases"/>. Craton HSM reports Cryptoki v3.0 in <c>C_GetInfo</c> but exports only <c>C_GetFunctionList</c>, so it is bound through the v2.40 table: the case <see cref="Pkcs11Library.InterfaceVersion"/> exists for.
/// </summary>
[Collection("CratonHsm")]
public sealed class InterfaceVersionTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void BindsTheExpectedInterface()
        => InterfaceVersionTestCases.Assert_BindsTheExpectedInterface(_backend,
            new Version(2, 40), Pkcs11ApiSet.None);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CappedAtV240_BindsTheFunctionList() => InterfaceVersionTestCases.Assert_CappedAtV240_BindsTheFunctionList(_backend);
}
