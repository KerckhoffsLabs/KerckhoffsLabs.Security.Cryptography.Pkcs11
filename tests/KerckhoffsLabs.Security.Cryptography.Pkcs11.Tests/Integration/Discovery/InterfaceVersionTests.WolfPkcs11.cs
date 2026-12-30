using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface wolfPKCS11 is bound through — thin wrapper over <see cref="InterfaceVersionTestCases"/>. wolfPKCS11 offers the v3.2 interface, but leaves <c>C_WrapKeyAuthenticated</c> and <c>C_UnwrapKeyAuthenticated</c> NULL in it.
/// </summary>
[Collection("WolfPkcs11")]
public sealed class InterfaceVersionTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void BindsTheExpectedInterface()
        => InterfaceVersionTestCases.Assert_BindsTheExpectedInterface(_backend,
            new Version(3, 2), InterfaceVersionTestCases.V32 & ~Pkcs11ApiSet.AuthenticatedWrap);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void CappedAtV240_BindsTheFunctionList() => InterfaceVersionTestCases.Assert_CappedAtV240_BindsTheFunctionList(_backend);
}
