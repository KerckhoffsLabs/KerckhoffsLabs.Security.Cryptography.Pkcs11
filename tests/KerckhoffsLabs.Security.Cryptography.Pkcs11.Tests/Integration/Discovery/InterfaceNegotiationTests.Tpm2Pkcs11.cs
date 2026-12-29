using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface the library binds on tpm2-pkcs11, which since 063b292 reports Cryptoki v3.2 and offers the v3.2,
/// v3.1, v3.0 and v2.40 "PKCS 11" interfaces, newest first, from <c>C_GetInterfaceList</c> (its
/// <c>C_GetFunctionList</c> still hands out the v2.40 table). The library asks <c>C_GetInterface</c> for v3.2 first,
/// and binds that table: the message API and the v3.2 functions are there.
/// </summary>
[Collection("Tpm2Pkcs11")]
public sealed class InterfaceNegotiationTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void GetInfo_ReportsV32()
    {
        Assert.Equal(new Version(3, 2), _backend.Library.GetInfo().CryptokiVersion);
        Assert.True(_backend.Library.SupportsCryptokiVersion(new Version(3, 2)));
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void GetInterfaces_ListsEveryVersionNewestFirst()
    {
        var interfaces = _backend.Library.GetInterfaces();
        Assert.All(interfaces, i => Assert.Equal("PKCS 11", i.Name));
        Assert.All(interfaces, i => Assert.False(i.InterfaceFlags.ForkSafe));
        Assert.Equal([new Version(3, 2), new Version(3, 1), new Version(3, 0), new Version(2, 40)], interfaces.Select(i => i.Version));
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void Negotiation_BindsTheV32Table()
    {
        Assert.True(_backend.Library.LowLevelLibrary!.IsV32ApiSupported);
        using Pkcs11Session session = _backend.OpenSession();
        Assert.True(session.Core.SupportsMessageApi);
        Assert.True(session.Core.SupportsV32Api);
    }
}
