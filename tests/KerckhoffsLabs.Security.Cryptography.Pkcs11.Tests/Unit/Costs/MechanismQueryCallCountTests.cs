using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Costs;

/// <summary>
/// The native calls asking a key what its token supports costs (<see cref="Pkcs11Key.SupportsMechanism(CKM)"/>, which
/// the AES, DSA and ECDSA adapters ask before choosing a path). The session reads its slot's mechanism list once (a
/// count, then the list) and keeps it; the slot is the one it was opened on, so no <c>C_GetSessionInfo</c> asks for it
/// (CP-026: it was 3 calls). Flags for a mechanism are read once more, with <c>C_GetMechanismInfo</c>, and kept too.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class MechanismQueryCallCountTests
{
    [Fact]
    public void SupportsMechanism_ReadsTheListOnce()
    {
        var token = new ManagedSoftToken { ReportsDefaultAttributes = true };
        using Pkcs11Library library = token.Load();
        using Pkcs11Session session = ManagedToken.OpenSession(library);
        using Pkcs11Key key = session.GenerateAesKey(256);

        Assert.Equal("C_GetMechanismList×2", NativeCalls.Of(token, () => Assert.True(key.SupportsMechanism(CKM.CKM_AES_CBC))));
        Assert.Equal("", NativeCalls.Of(token, () => Assert.False(key.SupportsMechanism(CKM.CKM_RSA_PKCS))));
    }

    [Fact]
    public void SupportsMechanism_WithFlags_ReadsEachMechanismsFlagsOnce()
    {
        var token = new ManagedSoftToken { ReportsDefaultAttributes = true };
        using Pkcs11Library library = token.Load();
        using Pkcs11Session session = ManagedToken.OpenSession(library);
        using Pkcs11Key key = session.GenerateAesKey(256);

        Assert.Equal("C_GetMechanismInfo×1, C_GetMechanismList×2",
            NativeCalls.Of(token, () => Assert.True(key.SupportsMechanism(CKM.CKM_AES_KEY_WRAP_KWP, CKF.CKF_WRAP))));
        Assert.Equal("", NativeCalls.Of(token, () => Assert.True(key.SupportsMechanism(CKM.CKM_AES_KEY_WRAP_KWP, CKF.CKF_UNWRAP))));
    }
}
