using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>Key handles across sessions and tokens over wolfPKCS11 — thin wrapper over <see cref="KeyHandleBindingTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class KeyHandleBindingTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void WrapOfAKeyOnAnotherToken_IsRefused() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyOnAnotherToken_IsRefused(_backend);

    // wolfPKCS11 finds a session object only through the session that made it, so C_WrapKey through another session
    // answers CKR_OBJECT_HANDLE_INVALID (WolfPkcs11SharesSessionObjectsAcrossSessions, tripwire in WolfPkcs11QuirkTests).
    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.SharedSessionObjectsAvailable), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "wolfPKCS11 keeps session objects per session")]
    public void WrapOfAKeyFromAnotherSessionOfTheToken_Wraps() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyFromAnotherSessionOfTheToken_Wraps(_backend);
}
