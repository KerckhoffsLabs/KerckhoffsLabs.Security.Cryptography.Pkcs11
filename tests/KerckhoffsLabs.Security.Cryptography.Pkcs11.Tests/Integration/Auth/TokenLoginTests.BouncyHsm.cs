using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>The token login model over BouncyHsm — thin wrapper over <see cref="TokenLoginTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class TokenLoginTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void TwoSessionsUnderOneLogin_BothSignWithAPrivateKey() =>
        TokenLoginTestCases.Assert_TwoSessionsUnderOneLogin_BothSignWithAPrivateKey(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void DisposingOneSession_OtherKeepsSigning() =>
        TokenLoginTestCases.Assert_DisposingOneSession_OtherKeepsSigning(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void DisposingTheLogin_SessionsKeepWorkingUntilLastCloses() =>
        TokenLoginTestCases.Assert_DisposingTheLogin_SessionsKeepWorkingUntilLastCloses(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void AfterLastHolder_SlotSessionIsPublic() =>
        TokenLoginTestCases.Assert_AfterLastHolder_SlotSessionIsPublic(_backend);

    // On the qualified-area token, which marks the key itself: see BouncyHsmBackendFixture.BouncyHsmTakesAlwaysAuthenticateInATemplate.
    // The template quirk is reported upstream: https://github.com/harrison314/BouncyHsm/issues/145
    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void AlwaysAuthenticateKey_SignsWithContextLogin()
    {
        BouncyHsmQualifiedAreaToken token = _backend.QualifiedAreaToken
            ?? throw SkipException.ForSkip(_backend.QualifiedAreaUnavailableReason ?? "BouncyHsm's qualified-area token is not set up.");
        TokenLoginTestCases.Assert_AlwaysAuthenticateKey_SignsWithContextLogin(token, tokenMarksTheKey: true,
            contextPin: token.SignaturePin);
    }

    // See BouncyHsmBackendFixture.BouncyHsmEndsASignatureRefusedForWantOfAContextLogin.
    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void AlwaysAuthenticateKey_ContextLoginIsUsedUp_AndKeptToItsSession()
    {
        BouncyHsmQualifiedAreaToken token = _backend.QualifiedAreaToken
            ?? throw SkipException.ForSkip(_backend.QualifiedAreaUnavailableReason ?? "BouncyHsm's qualified-area token is not set up.");
        TokenLoginTestCases.Assert_AlwaysAuthenticateKey_ContextLoginIsUsedUp_AndKeptToItsSession(token, tokenMarksTheKey: true,
            contextPin: token.SignaturePin,
            refusalEndsTheOperation: BouncyHsmBackendFixture.BouncyHsmEndsASignatureRefusedForWantOfAContextLogin);
    }

    // The qualified area marks sign-only keys only, so a decryption key gets no CKA_ALWAYS_AUTHENTICATE and the case skips.
    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void AlwaysAuthenticateKey_DecryptsWithContextLogin()
    {
        BouncyHsmQualifiedAreaToken token = _backend.QualifiedAreaToken
            ?? throw SkipException.ForSkip(_backend.QualifiedAreaUnavailableReason ?? "BouncyHsm's qualified-area token is not set up.");
        TokenLoginTestCases.Assert_AlwaysAuthenticateKey_DecryptsWithContextLogin(token, tokenMarksTheKey: true,
            contextPin: token.SignaturePin);
    }

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void PrivateKeyAfterTheLoginEnded_RefusedWithLoginEnded() =>
        TokenLoginTestCases.Assert_PrivateKeyAfterTheLoginEnded_RefusedWithLoginEnded(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void WrongPin_SentOnce_ThenRefusedBeforeTheModule() =>
        TokenLoginTestCases.Assert_WrongPin_SentOnce_ThenRefusedBeforeTheModule(_backend);
}
