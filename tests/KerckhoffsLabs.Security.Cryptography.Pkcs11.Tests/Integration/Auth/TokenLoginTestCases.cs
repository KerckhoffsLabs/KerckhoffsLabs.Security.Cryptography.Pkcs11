using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>
/// The token login model on real modules: a login belongs to the application and the token, and every session the
/// application has with the token shares it (PKCS#11 v3.2 §5.6, "Session management functions"). A
/// <see cref="Pkcs11Login"/> and the sessions it opens hold it; disposing any of them, in any order, logs out only
/// when the last one goes.
/// </summary>
/// <remarks>
/// <para>
/// Every case signs with a private key (<c>CKA_PRIVATE = TRUE</c>), which only a logged-in session may use, so a
/// logout that came too early fails the case at the module (<c>CKR_USER_NOT_LOGGED_IN</c>, or a handle the logout
/// invalidated) or at the library (a private key refused once its login has ended).
/// </para>
/// <para>
/// Each session signs with a key of its own rather than one another session made: a session object is the
/// application's (§5.6.2), but wolfPKCS11 keeps it to its session
/// (<see cref="WolfPkcs11BackendFixture.WolfPkcs11SharesSessionObjectsAcrossSessions"/>), and sharing objects is not
/// what these cases test. A login keeps a session of its own (its anchor) besides the ones it opens, so the cases that
/// need two working sessions at once cannot run on a token that allows one session at a time (pkcs11-mock); the
/// <c>Assert_OneSessionToken_*</c> cases are the ones written for it.
/// </para>
/// </remarks>
internal static class TokenLoginTestCases
{
    private static readonly byte[] Digest = SHA256.HashData("token login"u8);

    private static Pkcs11Slot Slot(IPkcs11Backend backend)
        => backend.Library.GetSlotList().First(s => (NativeCULong)s.SlotId.Value == backend.SlotId);

    private static Pkcs11Login LogIn(IPkcs11Backend backend)
    {
        using var pin = new SecurePin(backend.UserPin.Span);
        return Slot(backend).Login(TokenUser.User, pin);
    }

    private static void RequireLoginAndEcdsa(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend's token has no login.");
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA);
    }

    // A private P-256 signing key of the session's own: a session object, or a token object on a token that makes
    // key pairs only on the token (tpm2-pkcs11), which the caller destroys.
    private static Pkcs11Key NewSigningKey(Pkcs11Session session, bool tokenKeys)
        => session.GenerateEcSigningKeyPair(label: $"kl-login-{Guid.NewGuid():N}", persistOnToken: tokenKeys);

    private static void AssertSigns(Pkcs11Key key)
    {
        var ecdsa = new Mechanism(CKM.CKM_ECDSA);
        byte[] signature = key.Sign(ecdsa, Digest);
        Assert.True(key.Verify(ecdsa, Digest, signature));
    }

    /// <summary>
    /// Two sessions under one login are both in the "R/W User Functions" state, and both sign with a private key:
    /// the second session needs no login of its own (§5.6: "C_Login only needs to be called for one of the
    /// sessions"), and opening it does not disturb the first.
    /// </summary>
    internal static void Assert_TwoSessionsUnderOneLogin_BothSignWithAPrivateKey(IPkcs11Backend backend, bool tokenKeys = false)
    {
        RequireLoginAndEcdsa(backend);

        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session first = login.OpenSession();
        using Pkcs11Session second = login.OpenSession();

        foreach (Pkcs11LoginInfo? info in new[] { first.LoginInfo, second.LoginInfo })
        {
            Assert.NotNull(info);
            Assert.Equal(login.Slot.SlotId, info.Slot.SlotId);
            Assert.Equal(login.User, info.User);
            Assert.True(info.IsActive);
        }
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, first.GetSessionInfo().State);
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, second.GetSessionInfo().State);

        using Pkcs11Key firstKey = NewSigningKey(first, tokenKeys);
        using Pkcs11Key secondKey = NewSigningKey(second, tokenKeys);
        try
        {
            AssertSigns(firstKey);
            AssertSigns(secondKey);
            AssertSigns(firstKey);
        }
        finally
        {
            firstKey.Destroy();
            secondKey.Destroy();
        }
    }

    /// <summary>
    /// Disposing one session of a login closes that session only: it never sends <c>C_Logout</c> while another
    /// holder remains, so the other session stays logged in and keeps signing with its private key.
    /// </summary>
    internal static void Assert_DisposingOneSession_OtherKeepsSigning(IPkcs11Backend backend, bool tokenKeys = false)
    {
        RequireLoginAndEcdsa(backend);

        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session survivor = login.OpenSession();
        using Pkcs11Key key = NewSigningKey(survivor, tokenKeys);
        try
        {
            AssertSigns(key);

            using Pkcs11Session disposed = login.OpenSession();
            disposed.Dispose();

            Assert.True(login.IsActive);
            Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, survivor.GetSessionInfo().State);
            AssertSigns(key);
        }
        finally
        {
            key.Destroy();
        }
    }

    /// <summary>
    /// Disposing the <see cref="Pkcs11Login"/> first does not log out: the sessions it opened hold the login too, and
    /// keep signing until the last of them is disposed, which logs the token out. A session opened afterwards is
    /// public.
    /// </summary>
    internal static void Assert_DisposingTheLogin_SessionsKeepWorkingUntilLastCloses(IPkcs11Backend backend, bool tokenKeys = false)
    {
        RequireLoginAndEcdsa(backend);

        // Everything is disposed, in the test's own order, before the block ends; the using declarations only
        // close what a failure partway left open (Dispose is idempotent). A key not yet destroyed is destroyed on
        // the way out, so a token key (tokenKeys) never stays on the token; a session key would go with its session.
        {
            using Pkcs11Login login = LogIn(backend);
            using Pkcs11Session first = login.OpenSession();
            using Pkcs11Session second = login.OpenSession();
            bool firstDestroyed = false;
            bool secondDestroyed = false;
            using Pkcs11Key firstKey = NewSigningKey(first, tokenKeys);
            try
            {
                using Pkcs11Key secondKey = NewSigningKey(second, tokenKeys);
                try
                {
                    login.Dispose();
                    Assert.False(login.IsActive); // this hold is released; the sessions' holds keep the login

                    AssertSigns(firstKey);
                    AssertSigns(secondKey);

                    firstKey.Destroy();
                    firstDestroyed = true;
                    firstKey.Dispose();
                    first.Dispose();

                    Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, second.GetSessionInfo().State);
                    AssertSigns(secondKey);

                    secondKey.Destroy();
                    secondDestroyed = true;
                    secondKey.Dispose();
                    second.Dispose();
                }
                finally
                {
                    if (!secondDestroyed)
                        secondKey.Destroy();
                }
            }
            finally
            {
                if (!firstDestroyed)
                    firstKey.Destroy();
            }
        }

        using Pkcs11Session after = Slot(backend).OpenSession(SessionAccess.ReadOnly);
        Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, after.GetSessionInfo().State);
    }

    /// <summary>
    /// A session from <see cref="Pkcs11Slot.OpenSession"/> holds no login but sees the application's (§5.6): it is in
    /// "R/O User Functions" while a login is held, and drops to "R/O Public Session" when the last holder goes, while
    /// it stays open.
    /// </summary>
    internal static void Assert_AfterLastHolder_SlotSessionIsPublic(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend's token has no login.");

        using Pkcs11Session observer = Slot(backend).OpenSession(SessionAccess.ReadOnly);
        Assert.Null(observer.LoginInfo);
        Assert.Equal(SessionAccess.ReadOnly, observer.Access);
        Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, observer.GetSessionInfo().State);

        // The login and its session are both disposed when the block ends, the login first.
        {
            using Pkcs11Login login = LogIn(backend);
            using Pkcs11Session session = login.OpenSession();
            Assert.Equal(CKS.CKS_RO_USER_FUNCTIONS, observer.GetSessionInfo().State);

            login.Dispose();
            Assert.Equal(CKS.CKS_RO_USER_FUNCTIONS, observer.GetSessionInfo().State); // the session still holds it
        }

        Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, observer.GetSessionInfo().State);
    }

    // === Tokens that allow one session: the login lends its own ============================================

    // CKR_SESSION_COUNT, with the library's explanation: each key phrase (stable words, not whole sentences).
    private static Pkcs11SessionException AssertSessionCountRefused(Action open, params string[] keyPhrases)
    {
        var ex = Assert.ThrowsAny<Pkcs11SessionException>(open);
        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        foreach (string phrase in keyPhrases)
            Assert.Contains(phrase, ex.Message, StringComparison.Ordinal);
        return ex;
    }

    /// <summary>On a token that allows one session, <see cref="Pkcs11Login.OpenSession()"/> lends the login's own
    /// session: read/write, in "R/W User Functions".</summary>
    internal static void Assert_OneSessionToken_LoginLendsItsSession(IPkcs11Backend backend)
    {
        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session session = login.OpenSession();

        Assert.Equal(login.User, session.LoginInfo!.User);
        Assert.True(session.IsLent);
        Assert.Equal(SessionAccess.ReadWrite, session.Access);
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State);
    }

    /// <summary>A second session is refused with <c>CKR_SESSION_COUNT</c> while the first is lent; the first keeps
    /// working.</summary>
    internal static void Assert_OneSessionToken_SecondSessionRefused_WhileLent(IPkcs11Backend backend)
    {
        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session first = login.OpenSession();

        AssertSessionCountRefused(() => login.OpenSession(), "lent", "Dispose that session first");
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, first.GetSessionInfo().State);
    }

    /// <summary>Disposing the lent session hands it back, and the login lends it again.</summary>
    internal static void Assert_OneSessionToken_DisposedSessionIsLentAgain(IPkcs11Backend backend)
    {
        using Pkcs11Login login = LogIn(backend);
        login.OpenSession().Dispose();

        using Pkcs11Session again = login.OpenSession();
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, again.GetSessionInfo().State);
    }

    /// <summary>Once the lent session and the login are both disposed the login's session closes, the token is free,
    /// and a slot session opens read-only in "R/O Public Session".</summary>
    internal static void Assert_OneSessionToken_LastHolderFreesTheToken(IPkcs11Backend backend)
    {
        // The login and the lent session are both disposed when the block ends, the login first.
        {
            using Pkcs11Login login = LogIn(backend);
            using Pkcs11Session session = login.OpenSession();
            login.Dispose();
            Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State); // the session still holds it
        }

        using Pkcs11Session slotSession = Slot(backend).OpenSession(SessionAccess.ReadOnly);
        Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, slotSession.GetSessionInfo().State);
    }

    /// <summary>While a login holds the token's only session, <see cref="Pkcs11Slot.OpenSession"/> fails with
    /// <c>CKR_SESSION_COUNT</c>.</summary>
    internal static void Assert_OneSessionToken_SlotSessionRefusedWhileLoggedIn(IPkcs11Backend backend)
    {
        using Pkcs11Login login = LogIn(backend);

        AssertSessionCountRefused(() => Slot(backend).OpenSession(SessionAccess.ReadOnly), "login on it keeps a session of its own",
            "Pkcs11Login.OpenSession");
    }

    /// <summary>While a slot session holds the token's only session, a <see cref="Pkcs11Slot.Login(TokenUser, LoginCredential, string?)"/> fails with
    /// <c>CKR_SESSION_COUNT</c>, and works once the session is disposed.</summary>
    internal static void Assert_OneSessionToken_LoginRefusedWhileSlotSessionOpen(IPkcs11Backend backend)
    {
        using (Pkcs11Session slotSession = Slot(backend).OpenSession(SessionAccess.ReadOnly))
            AssertSessionCountRefused(() => LogIn(backend), "a login needs a session of its own", "log in first",
                "Pkcs11Login.OpenSession");

        using Pkcs11Login login = LogIn(backend);
        Assert.True(login.IsActive);
    }

    /// <summary>
    /// A write-protected token (<c>CKF_WRITE_PROTECTED</c>): a read/write session is either refused by the module
    /// (<c>CKR_TOKEN_WRITE_PROTECTED</c>, leaving no session open) or opened, as NSS does, with the access the module
    /// reports; and a read-only one opens and makes and uses session objects: PKCS#11 v3.2 §5.7.1 keeps only token objects
    /// out of a read-only session.
    /// </summary>
    internal static void Assert_WriteProtectedToken_OpensReadOnly(IPkcs11Backend backend)
    {
        Pkcs11Slot slot = Slot(backend);
        Assert.True(slot.GetTokenInfo().TokenFlags.WriteProtected, "The fixture's token is expected to be write-protected.");
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);

        ulong before = slot.GetTokenInfo().SessionCount;
        try
        {
            using Pkcs11Session readWrite = slot.OpenSession(SessionAccess.ReadWrite);
            // Opened (NSS): the access recorded is the one the module reports.
            Assert.Equal(readWrite.GetSessionInfo().SessionFlags.RwSession, readWrite.Access == SessionAccess.ReadWrite);
        }
        catch (Pkcs11Exception refused)
        {
            Assert.Equal(CKR.CKR_TOKEN_WRITE_PROTECTED, refused.ReturnValue);
        }
        Assert.Equal(before, slot.GetTokenInfo().SessionCount); // no session left open

        using Pkcs11Session session = slot.OpenSession(SessionAccess.ReadOnly);
        Assert.Equal(SessionAccess.ReadOnly, session.Access);
        Assert.Null(session.LoginInfo);
        SessionInfo info = session.GetSessionInfo();
        Assert.False(info.SessionFlags.RwSession);
        Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, info.State);

        using Pkcs11Key key = session.GenerateAesKey(label: $"kl-login-ro-{Guid.NewGuid():N}");
        try
        {
            using var attrs = key.GetAttributeValue(CKA.CKA_VALUE_LEN);
            Assert.Equal(32UL, Assert.Single(attrs).GetValueAsUlong());
        }
        finally
        {
            key.Destroy();
        }
    }

    /// <summary>
    /// A private key with <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c> signs through the session's
    /// <see cref="ContextAuthentication"/>: the library sends <c>C_Login(CKU_CONTEXT_SPECIFIC)</c> after
    /// <c>C_SignInit</c>, asking for the PIN once per operation, and a session with no source refuses the key before
    /// the operation starts.
    /// </summary>
    /// <param name="backend">The backend whose token makes the key.</param>
    /// <param name="tokenKeys">Make the key pair token objects, on a token that makes key pairs only on the token.</param>
    /// <param name="tokenMarksTheKey">
    /// Leave <c>CKA_ALWAYS_AUTHENTICATE</c> out of the template, on a token that sets it itself on a private, sign-only,
    /// sensitive and not extractable key (the template's defaults) and refuses it in a template (BouncyHsm's
    /// qualified area). The case still asserts the key has it.
    /// </param>
    /// <param name="contextPin">The PIN the token's context login takes; <see langword="null"/> for the user PIN.</param>
    internal static void Assert_AlwaysAuthenticateKey_SignsWithContextLogin(IPkcs11Backend backend, bool tokenKeys = false,
        bool tokenMarksTheKey = false, ReadOnlyMemory<byte>? contextPin = null)
    {
        RequireLoginAndEcdsa(backend);

        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session session = login.OpenSession();

        string label = $"kl-login-aa-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);
        using var publicTemplate = ObjectTemplate.ForPublicKey(CKK.CKK_EC)
            .EcParams(Pkcs11ECCurve.NamedCurves.NistP256.GetEcParams()).Verify()
            .Label(label).Id(id).OnToken(tokenKeys).Build();
        PrivateKeyTemplateBuilder privateBuilder = ObjectTemplate.ForPrivateKey(CKK.CKK_EC).Sign();
        if (!tokenMarksTheKey)
            privateBuilder = privateBuilder.Attribute(CKA.CKA_ALWAYS_AUTHENTICATE, true);
        using var privateTemplate = privateBuilder.Label(label).Id(id).OnToken(tokenKeys).Build();
        using Pkcs11Key key = session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), publicTemplate, privateTemplate);
        try
        {
            Assert.True(key.AlwaysAuthenticate);

            var ecdsa = new Mechanism(CKM.CKM_ECDSA);
            Assert.Null(session.ContextAuthentication);
            Assert.Throws<Pkcs11ContextAuthenticationException>(() => key.Sign(ecdsa, Digest));

            int asked = 0;
            Pkcs11Key? askedFor = null;
            session.ContextAuthentication = ContextAuthentication.FromPinSource(k =>
            {
                askedFor = k;
                asked++;
                return new SecurePin((contextPin ?? backend.UserPin).Span);
            });

            byte[] first = key.Sign(ecdsa, Digest);
            Assert.Equal(1, asked);
            Assert.Same(key, askedFor);
            byte[] second = key.Sign(ecdsa, Digest);
            Assert.Equal(2, asked);

            Assert.True(key.Verify(ecdsa, Digest, first));
            Assert.True(key.Verify(ecdsa, Digest, second));
            Assert.Equal(2, asked); // verifying uses the public key, which asks for nothing
            Assert.True(login.IsActive);

            // The PIN asked for shows the library's flow ran, not that the module checked it: tell a module that
            // enforces the attribute (both context logins accepted) from one that ignores it (CKR_OPERATION_NOT_INITIALIZED),
            // which this case cannot then vouch for.
            (int accepted, int notNeeded) = session.Core.ContextLogins;
            Assert.Equal(2, accepted + notNeeded);
            if (notNeeded > 0)
            {
                Assert.Skip("The module answered the context login CKR_OPERATION_NOT_INITIALIZED: it does not enforce " +
                    "CKA_ALWAYS_AUTHENTICATE, so only the library's side of the flow was checked.");
            }
            Assert.Equal(2, accepted);
        }
        finally
        {
            key.Destroy();
        }
    }

    // === What a context login authorizes ====================================================================

    // A key pair whose private half has CKA_ALWAYS_AUTHENTICATE = TRUE: P-256 for signing, or RSA-2048 for
    // decryption. tokenMarksTheKey leaves the attribute out of the template, for a token that sets it itself (BouncyHsm's
    // qualified area); a key the token did not mark then skips the case. alsoSigns gives a decryption key pair the
    // signature usages too, for a token whose RSA keys always have both (a TPM key: tpm2-pkcs11 refuses
    // CKA_VERIFY = FALSE with CKR_GENERAL_ERROR, "User specified and TPM specified attr mismatch").
    private static Pkcs11Key NewAlwaysAuthenticateKey(Pkcs11Session session, bool decrypt, bool tokenKeys, bool tokenMarksTheKey,
        bool alsoSigns = false)
    {
        string label = $"kl-login-aa-{Guid.NewGuid():N}";
        byte[] id = TestKeys.IdFor(label);
        PublicKeyTemplateBuilder publicBuilder = decrypt
            ? ObjectTemplate.ForPublicKey(CKK.CKK_RSA).ModulusBits(2048).PublicExponent([0x01, 0x00, 0x01]).Encrypt().Verify(alsoSigns)
            : ObjectTemplate.ForPublicKey(CKK.CKK_EC).EcParams(Pkcs11ECCurve.NamedCurves.NistP256.GetEcParams()).Verify();
        using var publicTemplate = publicBuilder.Label(label).Id(id).OnToken(tokenKeys).Build();
        PrivateKeyTemplateBuilder privateBuilder = decrypt
            ? ObjectTemplate.ForPrivateKey(CKK.CKK_RSA).Decrypt().Sign(alsoSigns)
            : ObjectTemplate.ForPrivateKey(CKK.CKK_EC).Sign();
        if (!tokenMarksTheKey)
            privateBuilder = privateBuilder.Attribute(CKA.CKA_ALWAYS_AUTHENTICATE, true);
        using var privateTemplate = privateBuilder.Label(label).Id(id).OnToken(tokenKeys).Build();
        var generate = new Mechanism(decrypt ? CKM.CKM_RSA_PKCS_KEY_PAIR_GEN : CKM.CKM_EC_KEY_PAIR_GEN);
        Pkcs11Key key = session.GenerateKeyPair(generate, publicTemplate, privateTemplate);
        if (!key.AlwaysAuthenticate)
        {
            key.Destroy();
            key.Dispose();
            Assert.Skip("The token did not set CKA_ALWAYS_AUTHENTICATE on the key.");
        }
        return key;
    }

    private static void AssertRv(CKR expected, CKR actual, string step) =>
        Assert.True(actual == expected, $"{step} was expected to return {expected} but returned {actual}.");

    private delegate CKR KeyedInit(NativeCULong session, in CK_MECHANISM mechanism, NativeCULong key);

    private static CKR Init(KeyedInit init, NativeCULong session, Mechanism mechanism, ObjectHandle key)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM marshalled = mechanism.Marshal(scope, out _);
        return init(session, in marshalled, (NativeCULong)key.ObjectId);
    }

    // C_Login(CKU_CONTEXT_SPECIFIC) after the operation's init. A module that answers CKR_OPERATION_NOT_INITIALIZED does
    // not enforce the attribute, and the case cannot say what a context login authorizes there.
    private static void ContextLogin(LowLevelPkcs11Library lowLevel, NativeCULong session, ReadOnlySpan<byte> pin, string step)
    {
        CKR rv = lowLevel.C_Login(session, CKU.CKU_CONTEXT_SPECIFIC, pin);
        if (rv == CKR.CKR_OPERATION_NOT_INITIALIZED)
        {
            Assert.Skip("The module answered the context login CKR_OPERATION_NOT_INITIALIZED: it does not enforce " +
                "CKA_ALWAYS_AUTHENTICATE.");
        }
        AssertRv(CKR.CKR_OK, rv, step);
    }

    /// <summary>
    /// What one <c>C_Login(CKU_CONTEXT_SPECIFIC)</c> authorizes, at the module (PKCS#11 v3.2 §4.9, private key objects:
    /// the user "has to supply the PIN each time the key is used"; without it the operation fails with
    /// <c>CKR_USER_NOT_LOGGED_IN</c>). Through the raw dispatch, with an ECDSA key: a length query and a
    /// <c>CKR_BUFFER_TOO_SMALL</c> leave the login to the signature they precede (§5.2: neither ends the operation); the
    /// signature uses it up, so the next <c>C_SignInit</c> and <c>C_Sign</c> with no context login of its own are
    /// refused; and it belongs to its session: another session of the same login, signing at the same time, is refused.
    /// A refused signature ends its operation, and a new context login signs again. The library's flow, which sends one
    /// context login per operation, relies on all of it.
    /// </summary>
    /// <param name="backend">The backend whose token makes the key.</param>
    /// <param name="tokenKeys">Make the key pair token objects, on a token that makes key pairs only on the token.</param>
    /// <param name="tokenMarksTheKey">As for <see cref="Assert_AlwaysAuthenticateKey_SignsWithContextLogin"/>.</param>
    /// <param name="contextPin">The PIN the token's context login takes; <see langword="null"/> for the user PIN.</param>
    /// <param name="refusalEndsTheOperation">
    /// <see langword="false"/> on a module that keeps the operation active after refusing <c>C_Sign</c> for want of a
    /// context login (a gap the backend's quirk tests track): the next <c>C_SignInit</c> is then asserted
    /// <c>CKR_OPERATION_ACTIVE</c>, and the context login is sent into the operation still active.
    /// </param>
    /// <param name="keptToItsSession">
    /// <see langword="false"/> on a module that keeps a context login to the key rather than to the session that sent it
    /// (a gap the backend's quirk tests track): the second session's <c>C_Sign</c> is then asserted to sign with the
    /// first session's login, and the first session sends another.
    /// </param>
    internal static void Assert_AlwaysAuthenticateKey_ContextLoginIsUsedUp_AndKeptToItsSession(IPkcs11Backend backend,
        bool tokenKeys = false, bool tokenMarksTheKey = false, ReadOnlyMemory<byte>? contextPin = null,
        bool refusalEndsTheOperation = true, bool keptToItsSession = true)
    {
        RequireLoginAndEcdsa(backend);
        ReadOnlySpan<byte> pin = (contextPin ?? backend.UserPin).Span;

        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session first = login.OpenSession();
        using Pkcs11Session second = login.OpenSession();
        using Pkcs11Key key = NewAlwaysAuthenticateKey(first, decrypt: false, tokenKeys, tokenMarksTheKey);
        try
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var a = (NativeCULong)first.Core.SessionId;
            var b = (NativeCULong)second.Core.SessionId;
            ObjectHandle handle = key.PrivateHandle;
            var ecdsa = new Mechanism(CKM.CKM_ECDSA);

            // A length query and a buffer one byte long, then the signature: one context login for the three.
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, a, ecdsa, handle), "C_SignInit");
            ContextLogin(lowLevel, a, pin, "The context login");
            AssertRv(CKR.CKR_OK, lowLevel.C_Sign(a, Digest, default, lengthOnly: true, out NativeCULong needed), "C_Sign (length query)");
            Assert.True((ulong)needed >= 64, $"C_Sign reported {needed} bytes for a P-256 signature.");
            AssertRv(CKR.CKR_BUFFER_TOO_SMALL, lowLevel.C_Sign(a, Digest, new byte[1], lengthOnly: false, out _), "C_Sign into 1 byte");
            byte[] signature = new byte[(int)(ulong)needed];
            AssertRv(CKR.CKR_OK, lowLevel.C_Sign(a, Digest, signature, lengthOnly: false, out NativeCULong written),
                "C_Sign after a length query and CKR_BUFFER_TOO_SMALL, with no new context login");
            Assert.True(key.Verify(ecdsa, Digest, signature.AsSpan(0, (int)(ulong)written)));

            // Used up: a new operation with no context login of its own is refused.
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, a, ecdsa, handle), "C_SignInit after the signature");
            AssertRv(CKR.CKR_USER_NOT_LOGGED_IN, lowLevel.C_Sign(a, Digest, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                "C_Sign with no context login since the last signature");

            // A refused C_Sign ends the operation (§5.2), and a new context login signs again.
            if (refusalEndsTheOperation)
                AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, a, ecdsa, handle), "C_SignInit after the refusal");
            else
                AssertRv(CKR.CKR_OPERATION_ACTIVE, Init(lowLevel.C_SignInit, a, ecdsa, handle), "C_SignInit after the refusal");
            ContextLogin(lowLevel, a, pin, "A new context login");
            AssertRv(CKR.CKR_OK, lowLevel.C_Sign(a, Digest, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                "C_Sign after a new context login");

            // Kept to its session: the first session's login does not let the second sign.
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, a, ecdsa, handle), "C_SignInit (first session)");
            ContextLogin(lowLevel, a, pin, "The first session's context login");
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, b, ecdsa, handle), "C_SignInit (second session)");
            if (keptToItsSession)
            {
                AssertRv(CKR.CKR_USER_NOT_LOGGED_IN, lowLevel.C_Sign(b, Digest, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                    "C_Sign in a session with no context login of its own");
            }
            else
            {
                // The first session's login signs in the second, and is used up there.
                AssertRv(CKR.CKR_OK, lowLevel.C_Sign(b, Digest, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                    "C_Sign in a session with no context login of its own, on a module that keeps the login to the key");
                ContextLogin(lowLevel, a, pin, "The first session's second context login");
            }
            AssertRv(CKR.CKR_OK, lowLevel.C_Sign(a, Digest, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                "C_Sign in the session that made the context login");

            // A module that keeps the refused operation finishes it here, so that the key can be destroyed.
            if (!refusalEndsTheOperation && keptToItsSession)
            {
                ContextLogin(lowLevel, b, pin, "The second session's context login");
                AssertRv(CKR.CKR_OK, lowLevel.C_Sign(b, Digest, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                    "C_Sign in the second session, into the operation still active");
            }
        }
        finally
        {
            key.Destroy();
        }
    }

    /// <summary>
    /// What <c>C_SignInit</c> answers after <c>C_Sign</c> on a <c>CKA_ALWAYS_AUTHENTICATE</c> ECDSA key was refused with
    /// <c>CKR_USER_NOT_LOGGED_IN</c> for want of a context login: <c>CKR_OK</c> where the refusal ended the operation, as
    /// PKCS#11 v3.2 §5.2 has it, <c>CKR_OPERATION_ACTIVE</c> where the module kept it. A kept operation is finished with
    /// a context login, so that the key can be destroyed. For the quirk tests.
    /// </summary>
    internal static CKR SignInitAfterARefusalForWantOfAContextLogin(IPkcs11Backend backend)
    {
        RequireLoginAndEcdsa(backend);
        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session session = login.OpenSession();
        using Pkcs11Key key = NewAlwaysAuthenticateKey(session, decrypt: false, tokenKeys: false, tokenMarksTheKey: false);
        try
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var sid = (NativeCULong)session.Core.SessionId;
            var ecdsa = new Mechanism(CKM.CKM_ECDSA);
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, sid, ecdsa, key.PrivateHandle), "C_SignInit");
            AssertRv(CKR.CKR_USER_NOT_LOGGED_IN, lowLevel.C_Sign(sid, Digest, new byte[256], lengthOnly: false, out _),
                "C_Sign with no context login");
            CKR answer = Init(lowLevel.C_SignInit, sid, ecdsa, key.PrivateHandle);
            if (answer is CKR.CKR_OK or CKR.CKR_OPERATION_ACTIVE)
            {
                ContextLogin(lowLevel, sid, backend.UserPin.Span, "The context login");
                AssertRv(CKR.CKR_OK, lowLevel.C_Sign(sid, Digest, new byte[256], lengthOnly: false, out _), "C_Sign after the context login");
            }
            return answer;
        }
        finally
        {
            key.Destroy();
        }
    }

    /// <summary>
    /// What <c>C_Sign</c> answers in a second session of the same login, with no context login of its own, while the
    /// first session holds a context login for the same <c>CKA_ALWAYS_AUTHENTICATE</c> ECDSA key:
    /// <c>CKR_USER_NOT_LOGGED_IN</c> where the login is kept to its session, <c>CKR_OK</c> where the module keeps it to
    /// the key. Both operations are finished, so that the key can be destroyed. For the quirk tests.
    /// </summary>
    internal static CKR SignInASecondSessionAfterTheFirstsContextLogin(IPkcs11Backend backend)
    {
        RequireLoginAndEcdsa(backend);
        ReadOnlySpan<byte> pin = backend.UserPin.Span;
        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session first = login.OpenSession();
        using Pkcs11Session second = login.OpenSession();
        using Pkcs11Key key = NewAlwaysAuthenticateKey(first, decrypt: false, tokenKeys: false, tokenMarksTheKey: false);
        try
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var a = (NativeCULong)first.Core.SessionId;
            var b = (NativeCULong)second.Core.SessionId;
            var ecdsa = new Mechanism(CKM.CKM_ECDSA);
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, a, ecdsa, key.PrivateHandle), "C_SignInit (first session)");
            ContextLogin(lowLevel, a, pin, "The first session's context login");
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_SignInit, b, ecdsa, key.PrivateHandle), "C_SignInit (second session)");
            CKR answer = lowLevel.C_Sign(b, Digest, new byte[256], lengthOnly: false, out _);
            if (answer != CKR.CKR_OK)
            {
                // Whether the refusal ended it or not, the second session's operation is finished or started again.
                CKR init = Init(lowLevel.C_SignInit, b, ecdsa, key.PrivateHandle);
                if (init is CKR.CKR_OK or CKR.CKR_OPERATION_ACTIVE)
                {
                    ContextLogin(lowLevel, b, pin, "The second session's context login");
                    lowLevel.C_Sign(b, Digest, new byte[256], lengthOnly: false, out _);
                }
            }
            else
            {
                ContextLogin(lowLevel, a, pin, "The first session's second context login");
            }
            AssertRv(CKR.CKR_OK, lowLevel.C_Sign(a, Digest, new byte[256], lengthOnly: false, out _), "C_Sign (first session)");
            return answer;
        }
        finally
        {
            key.Destroy();
        }
    }

    /// <summary>
    /// A decryption key with <c>CKA_ALWAYS_AUTHENTICATE = TRUE</c> (RSA-OAEP, SHA-256): through the library, each
    /// decryption asks for the PIN once, including one into a destination too short for the plaintext, where the
    /// library meets <c>CKR_BUFFER_TOO_SMALL</c> and finishes the operation in a buffer of its own with no new context
    /// login; and every context login sent was accepted. Through the raw dispatch, as for signing: a length query and
    /// <c>CKR_BUFFER_TOO_SMALL</c> keep the login for the decryption, which uses it up, and the decryption refused then
    /// ends its operation. <c>alsoSigns</c> gives the key pair the signature usages too, on a token whose RSA keys always
    /// have both. <c>refusalEndsTheOperation</c> is as for <see cref="Assert_AlwaysAuthenticateKey_ContextLoginIsUsedUp_AndKeptToItsSession"/>.
    /// </summary>
    internal static void Assert_AlwaysAuthenticateKey_DecryptsWithContextLogin(IPkcs11Backend backend, bool tokenKeys = false,
        bool tokenMarksTheKey = false, ReadOnlyMemory<byte>? contextPin = null, bool alsoSigns = false, bool refusalEndsTheOperation = true)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend's token has no login.");
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKM.CKM_RSA_PKCS_OAEP);
        ReadOnlyMemory<byte> pin = contextPin ?? backend.UserPin;

        using Pkcs11Login login = LogIn(backend);
        using Pkcs11Session session = login.OpenSession();
        using Pkcs11Key key = NewAlwaysAuthenticateKey(session, decrypt: true, tokenKeys, tokenMarksTheKey, alsoSigns);
        try
        {
            Mechanism oaep = Pkcs11MechanismMap.RsaOaep(HashAlgorithmName.SHA256);
            byte[] plaintext = RandomNumberGenerator.GetBytes(32);
            byte[] ciphertext = key.Encrypt(oaep, plaintext);

            int asked = 0;
            session.ContextAuthentication = ContextAuthentication.FromPinSource(_ =>
            {
                asked++;
                return new SecurePin(pin.Span);
            });

            Assert.Equal(plaintext, key.Decrypt(oaep, ciphertext));
            Assert.Equal(plaintext, key.Decrypt(oaep, ciphertext));
            Assert.Equal(2, asked);

            byte[] tooShort = new byte[plaintext.Length - 1];
            Assert.False(key.TryDecrypt(oaep, ciphertext, tooShort, out _));
            Assert.Equal(3, asked);
            byte[] destination = new byte[plaintext.Length];
            Assert.True(key.TryDecrypt(oaep, ciphertext, destination, out int written));
            Assert.Equal(plaintext, destination.AsSpan(0, written).ToArray());
            Assert.Equal(4, asked);

            (int accepted, int notNeeded) = session.Core.ContextLogins;
            if (notNeeded > 0)
            {
                Assert.Skip("The module answered the context login CKR_OPERATION_NOT_INITIALIZED: it does not enforce " +
                    "CKA_ALWAYS_AUTHENTICATE, so only the library's side of the flow was checked.");
            }
            Assert.Equal(4, accepted);

            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var sid = (NativeCULong)session.Core.SessionId;
            ObjectHandle handle = key.PrivateHandle;
            AssertRv(CKR.CKR_OK, Init(lowLevel.C_DecryptInit, sid, oaep, handle), "C_DecryptInit");
            ContextLogin(lowLevel, sid, pin.Span, "The context login");
            AssertRv(CKR.CKR_OK, lowLevel.C_Decrypt(sid, ciphertext, default, lengthOnly: true, out NativeCULong needed), "C_Decrypt (length query)");
            Assert.True((ulong)needed >= (ulong)plaintext.Length, $"C_Decrypt reported {needed} bytes for a {plaintext.Length}-byte plaintext.");
            AssertRv(CKR.CKR_BUFFER_TOO_SMALL, lowLevel.C_Decrypt(sid, ciphertext, new byte[1], lengthOnly: false, out _), "C_Decrypt into 1 byte");
            byte[] output = new byte[(int)(ulong)needed];
            AssertRv(CKR.CKR_OK, lowLevel.C_Decrypt(sid, ciphertext, output, lengthOnly: false, out NativeCULong length),
                "C_Decrypt after a length query and CKR_BUFFER_TOO_SMALL, with no new context login");
            Assert.Equal(plaintext, output.AsSpan(0, (int)(ulong)length).ToArray());

            AssertRv(CKR.CKR_OK, Init(lowLevel.C_DecryptInit, sid, oaep, handle), "C_DecryptInit after the decryption");
            AssertRv(CKR.CKR_USER_NOT_LOGGED_IN, lowLevel.C_Decrypt(sid, ciphertext, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                "C_Decrypt with no context login since the last decryption");

            // A refused C_Decrypt ends the operation (§5.2); a module that keeps it finishes it here, so that the key
            // can be destroyed.
            if (refusalEndsTheOperation)
            {
                AssertRv(CKR.CKR_OK, Init(lowLevel.C_DecryptInit, sid, oaep, handle), "C_DecryptInit after the refusal");
                ContextLogin(lowLevel, sid, pin.Span, "A new context login");
            }
            else
            {
                AssertRv(CKR.CKR_OPERATION_ACTIVE, Init(lowLevel.C_DecryptInit, sid, oaep, handle), "C_DecryptInit after the refusal");
                ContextLogin(lowLevel, sid, pin.Span, "A context login into the operation still active");
            }
            AssertRv(CKR.CKR_OK, lowLevel.C_Decrypt(sid, ciphertext, new byte[(int)(ulong)needed], lengthOnly: false, out _),
                "C_Decrypt after a new context login");
        }
        finally
        {
            key.Destroy();
        }
    }

    /// <summary>
    /// A private key used after its login ended: the key belongs to a slot session (which holds no login), and once
    /// the last holder logs out, PKCS#11 v3.2 <c>C_Logout</c> has invalidated its handle. The library refuses it with
    /// <see cref="Pkcs11LoginEndedException"/> before the handle reaches the module, which may since have given it to
    /// another object.
    /// </summary>
    internal static void Assert_PrivateKeyAfterTheLoginEnded_RefusedWithLoginEnded(IPkcs11Backend backend)
    {
        RequireLoginAndEcdsa(backend);

        Pkcs11Login login = LogIn(backend);
        using Pkcs11Session session = Slot(backend).OpenSession(SessionAccess.ReadWrite);
        using Pkcs11Key key = NewSigningKey(session, tokenKeys: false);
        AssertSigns(key);

        login.Dispose();

        var ex = Assert.Throws<Pkcs11LoginEndedException>(() => key.Sign(new Mechanism(CKM.CKM_ECDSA), Digest));
        Assert.Equal(CKR.CKR_USER_NOT_LOGGED_IN, ex.ReturnValue);
        Assert.IsAssignableFrom<Pkcs11AuthenticationException>(ex);
    }

    /// <summary>
    /// A wrong PIN on a real token: the module refuses it (one retry spent, whichever refusal code it answers), and the
    /// same PIN is then refused before the module, by the library; the right PIN logs in, which resets the token's
    /// count. The wrong PIN differs from the fixture's in its last byte only, so a module that checks the length first
    /// still compares it.
    /// </summary>
    internal static void Assert_WrongPin_SentOnce_ThenRefusedBeforeTheModule(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend's token has no login.");
        Pkcs11Slot slot = Slot(backend);
        byte[] wrongBytes = backend.UserPin.ToArray();
        wrongBytes[^1] = (byte)(wrongBytes[^1] == (byte)'0' ? '1' : '0');
        using var wrong = new SecurePin(wrongBytes);
        // A refusal another test left (they are kept for the process) would refuse the first attempt before the module.
        slot.ForgetRefusedPins();
        try
        {
            var first = Assert.ThrowsAny<Pkcs11AuthenticationException>(() => slot.Login(TokenUser.User, wrong));
            Assert.DoesNotContain("refused this PIN before", first.Message, StringComparison.Ordinal);

            var second = Assert.ThrowsAny<Pkcs11AuthenticationException>(() => slot.Login(TokenUser.User, wrong));
            Assert.Equal(CKR.CKR_PIN_INCORRECT, second.ReturnValue);
            Assert.Contains("refused this PIN before", second.Message, StringComparison.Ordinal);

            using Pkcs11Login login = LogIn(backend);
            Assert.True(login.IsActive);
        }
        finally
        {
            // The refusal is kept for the process: other tests on this token must not inherit it.
            slot.ForgetRefusedPins();
        }
    }
}
