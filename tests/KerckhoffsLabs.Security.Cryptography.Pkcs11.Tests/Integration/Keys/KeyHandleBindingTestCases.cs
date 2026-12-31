using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>
/// A key's object handle sent through another session (<see cref="Pkcs11Key.Wrap"/>'s target) on real modules. A handle
/// names the same object in every session of the application on the same token (PKCS#11 v3.2 section 4.4), so a key
/// from another session of the token is wrapped. Through a session of another token the number means nothing, or names
/// another object, and the library refuses it before the module: some modules (softhsm/SoftHSMv2#1005) would otherwise
/// read, use or wrap the other token's object through it.
/// </summary>
internal static class KeyHandleBindingTestCases
{
    private static string NewLabel(string what) => $"kl-{what}-{Guid.NewGuid():N}"[..24];

    // An extractable (and sensitive) AES-256 session key, which a module may wrap: the extractable template needs the
    // opt-in, for this call only.
    private static Pkcs11Key ExtractableAesKey(Pkcs11Session session)
    {
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label(NewLabel("target")).ValueLen(32).Encrypt().Decrypt().Sensitive().Extractable().OnToken(false).Build();
        using (session.UsePolicy(CryptoPolicy.AllowInsecure))
            return session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template);
    }

    // An AES-256 session key-encryption key with no wrap template, which every backend makes alike.
    private static Pkcs11Key Kek(Pkcs11Session session)
    {
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label(NewLabel("kek")).ValueLen(32).Wrap().Unwrap().Sensitive().NonExtractable().OnToken(false).Build();
        return session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template);
    }

    /// <summary>
    /// A key-encryption key on the scratch token, wrapping an extractable AES key of the fixture's token: refused with
    /// <see cref="ArgumentException"/> (<c>targetKey</c>) before <c>C_WrapKey</c>, whatever the module would have done
    /// with the other token's handle.
    /// </summary>
    internal static void Assert_WrapOfAKeyOnAnotherToken_IsRefused(IPkcs11Backend backend)
    {
        if (backend.ScratchSlotId is null)
            Assert.Skip("The fixture has no scratch slot: its module offers one token only.");
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);

        Pkcs11Slot scratch = TokenAdministrationTestCases.ProvisionScratch(backend, NewLabel("binding"),
            TokenAdministrationTestCases.ScratchUserPin);
        using Pkcs11Login scratchLogin = TokenAdministrationTestCases.LogIn(scratch, TokenAdministrationTestCases.ScratchUserPin);
        using Pkcs11Session scratchSession = scratchLogin.OpenSession(SessionAccess.ReadWrite);
        using Pkcs11Key scratchKek = Kek(scratchSession);

        using Pkcs11Session session = backend.OpenSession();
        using Pkcs11Key target = ExtractableAesKey(session);

        // On SoftHSM the module itself would take the fixture token's handle through the scratch token's session
        // (softhsm/SoftHSMv2#1005), and wrap the key.
        var e = Assert.Throws<ArgumentException>(() => scratchKek.Wrap(new Mechanism(CKM.CKM_AES_KEY_WRAP_KWP), target));
        Assert.Equal("targetKey", e.ParamName);

        // The control: the same target wraps through a key-encryption key of its own token, where the module has KWP.
        if (backend.Supports(CKM.CKM_AES_KEY_WRAP_KWP))
        {
            using Pkcs11Key kek = Kek(session);
            Assert.Equal(40, kek.Wrap(new Mechanism(CKM.CKM_AES_KEY_WRAP_KWP), target).Length);
        }
    }

    /// <summary>
    /// A key-encryption key and an extractable AES key made through two sessions of the fixture's token: the KEK
    /// wraps the other session's key, as v3.2 section 4.4 has a handle name the same object in every session of the
    /// application. RFC 3394 and RFC 5649 both wrap a 32-byte key into 40 bytes.
    /// </summary>
    internal static void Assert_WrapOfAKeyFromAnotherSessionOfTheToken_Wraps(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        CKM? wrap = backend.Supports(CKM.CKM_AES_KEY_WRAP_KWP) ? CKM.CKM_AES_KEY_WRAP_KWP
            : backend.Supports(CKM.CKM_AES_KEY_WRAP) ? CKM.CKM_AES_KEY_WRAP
            : null;
        if (wrap is null)
            Assert.Skip("The backend has neither CKM_AES_KEY_WRAP_KWP nor CKM_AES_KEY_WRAP.");

        using Pkcs11Session wrapping = backend.OpenSession();
        using Pkcs11Session owning = backend.OpenSession();
        using Pkcs11Key kek = Kek(wrapping);
        using Pkcs11Key target = ExtractableAesKey(owning);

        byte[] wrapped = kek.Wrap(new Mechanism(wrap.Value), target);

        Assert.Equal(40, wrapped.Length);
    }
}
