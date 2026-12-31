using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// A key whose handle another session sends: a wrap target (<see cref="Pkcs11Key.Wrap"/>) and the key of
/// <see cref="Pkcs11Session.DeriveSharedSecretEcdh(Pkcs11Key, ReadOnlySpan{byte}, int, CKD)"/>. A handle names the same
/// object in every session of the application on the same token (PKCS#11 v3.2 section 4.4), so a key from another
/// session of the token is sent. Through a session of another token, or of another module, the number means nothing or
/// names another object, and a module may even use it (softhsm/SoftHSMv2#1005); a session object dies with its session,
/// and its number may be given to another object. Each refusal is asserted to be made before the module is called.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class KeyHandleBindingTests
{
    private static readonly ObjectHandle Target = new(5UL);
    private static readonly ObjectHandle WrappingKey = new(8UL);
    private const int WrappedLength = 40;

    /// <summary>Wraps any key into <see cref="WrappedLength"/> bytes, recording what it was sent.</summary>
    private sealed class WrapModule : FakeModule
    {
        public List<(ulong Session, ulong WrappingKey, ulong Key)> Wrapped { get; } = [];

        protected override CKR C_CloseSession(NativeCULong session) => CKR.CKR_OK;

        protected override CKR C_WrapKey(NativeCULong session, CK_MECHANISM mechanism, NativeCULong wrappingKey, NativeCULong key,
            NativeBuffer<byte> wrappedKey, ref NativeCULong wrappedKeyLen)
        {
            Wrapped.Add(((ulong)session, (ulong)wrappingKey, (ulong)key));
            if (!wrappedKey.IsNull)
                wrappedKey.Span[..WrappedLength].Fill(0x5A);
            wrappedKeyLen = (NativeCULong)(ulong)WrappedLength;
            return CKR.CKR_OK;
        }
    }

    private static Pkcs11Session OpenSession(Pkcs11Library library, FakeModule module, ulong slotId, ulong sessionId)
    {
        var core = new Pkcs11SessionCore(library.LowLevelLibrary!, (NativeCULong)slotId, sessionId, policy: module.DefaultPolicy);
        return new Pkcs11Session(library, new Pkcs11Slot(library, slotId), core);
    }

    private static Pkcs11Key Secret(Pkcs11Session session, ObjectHandle handle) =>
        new(session, handle, ObjectHandle.Invalid, CKK.CKK_AES, "secret", []);

    private static readonly Mechanism KeyWrap = new(CKM.CKM_AES_KEY_WRAP);

    [Fact]
    public void Wrap_OfAKeyFromAnotherSessionOfTheToken_IsSentThroughTheWrappingKeysSession()
    {
        using var module = new WrapModule();
        using Pkcs11Library library = module.Load();
        using Pkcs11Session wrapping = OpenSession(library, module, slotId: 0, sessionId: 1);
        using Pkcs11Session owning = OpenSession(library, module, slotId: 0, sessionId: 2);
        using Pkcs11Key kek = Secret(wrapping, WrappingKey);
        using Pkcs11Key target = Secret(owning, Target);

        byte[] wrapped = kek.Wrap(KeyWrap, target);

        Assert.Equal(WrappedLength, wrapped.Length);
        Assert.NotEmpty(module.Wrapped);
        Assert.All(module.Wrapped, call => Assert.Equal((1UL, WrappingKey.ObjectId, Target.ObjectId), call));
    }

    [Fact]
    public void Wrap_OfAKeyOnAnotherToken_IsRefusedBeforeTheModule()
    {
        using var module = new WrapModule();
        using Pkcs11Library library = module.Load();
        using Pkcs11Session onA = OpenSession(library, module, slotId: 0, sessionId: 1);
        using Pkcs11Session onB = OpenSession(library, module, slotId: 1, sessionId: 2);
        using Pkcs11Key kekOnB = Secret(onB, WrappingKey);
        using Pkcs11Key keyOnA = Secret(onA, Target);

        ArgumentException? e = null;
        string calls = NativeCalls.Of(module, () => e = Assert.Throws<ArgumentException>(() => kekOnB.Wrap(KeyWrap, keyOnA)));

        Assert.Equal("targetKey", e!.ParamName);
        Assert.Contains("another token", e.Message, StringComparison.Ordinal);
        Assert.Equal("", calls);
        Assert.Empty(module.Wrapped);
    }

    // The same slot id through another module is another token: two loads that do not share the module's Cryptoki state
    // (here a binding of the same fake under another identity, as a copy of a module file at another path would be).
    [Fact]
    public void Wrap_OfAKeyOpenedThroughAnotherModule_IsRefusedBeforeTheModule()
    {
        using var module = new WrapModule();
        using Pkcs11Library library = module.Load();
        Func<string, IntPtr> exports = module.Exports;
        using var other = new Pkcs11Library(name => exports(name), new Pkcs11LibraryOptions { Policy = module.DefaultPolicy });
        Assert.NotSame(library.LowLevelLibrary!.Module, other.LowLevelLibrary!.Module);
        using Pkcs11Session mine = OpenSession(library, module, slotId: 0, sessionId: 1);
        using Pkcs11Session theirs = OpenSession(other, module, slotId: 0, sessionId: 2);
        using Pkcs11Key kek = Secret(mine, WrappingKey);
        using Pkcs11Key target = Secret(theirs, Target);

        ArgumentException? e = null;
        string calls = NativeCalls.Of(module, () => e = Assert.Throws<ArgumentException>(() => kek.Wrap(KeyWrap, target)));

        Assert.Equal("targetKey", e!.ParamName);
        Assert.Equal("", calls);
    }

    // C_CloseSession destroyed the target if it was a session object, and its number may since name another key: wrapping
    // that would export a key the caller never named.
    [Fact]
    public void Wrap_OfAKeyWhoseSessionClosed_IsRefusedBeforeTheModule()
    {
        using var module = new WrapModule();
        using Pkcs11Library library = module.Load();
        using Pkcs11Session wrapping = OpenSession(library, module, slotId: 0, sessionId: 1);
        Pkcs11Session owning = OpenSession(library, module, slotId: 0, sessionId: 2);
        using Pkcs11Key kek = Secret(wrapping, WrappingKey);
        using Pkcs11Key target = Secret(owning, Target);
        owning.Dispose();

        string calls = NativeCalls.Of(module, () => Assert.Throws<ObjectDisposedException>(() => kek.Wrap(KeyWrap, target)));

        Assert.Equal("", calls);
        Assert.Empty(module.Wrapped);
    }

    [Fact]
    public void DeriveSharedSecretEcdh_WithAKeyOnAnotherToken_IsRefusedBeforeTheModule()
    {
        using var module = new WrapModule();
        using Pkcs11Library library = module.Load();
        using Pkcs11Session onA = OpenSession(library, module, slotId: 0, sessionId: 1);
        using Pkcs11Session onB = OpenSession(library, module, slotId: 1, sessionId: 2);
        using Pkcs11Key ecKeyOnB = new(onB, new ObjectHandle(6UL), new ObjectHandle(7UL), CKK.CKK_EC, "ec", []);
        byte[] peerPoint = [0x04, 0x41, .. new byte[65]];

        ArgumentException? e = null;
        string calls = NativeCalls.Of(module, () => e = Assert.Throws<ArgumentException>(() => onA.DeriveSharedSecretEcdh(ecKeyOnB, peerPoint)));

        Assert.Equal("ecPrivateKey", e!.ParamName);
        Assert.Equal("", calls);
    }

    [Fact]
    public void Guard_AcceptsAKeyOfTheSameSessionOrToken_AndRefusesAnotherToken()
    {
        using var module = new WrapModule();
        using Pkcs11Library library = module.Load();
        using Pkcs11Session first = OpenSession(library, module, slotId: 0, sessionId: 1);
        using Pkcs11Session second = OpenSession(library, module, slotId: 0, sessionId: 2);
        using Pkcs11Session otherToken = OpenSession(library, module, slotId: 1, sessionId: 3);
        using Pkcs11Key key = Secret(first, Target);

        key.ThrowIfNotUsableThrough(first.Core, "key");
        key.ThrowIfNotUsableThrough(second.Core, "key");
        Assert.Equal(Target.ObjectId, key.ResolveParameterHandle(second.Core, KeyHandlePart.Private, "key").ObjectId);
        Assert.Equal("key", Assert.Throws<ArgumentException>(() => key.ThrowIfNotUsableThrough(otherToken.Core, "key")).ParamName);
    }
}
