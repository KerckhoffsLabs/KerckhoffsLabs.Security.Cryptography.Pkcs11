using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// How a private key learns whether it needs a context login (<c>CKA_ALWAYS_AUTHENTICATE</c>), which it keeps for its
/// lifetime: one call into a one-byte buffer when the token answers cleanly or says the key lacks the attribute, and
/// the generic read otherwise, so that an error is reported (and not remembered as "no context login").
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class Pkcs11KeyAlwaysAuthenticateReadTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ACleanAnswer_TakesOneCall_AndIsKept(bool alwaysAuthenticate)
    {
        using var module = new AlwaysAuthenticateModule((call, template) => Answer(template, alwaysAuthenticate ? (byte)1 : (byte)0));
        using KeyScope scope = module.OpenKey();

        Assert.Equal(alwaysAuthenticate, scope.Key.NeedsContextLogin);
        Assert.Equal(alwaysAuthenticate, scope.Key.NeedsContextLogin);

        Assert.Equal(1, module.CallCount("C_GetAttributeValue"));
    }

    // The generic read decodes an attribute it cannot read as false; so does the one call, without a second.
    [Theory]
    [InlineData(CKR.CKR_ATTRIBUTE_TYPE_INVALID)]
    [InlineData(CKR.CKR_ATTRIBUTE_SENSITIVE)]
    public void AnAttributeTheKeyLacksOrHides_IsFalse_InOneCall(CKR answer)
    {
        using var module = new AlwaysAuthenticateModule((call, template) =>
        {
            template[0].valueLen = NativeCULong.MaxValue;
            return answer;
        });
        using KeyScope scope = module.OpenKey();

        Assert.False(scope.Key.NeedsContextLogin);

        Assert.Equal(1, module.CallCount("C_GetAttributeValue"));
    }

    // An error is not an answer: the generic read reports it, and nothing is kept, so the next use asks again.
    [Fact]
    public void AnError_GoesToTheGenericRead_AndIsNotKept()
    {
        bool failing = true;
        using var module = new AlwaysAuthenticateModule((call, template) =>
            failing ? CKR.CKR_DEVICE_ERROR : Answer(template, 1));
        using KeyScope scope = module.OpenKey();

        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => scope.Key.NeedsContextLogin);
        Assert.Equal(CKR.CKR_DEVICE_ERROR, ex.ReturnValue);
        Assert.Equal(2, module.CallCount("C_GetAttributeValue")); // the one call, then the generic read's first

        failing = false;
        Assert.True(scope.Key.NeedsContextLogin);
    }

    // A value that is not one CK_BBOOL long is not trusted from the one-byte buffer: the generic read decides.
    [Fact]
    public void AValueOfAnotherLength_GoesToTheGenericRead()
    {
        using var module = new AlwaysAuthenticateModule((call, template) =>
        {
            if (template[0].value == IntPtr.Zero || call == 0)
            {
                template[0].valueLen = (NativeCULong)2;
                return CKR.CKR_OK;
            }
            return AnswerBytes(template, [0x01, 0x00]);
        });
        using KeyScope scope = module.OpenKey();

        _ = scope.Key.NeedsContextLogin;

        Assert.Equal(3, module.CallCount("C_GetAttributeValue")); // the one call, then the generic read's two
    }

    private static CKR Answer(Span<CK_ATTRIBUTE> template, byte value) => AnswerBytes(template, [value]);

    private static unsafe CKR AnswerBytes(Span<CK_ATTRIBUTE> template, ReadOnlySpan<byte> value)
    {
        if (template[0].value != IntPtr.Zero)
        {
            if ((ulong)template[0].valueLen < (ulong)value.Length)
            {
                template[0].valueLen = NativeCULong.MaxValue;
                return CKR.CKR_BUFFER_TOO_SMALL;
            }
            value.CopyTo(new Span<byte>((void*)template[0].value, value.Length));
        }
        template[0].valueLen = (NativeCULong)(ulong)value.Length;
        return CKR.CKR_OK;
    }

    /// <summary>A token holding one private EC key (handle 1), whose attribute reads <paramref name="answer"/> answers.</summary>
    private sealed class AlwaysAuthenticateModule(TemplateAnswer answer) : FakeModule
    {
        private int _reads;

        protected override bool ReleasedByFinalize => true;

        public KeyScope OpenKey()
        {
            Pkcs11Library library = Load();
            var core = new Pkcs11SessionCore(library.LowLevelLibrary!, slotId: default, sessionId: 1);
            var session = new Pkcs11Session(library, new Pkcs11Slot(library, slotId: 1), core);
            var key = new Pkcs11Key(session, new ObjectHandle(1), ObjectHandle.Invalid, CKK.CKK_EC, "k", []);
            return new KeyScope(key, session, library);
        }

        protected override CKR C_CloseSession(NativeCULong session) => CKR.CKR_OK;

        protected override CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
            => answer(_reads++, template);
    }

    /// <summary>The key with the session and library behind it, disposed key first.</summary>
    private sealed class KeyScope(Pkcs11Key key, Pkcs11Session session, Pkcs11Library library) : IDisposable
    {
        public Pkcs11Key Key { get; } = key;

        public void Dispose()
        {
            Key.Dispose();
            session.Dispose();
            library.Dispose();
        }
    }
}
