using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// A login on a token that allows the application one session (<see cref="LoginTokenModule.MaxSessions"/>): the
/// module's <c>CKR_SESSION_COUNT</c> keeps its code, and the message says why the session is refused and what to do;
/// and <see cref="Pkcs11Login.OpenSession()"/>, on that answer, lends the login's own session (the anchor), one working
/// session at a time, and takes it back.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class AnchorLendingTests : IDisposable
{
    private const string SigningKey = "plain-ec";
    private const string AlwaysAuthenticateEc = "aa-ec";

    private static readonly Mechanism Ecdsa = new(CKM.CKM_ECDSA_SHA256);

    // Every wait is bounded: a lock-order regression shows as a timed-out wait, not a hung run.
    private static readonly TimeSpan Bounded = TimeSpan.FromSeconds(5);

    // How long a module callback waits to be released: past every assertion's budget (Bounded), so a slow machine fails
    // an assertion that says what it waited for, never a callback that let go early.
    private static readonly TimeSpan HookTimeout = TimeSpan.FromSeconds(60);

    // How long a thread that should be blocked is watched for not having returned.

    private readonly LoginTokenModule _module = new() { MaxSessions = 1 };
    private readonly Pkcs11Library _library;
    private readonly SecurePin _pin;

    public AnchorLendingTests()
    {
        _module.AddObject(CKO.CKO_PRIVATE_KEY, SigningKey, isPrivate: true, keyType: CKK.CKK_EC);
        _module.AddObject(CKO.CKO_PRIVATE_KEY, AlwaysAuthenticateEc, isPrivate: true, keyType: CKK.CKK_EC,
            more: new Dictionary<CKA, byte[]> { [CKA.CKA_ALWAYS_AUTHENTICATE] = [1] });
        _library = _module.Load();
        _pin = new SecurePin(_module.ExpectedPin);
    }

    public void Dispose()
    {
        _pin.Dispose();
        _library.Dispose();
        _module.Dispose();
    }

    private Pkcs11Slot Slot => Assert.Single(_library.GetSlotList());

    private TokenLoginRecord Record => TokenLoginRegistry.Of(_library.LowLevelLibrary!.Module).For((NativeCULong)LoginTokenModule.SlotId);

    private ulong AnchorId => Assert.IsType<Pkcs11SessionCore>(Record.Anchor).SessionId;

    private static void AssertLent(Pkcs11Session session, ulong anchorId) => Assert.Equal(anchorId, session.Core.SessionId);

    // Runs action on a thread of its own; what it threw, if anything, is read once it has finished.
    private static (BackgroundWork Thread, Func<Exception?> Failure) Start(Action action)
    {
        BackgroundWork work = BackgroundWork.Run(action);
        return (work, () => work.Failure);
    }

    [Fact]
    public void Login_WhileSlotSessionHoldsTheOnlySession_FailsWithSessionCount_NamingTheSessions()
    {
        using Pkcs11Session slotSession = Slot.OpenSession(SessionAccess.ReadOnly);

        var ex = Assert.Throws<Pkcs11SessionException>(() => Slot.Login(TokenUser.User, _pin));

        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Equal("C_OpenSession", ex.Method);
        Assert.Contains("1 session", ex.Message, StringComparison.Ordinal);
        Assert.Contains("log in first", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, _module.LoginCalls);
        Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, slotSession.GetSessionInfo().State);
        // The slot session, then the login's own: read/write refused, and the read-only fallback refused too.
        Assert.Equal([CKR.CKR_OK, CKR.CKR_SESSION_COUNT, CKR.CKR_SESSION_COUNT], _module.OpenSessionResults);
        Assert.Equal(slotSession.Core.SessionId, Assert.Single(_module.OpenSessions).Handle);
    }

    [Fact]
    public void Login_WhenTheSessionsAreNotTheLibrarys_SaysSo()
    {
        _module.MaxSessions = 0;

        var ex = Assert.Throws<Pkcs11SessionException>(() => Slot.Login(TokenUser.User, _pin));

        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Contains("not opened through this library", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, _module.LoginCalls);
    }

    [Fact]
    public void SlotOpenSession_WhileLoggedIn_OnOneSessionToken_FailsNamingTheLogin()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);

        var ex = Assert.Throws<Pkcs11SessionException>(() => Slot.OpenSession(SessionAccess.ReadOnly));

        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Equal("C_OpenSession", ex.Method);
        Assert.Contains("Pkcs11Login.OpenSession", ex.Message, StringComparison.Ordinal);
        Assert.True(login.IsActive);
        Assert.Single(_module.OpenSessions);
    }

    [Fact]
    public void SlotOpenSession_SessionCount_WithoutLogin_KeepsModuleMessage()
    {
        using Pkcs11Session first = Slot.OpenSession(SessionAccess.ReadOnly);

        var ex = Assert.Throws<Pkcs11SessionException>(() => Slot.OpenSession(SessionAccess.ReadOnly));

        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.DoesNotContain("login", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Pkcs11Exception.Create(CKR.CKR_SESSION_COUNT, "C_OpenSession").Message, ex.Message);
    }

    // ---- Lending -------------------------------------------------------------------------------------------------

    [Fact]
    public void LoginOpenSession_OnOneSessionToken_LendsTheAnchor()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);

        using Pkcs11Session session = login.OpenSession();

        Assert.Single(_module.OpenSessions);
        AssertLent(session, AnchorId);
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State);
        Assert.Equal(SessionAccess.ReadWrite, session.Access);
        Assert.Equal(login.User, session.LoginInfo!.User);
        Assert.True(session.IsLent);
        Assert.Equal(CKR.CKR_SESSION_COUNT, _module.OpenSessionResults[^1]);
    }

    [Fact]
    public void LendingIsReactive_TokenInfoClaimsNoLimit()
    {
        _module.ReportSessionLimits = false;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);

        using Pkcs11Session session = login.OpenSession();

        Assert.Single(_module.OpenSessions);
        AssertLent(session, AnchorId);
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State);
    }

    [Fact]
    public void NoSessionLimit_NeverLends()
    {
        _module.MaxSessions = null;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);

        using Pkcs11Session session = login.OpenSession();

        Assert.Equal(2, _module.OpenSessions.Count);
        Assert.NotEqual(AnchorId, session.Core.SessionId);
        Assert.Null(Record.Loan);
    }

    [Fact]
    public void SecondOpenSession_WhileLent_ThrowsSessionCount_NamingTheLoan()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session first = login.OpenSession();

        var ex = Assert.Throws<Pkcs11SessionException>(() => login.OpenSession());

        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Equal("C_OpenSession", ex.Method);
        Assert.Contains("lent", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Dispose that session first", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("dispose the login", ex.Message, StringComparison.OrdinalIgnoreCase);
        using (Pkcs11Key key = first.OpenKey(SigningKey))
            Assert.Equal(LoginTokenModule.SignatureLength, key.Sign(Ecdsa, "data"u8).Length);
        Assert.Single(_module.OpenSessions);
    }

    [Fact]
    public void DisposingLentSession_DoesNotCloseOrLogOut_AndCanBeLentAgain()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        ulong anchor = AnchorId;

        login.OpenSession().Dispose();

        Assert.Single(_module.OpenSessions);
        Assert.Equal(0, _module.LogoutCalls);
        Assert.True(login.IsActive);
        Assert.Null(Record.Loan);
        using Pkcs11Session again = login.OpenSession();
        AssertLent(again, anchor);
    }

    [Fact]
    public void LentSessionLastHolder_LogsOutThenClosesTheAnchor()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();

        login.Dispose();
        Assert.Equal(0, _module.LogoutCalls);
        session.Dispose();

        Assert.Equal(1, _module.LogoutCalls);
        Assert.Empty(_module.OpenSessions);
        Assert.False(Record.IsLoggedIn);
    }

    // An access the caller names is exact: the login's read/write session is not lent for a read-only request, which is
    // refused, saying what to do instead; the default access lends it as it is.
    [Fact]
    public void ReadOnlyRequest_OnReadWriteAnchor_Refused_DefaultIsLent()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);

        var ex = Assert.Throws<Pkcs11SessionException>(() => login.OpenSession(SessionAccess.ReadOnly));
        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Contains("read/write, not the read-only one asked for", ex.Message, StringComparison.Ordinal);

        using Pkcs11Session session = login.OpenSession();
        AssertLent(session, AnchorId);
        Assert.Equal(SessionAccess.ReadWrite, session.Access);
    }

    // A token that caps read/write sessions but not read-only ones: once the login's own session is lent, the default
    // access falls back to a read-only session rather than refusing.
    [Fact]
    public void DefaultAccess_ReadWriteCapReached_AnchorLent_OpensReadOnly()
    {
        _module.MaxSessions = null;
        _module.MaxRwSessions = 1;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Assert.True(Assert.IsType<Pkcs11SessionCore>(Record.Anchor).IsReadWrite);
        using Pkcs11Session first = login.OpenSession();
        AssertLent(first, AnchorId);

        using Pkcs11Session second = login.OpenSession();

        Assert.False(second.IsLent);
        Assert.NotEqual(AnchorId, second.Core.SessionId);
        Assert.Equal(SessionAccess.ReadOnly, second.Access);
    }

    [Fact]
    public void ReadWriteRequest_OnReadOnlyAnchor_Refused_SaysReadOnly()
    {
        _module.MaxSessions = null;
        _module.MaxRwSessions = 1;
        using Pkcs11Session slotSession = Slot.OpenSession(SessionAccess.ReadWrite);
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Assert.False(Assert.IsType<Pkcs11SessionCore>(Record.Anchor).IsReadWrite);

        var ex = Assert.Throws<Pkcs11SessionException>(() => login.OpenSession(SessionAccess.ReadWrite));

        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Equal("C_OpenSession", ex.Method);
        Assert.Contains("read-only", ex.Message, StringComparison.Ordinal);
        Assert.Contains("refused a read/write", ex.Message, StringComparison.Ordinal);
        Assert.Contains("SessionAccess.ReadOnly", ex.Message, StringComparison.Ordinal);
        Assert.IsAssignableFrom<Pkcs11SessionException>(ex.InnerException);
        Assert.Equal(CKR.CKR_SESSION_COUNT, ((Pkcs11Exception)ex.InnerException!).ReturnValue);
        Assert.Null(Record.Loan);
        using Pkcs11Session readOnly = login.OpenSession(SessionAccess.ReadOnly);
        Assert.NotEqual(AnchorId, readOnly.Core.SessionId);
        Assert.Equal(SessionAccess.ReadOnly, readOnly.Access);
    }

    [Fact]
    public void LentSession_HasItsOwnPolicyAndContextAuthentication()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        ContextAuthentication context = ContextAuthentication.FromPinSource(_ => new SecurePin(_module.ExpectedPin));
        login.ContextAuthentication = context;

        using Pkcs11Session session = login.OpenSession();
        using IDisposable lease = session.UsePolicy(CryptoPolicy.NistApproved);

        AssertLent(session, AnchorId);
        Assert.Same(CryptoPolicy.NistApproved, session.Policy);
        Assert.Same(TestPolicies.RecommendedWithoutKeyInspection, Assert.IsType<Pkcs11SessionCore>(Record.Anchor).Policy);
        Assert.Same(context, session.ContextAuthentication);
        Assert.Null(Record.Anchor!.ContextAuthentication);
    }

    // C_CloseSession parity.
    [Fact]
    public void LentSession_SessionObjects_DestroyedOnDispose_TokenObjectsKept()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using ObjectTemplate sessionTemplate = ObjectTemplate.ForData().Label("session").Build();
        using ObjectTemplate tokenTemplate = ObjectTemplate.ForData().Label("token").OnToken().Build();
        ulong sessionObject;
        ulong tokenObject;
        using (Pkcs11Session session = login.OpenSession())
        {
            AssertLent(session, AnchorId);
            using Pkcs11Object created = session.CreateObject(sessionTemplate);
            using Pkcs11Object kept = session.CreateObject(tokenTemplate);
            sessionObject = created.Handle.ObjectId;
            tokenObject = kept.Handle.ObjectId;
        }

        Assert.False(_module.HasObject(sessionObject));
        Assert.True(_module.HasObject(tokenObject));
        Assert.Single(_module.OpenSessions);
    }

    // Every function that creates an object through a lent session, with the handles it returns.
    public static TheoryData<string, bool> CreatingFunctions
    {
        get
        {
            var data = new TheoryData<string, bool>();
            foreach (string function in new[]
                { "C_GenerateKey", "C_GenerateKeyPair", "C_UnwrapKey", "C_DeriveKey", "C_EncapsulateKey", "C_DecapsulateKey" })
            {
                data.Add(function, false);
                data.Add(function, true);
            }
            return data;
        }
    }

    // Creates through core with function, CKA_TOKEN onToken; returns the handles made. The fake accepts any mechanism,
    // key and input, and the session's policy (AllowInsecure) any template: what is checked is the recording.
    private static List<ulong> CreateThrough(Pkcs11SessionCore core, string function, bool onToken, ulong key)
    {
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, onToken);
        using var label = new ObjectAttribute(CKA.CKA_LABEL, "made");
        List<ObjectAttribute> template = [token, label];
        var keyHandle = new ObjectHandle(key);
        switch (function)
        {
            case "C_GenerateKey":
                return [core.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template).ObjectId];
            case "C_GenerateKeyPair":
                core.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), template, template,
                    out ObjectHandle publicKey, out ObjectHandle privateKey);
                return [publicKey.ObjectId, privateKey.ObjectId];
            case "C_UnwrapKey":
                return [core.UnwrapKey(new Mechanism(CKM.CKM_AES_KEY_WRAP_KWP), keyHandle, new byte[24], template).ObjectId];
            case "C_DeriveKey":
                return [core.DeriveKey(new Mechanism(CKM.CKM_HKDF_DERIVE), keyHandle, template).ObjectId];
            case "C_EncapsulateKey":
                return [core.EncapsulateKey(new Mechanism(CKM.CKM_ML_KEM), keyHandle, template,
                    LoginTokenModule.CiphertextLength).SharedKey.ObjectId];
            case "C_DecapsulateKey":
                return [core.DecapsulateKey(new Mechanism(CKM.CKM_ML_KEM), keyHandle, new byte[LoginTokenModule.CiphertextLength],
                    template).ObjectId];
            default:
                throw new ArgumentOutOfRangeException(nameof(function), function, null);
        }
    }

    // For every creating function, a session object made through the lent session is destroyed on its
    // return, as C_CloseSession would; a token object is kept.
    [Theory]
    [MemberData(nameof(CreatingFunctions))]
    public void LentSession_ObjectsCreatedByKeyFunctions_SessionOnesDestroyedOnDispose_TokenOnesKept(string function, bool onToken)
    {
        ulong key = _module.AddObject(CKO.CKO_SECRET_KEY, "key", isPrivate: false, keyType: CKK.CKK_AES);
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        List<ulong> made;
        using (Pkcs11Session session = login.OpenSession())
        using (session.UsePolicy(CryptoPolicy.AllowInsecure))
        {
            AssertLent(session, AnchorId);
            made = CreateThrough(session.Core, function, onToken, key);
            Assert.All(made, h => Assert.True(_module.HasObject(h)));
        }

        Assert.NotEmpty(made);
        Assert.All(made, h => Assert.Equal(onToken, _module.HasObject(h)));
        Assert.True(_module.HasObject(key));
        Assert.Single(_module.OpenSessions);
    }

    // A module that encapsulates during the length probe (SoftHSM) makes a key there too: the return destroys both
    // session keys, the probe's and the real call's.
    [Fact]
    public void LentSession_EncapsulateLengthProbeKey_DestroyedOnDispose()
    {
        _module.EncapsulatesOnLengthProbe = true;
        ulong key = _module.AddObject(CKO.CKO_PUBLIC_KEY, "kem", isPrivate: false);
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        int before = _module.CreatedObjects.Count;
        ulong shared;
        using (Pkcs11Session session = login.OpenSession())
        using (session.UsePolicy(CryptoPolicy.AllowInsecure))
        {
            (byte[] ciphertext, ObjectHandle sharedKey) = session.Core.EncapsulateKey(
                new Mechanism(CKM.CKM_ML_KEM), new ObjectHandle(key), [token]);
            Assert.Equal(LoginTokenModule.CiphertextLength, ciphertext.Length);
            shared = sharedKey.ObjectId;
        }

        ulong[] made = [.. _module.CreatedObjects.Skip(before)];
        Assert.Equal(2, made.Length);
        Assert.Contains(shared, made);
        Assert.All(made, h => Assert.False(_module.HasObject(h)));
    }

    // A session object (CKA_TOKEN false) put on the token at handle, as another session of the application could
    // make one once the module gives a destroyed object's number to a new one.
    private void ReuseHandle(ulong handle, CKO objectClass, string label)
    {
        _module.NextObjectHandle = handle;
        Assert.Equal(handle, _module.AddObject(objectClass, label, isPrivate: false,
            more: new Dictionary<CKA, byte[]> { [CKA.CKA_TOKEN] = [0] }));
    }

    // Destroyed through the lent session, the object is forgotten: its number, given to a new session object exactly
    // like it (class, label, CKA_TOKEN false), is not destroyed on the return. Only ForgetDestroyed tells the two apart.
    [Fact]
    public void LentSession_DestroyedSessionObject_IsNotDestroyedAgain()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using ObjectTemplate sessionTemplate = ObjectTemplate.ForData().Label("session").Build();
        ulong handle;
        using (Pkcs11Session session = login.OpenSession())
        {
            using Pkcs11Object created = session.CreateObject(sessionTemplate);
            handle = created.Handle.ObjectId;
            session.Core.DestroyObject(created.Handle);
            created.Dispose();
            ReuseHandle(handle, CKO.CKO_DATA, "session");
        }

        Assert.Single(_module.DestroyObjectCalls, h => h == handle);
        Assert.True(_module.HasObject(handle));
        Assert.Single(_module.OpenSessions);
        Assert.True(login.IsActive);
    }

    // Destroyed through another route (here the login's own core), the object stays recorded; its number, given to a
    // different session object (another class, or another label), is not destroyed on the return.
    [Theory]
    [InlineData(CKO.CKO_SECRET_KEY, "session")]
    [InlineData(CKO.CKO_DATA, "another")]
    public void LentSession_RecordedHandleReusedForAnotherSessionObject_IsNotDestroyed(CKO objectClass, string label)
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using ObjectTemplate sessionTemplate = ObjectTemplate.ForData().Label("session").Build();
        Pkcs11SessionCore anchor = Assert.IsType<Pkcs11SessionCore>(Record.Anchor);
        ulong handle;
        using (Pkcs11Session session = login.OpenSession())
        {
            using Pkcs11Object created = session.CreateObject(sessionTemplate);
            handle = created.Handle.ObjectId;
            anchor.DestroyObject(created.Handle);
            ReuseHandle(handle, objectClass, label);
        }

        Assert.Single(_module.DestroyObjectCalls, h => h == handle);
        Assert.True(_module.HasObject(handle));
        Assert.Single(_module.OpenSessions);
    }

    // A label longer than the reader's stack buffer (128 bytes) is still compared, in full: a reused handle whose new
    // object has the same class and a different label of the same length is not destroyed.
    [Fact]
    public void LentSession_RecordedHandleReusedWithAnotherLongLabel_IsNotDestroyed()
    {
        string createdLabel = new('a', 200);
        string reusedLabel = new string('a', 199) + "b";
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using ObjectTemplate sessionTemplate = ObjectTemplate.ForData().Label(createdLabel).Build();
        Pkcs11SessionCore anchor = Assert.IsType<Pkcs11SessionCore>(Record.Anchor);
        ulong handle;
        using (Pkcs11Session session = login.OpenSession())
        {
            using Pkcs11Object created = session.CreateObject(sessionTemplate);
            handle = created.Handle.ObjectId;
            anchor.DestroyObject(created.Handle);
            ReuseHandle(handle, CKO.CKO_DATA, reusedLabel);
        }

        Assert.Single(_module.DestroyObjectCalls, h => h == handle);
        Assert.True(_module.HasObject(handle));
    }

    // The same long label still matches: the session object made through the lent session is destroyed on return.
    [Fact]
    public void LentSession_SessionObjectWithLongLabel_DestroyedOnDispose()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using ObjectTemplate sessionTemplate = ObjectTemplate.ForData().Label(new string('a', 200)).Build();
        ulong handle;
        using (Pkcs11Session session = login.OpenSession())
        {
            using Pkcs11Object created = session.CreateObject(sessionTemplate);
            handle = created.Handle.ObjectId;
        }

        Assert.False(_module.HasObject(handle));
    }

    // A context login that failed leaves the sign "as if C_Login had not been called" (PKCS#11 v3.2 section 4.10);
    // on a module without C_SessionCancel the library ends it by finishing the call, which the module answers
    // CKR_USER_NOT_LOGGED_IN (section 5.2). The lent session is not left holding an operation the next borrower inherits.
    [Fact]
    public void AbandonedContextLogin_WithoutSessionCancel_OperationEnded_NextBorrowerSigns()
    {
        _module.SupportsSessionCancel = false;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        login.ContextAuthentication = ContextAuthentication.FromPinSource(_ => new SecurePin("9999")); // refused after C_SignInit
        using (Pkcs11Session session = login.OpenSession())
        using (Pkcs11Key key = session.OpenKey(AlwaysAuthenticateEc))
        {
            _module.ClearCallLog();
            var ex = Assert.Throws<Pkcs11AuthenticationException>(() => key.Sign(Ecdsa, "data"u8));
            // The operation was begun and its context login sent and refused: what is abandoned, then ended.
            Assert.Equal(CKR.CKR_PIN_INCORRECT, ex.ReturnValue);
            Assert.Contains(LoginTokenModule.ContextLogin, _module.CallLog);
            Assert.False(_module.HasActiveOperation(AnchorId));
        }
        login.ContextAuthentication = null;

        using Pkcs11Session next = login.OpenSession();
        using Pkcs11Key ordinary = next.OpenKey(SigningKey);
        AssertLent(next, AnchorId);
        Assert.Equal(LoginTokenModule.SignatureLength, ordinary.Sign(Ecdsa, "data"u8).Length);
    }
    [Fact]
    public void AbandonedOperation_CancelledBySessionCancel_NextBorrowerSigns()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        login.ContextAuthentication = ContextAuthentication.FromPinSource(_ => new SecurePin("9999")); // refused after C_SignInit
        using (Pkcs11Session session = login.OpenSession())
        using (Pkcs11Key key = session.OpenKey(AlwaysAuthenticateEc))
            Assert.ThrowsAny<Exception>(() => key.Sign(Ecdsa, "data"u8));
        Assert.Contains("C_SessionCancel", _module.CallLog);
        Assert.False(_module.HasActiveOperation(AnchorId));
        login.ContextAuthentication = null;

        using Pkcs11Session next = login.OpenSession();
        using Pkcs11Key ordinary = next.OpenKey(SigningKey);

        Assert.Equal(LoginTokenModule.SignatureLength, ordinary.Sign(Ecdsa, "data"u8).Length);
    }

    // ---- Returning the anchor: what the borrower leaves behind ----------------------------------------------------

    // A sign that failed partway on a module without C_SessionCancel stays active on the anchor: the lent session's
    // return says so in the log, and the next borrower is told why its sign cannot start.
    [Fact]
    public void LentSession_OperationTheModuleCannotCancel_ReturnWarnsItIsCarried_NextBorrowerIsTold()
    {
        _module.SupportsSessionCancel = false;
        var logger = new CapturingLogger();
        using Pkcs11Library logged = _module.Load(new Pkcs11LibraryOptions { LoggerFactory = new CapturingLoggerFactory(logger) });
        using Pkcs11Login login = Assert.Single(logged.GetSlotList()).Login(TokenUser.User, _pin);
        ulong anchor = AnchorId;
        using (Pkcs11Session session = login.OpenSession())
        using (Pkcs11Key key = session.OpenKey(SigningKey))
        {
            AssertLent(session, anchor);
            _module.FailNext("C_Sign", CKR.CKR_DEVICE_ERROR);
            Assert.Equal(CKR.CKR_DEVICE_ERROR, Assert.ThrowsAny<Pkcs11Exception>(() => key.Sign(Ecdsa, "data"u8)).ReturnValue);
            Assert.True(_module.HasActiveOperation(anchor));
        }

        Assert.Contains(logger.Entries, entry => entry.Level == LogLevel.Warning
            && entry.Message.Contains($"Session({anchor}): returning the lent session with operations", StringComparison.Ordinal));

        using Pkcs11Session next = login.OpenSession();
        using Pkcs11Key again = next.OpenKey(SigningKey);
        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => again.Sign(Ecdsa, "data"u8));
        Assert.Equal(CKR.CKR_OPERATION_ACTIVE, ex.ReturnValue);
        Assert.Contains("lent because the token allows no other", ex.Message, StringComparison.Ordinal);
    }

    // A session object the lent session made that the module will not destroy on its return stays until the anchor
    // closes: the return logs it, and goes on.
    [Fact]
    public void LentSession_SessionObjectTheModuleWillNotDestroy_ReturnWarns_AndGoesOn()
    {
        var logger = new CapturingLogger();
        using Pkcs11Library logged = _module.Load(new Pkcs11LibraryOptions { LoggerFactory = new CapturingLoggerFactory(logger) });
        using Pkcs11Login login = Assert.Single(logged.GetSlotList()).Login(TokenUser.User, _pin);
        using ObjectTemplate template = ObjectTemplate.ForData().Label("session").Build();
        ulong anchor = AnchorId;
        ulong handle;
        using (Pkcs11Session session = login.OpenSession())
        {
            using Pkcs11Object created = session.CreateObject(template);
            handle = created.Handle.ObjectId;
            _module.FailNext("C_DestroyObject", CKR.CKR_DEVICE_ERROR);
        }

        Assert.Single(_module.DestroyObjectCalls, h => h == handle);
        Assert.True(_module.HasObject(handle));
        Assert.Contains(logger.Entries, entry => entry.Level == LogLevel.Warning
            && entry.Message.Contains($"session object {handle} returned CKR_DEVICE_ERROR", StringComparison.Ordinal));
        Assert.Null(Record.Loan);
        using Pkcs11Session next = login.OpenSession(); // returned all the same
        AssertLent(next, anchor);
    }

    // Only the login's own session can be lent: a lent session's core, given as the anchor, is refused.
    [Fact]
    public void Borrow_FromALentSession_IsRefused()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session lent = login.OpenSession();
        var loan = new AnchorLoan(lent.Core, _library, Record.Generation, lent.Core.SessionId);

        var ex = Assert.Throws<ArgumentException>(() => Pkcs11SessionCore.Borrow(lent.Core, loan, NullLogger.Instance, policy: null, new ModuleBehaviorState()));

        Assert.Equal("anchor", ex.ParamName);
        Assert.Same(lent.Core, Assert.IsType<AnchorLoan>(Record.Loan).Borrower);
    }

    // An anchor closed by the login's end (between reading it out of the record and building the borrower, in TryLend)
    // cannot be lent: the borrower is refused as the ended login's, and TryLend turns that into the login ended.
    [Fact]
    public void Borrow_OfAnAnchorTheLoginEndedClosed_ThrowsDisposed()
    {
        Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Pkcs11SessionCore anchor = Assert.IsType<Pkcs11SessionCore>(Record.Anchor);
        long generation = Record.Generation;
        ulong sessionId = anchor.SessionId;
        login.Dispose();
        Assert.False(Record.IsLoggedIn);
        var loan = new AnchorLoan(anchor, _library, generation, sessionId);

        var ex = Assert.Throws<ObjectDisposedException>(() => Pkcs11SessionCore.Borrow(anchor, loan, NullLogger.Instance, policy: null, new ModuleBehaviorState()));

        Assert.Equal(nameof(Pkcs11Login), ex.ObjectName);
        Assert.Contains("login has ended", ex.Message, StringComparison.Ordinal);
    }

    // ---- Concurrency on the lent anchor --------------------------------------------------------------------------

    // A second login probes the anchor before refusing, but never waits for its lock: the lent
    // session holds it for its sign, so the login is refused at once, and nothing is sent inside the sign. A probe that
    // waited would deadlock against a callback inside that sign calling Login.
    [Fact]
    public void SecondLogin_WhileLentSessionSigns_RefusedWithoutWaiting()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        using Pkcs11Key key = session.OpenKey(SigningKey);
        using var signing = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        _module.DuringSign = () => { signing.Set(); release.Wait(HookTimeout); };

        byte[]? signature = null;
        var (signer, signFailure) = Start(() => signature = key.Sign(Ecdsa, "data"u8));
        Assert.True(signing.Wait(Bounded, TestContext.Current.CancellationToken), "the sign never reached the module");
        int probes = _module.CallCount("C_GetSessionInfo");
        try
        {
            var ex = Assert.Throws<Pkcs11AuthenticationException>(() => Slot.Login(TokenUser.User, _pin));
            Assert.Equal(CKR.CKR_USER_ALREADY_LOGGED_IN, ex.ReturnValue);
            Assert.Equal(probes, _module.CallCount("C_GetSessionInfo")); // nothing sent inside the sign
        }
        finally
        {
            release.Set();
            Assert.True(signer.Join(Bounded), "the sign did not finish");
        }

        Assert.Null(signFailure());
        Assert.Equal(LoginTokenModule.SignatureLength, signature!.Length);
        Assert.Equal(1, _module.LoginCalls);
        Assert.True(login.IsActive);
    }
    [Fact]
    public void LentSessionOperation_WhileProbeInFlight_WaitsNotThrows()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        using Pkcs11Key key = session.OpenKey(SigningKey);
        key.Sign(Ecdsa, "warm"u8);
        using var inLogin = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        _module.DuringGetSessionInfo = _ => { inLogin.Set(); release.Wait(HookTimeout); };

        var (sharer, shareFailure) = Start(() => Slot.Login(TokenUser.User, _pin).Dispose());
        Assert.True(inLogin.Wait(Bounded, TestContext.Current.CancellationToken), "the second login's probe never reached the module");
        byte[]? signature = null;
        var (signer, signFailure) = Start(() => signature = key.Sign(Ecdsa, "data"u8));
        try
        {
            Assert.True(signer.WaitUntilBlocked(Bounded),
                $"the lent session's sign did not wait for the probe: {signFailure()}");
        }
        finally
        {
            release.Set();
            Assert.True(sharer.Join(Bounded), "the second login did not finish");
            Assert.True(signer.Join(Bounded), "the sign did not finish after the probe");
        }

        Assert.IsType<Pkcs11AuthenticationException>(shareFailure());
        Assert.Null(signFailure());
        Assert.Equal(LoginTokenModule.SignatureLength, signature!.Length);
    }

    [Fact]
    public void LentSession_TwoUserThreads_SecondThrowsConcurrentAccess()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var (holder, holdFailure) = Start(() =>
        {
            using (session.Core.AcquireExclusive())
            {
                held.Set();
                release.Wait(HookTimeout);
            }
        });
        Assert.True(held.Wait(Bounded, TestContext.Current.CancellationToken), "the lease was never taken");
        try
        {
            var ex = Assert.Throws<InvalidOperationException>(() => session.GetSessionInfo());
            Assert.Contains("Concurrent access", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            release.Set();
            Assert.True(holder.Join(Bounded), "the holder did not finish");
        }

        Assert.Null(holdFailure());
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State);
    }

    // The anchor's core and its borrower share the mark of the application lease: one holding the lock is seen by the other.
    [Fact]
    public void LentSession_WhileAnchorLeasedByAnotherApplicationThread_ThrowsConcurrentAccess()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        Pkcs11SessionCore anchor = Assert.IsType<Pkcs11SessionCore>(Record.Anchor);
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var (holder, _) = Start(() =>
        {
            using (anchor.AcquireExclusive())
            {
                held.Set();
                release.Wait(HookTimeout);
            }
        });
        Assert.True(held.Wait(Bounded, TestContext.Current.CancellationToken), "the anchor's lease was never taken");
        try
        {
            Assert.Throws<InvalidOperationException>(() => session.GetSessionInfo());
        }
        finally
        {
            release.Set();
            Assert.True(holder.Join(Bounded), "the holder did not finish");
        }
    }

    // The borrower shares the anchor's count of record sends: with a record send (an SO login's C_InitPIN) queued on the
    // lock, a second user thread of the lent session waits (concurrent use is detected only best-effort then; see
    // AcquireExclusive).
    [Fact]
    public void LentSession_WhileRecordSendQueued_SecondUserThreadWaits()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.SecurityOfficer, _pin);
        using Pkcs11Session session = login.OpenSession(SessionAccess.ReadWrite);
        Pkcs11SessionCore anchor = Assert.IsType<Pkcs11SessionCore>(Record.Anchor);
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var (holder, _) = Start(() =>
        {
            using (session.Core.AcquireExclusive())
            {
                held.Set();
                release.Wait(HookTimeout);
            }
        });
        Assert.True(held.Wait(Bounded, TestContext.Current.CancellationToken), "the lease was never taken");
        using var newPin = new SecurePin("4321"u8);
        var (sender, sendFailure) = Start(() => login.InitUserPinWithPin(newPin));
        BackgroundWork? second = null;
        Func<Exception?>? secondFailure = null;
        try
        {
            // The send is queued on the anchor's lock once it counts itself there.
            Assert.True(SpinWait.SpinUntil(() => anchor.RecordSendsWaiting > 0, Bounded), "the send never queued");
            (second, secondFailure) = Start(() => session.GetSessionInfo());
            Assert.True(second.WaitUntilBlocked(Bounded),
                $"the second user thread did not wait behind the queued send: {secondFailure()}");
        }
        finally
        {
            release.Set();
            Assert.True(holder.Join(Bounded), "the holder did not finish");
            Assert.True(sender.Join(Bounded), "the send did not finish");
            Assert.True(second is null || second.Join(Bounded), "the second user thread did not finish");
        }

        Assert.Null(sendFailure());
        Assert.Null(secondFailure?.Invoke());
        Assert.Same(anchor, Record.Anchor);
    }
    [Fact]
    public void ConcurrentOpenSession_OneLends_OtherGetsSessionCount()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using var barrier = new Barrier(2);
        var sessions = new Pkcs11Session?[2];
        BackgroundWork[] threads = [.. Enumerable.Range(0, 2).Select(i => BackgroundWork.Run(() =>
        {
            barrier.SignalAndWait(Bounded);
            sessions[i] = login.OpenSession();
        }))];
        foreach (BackgroundWork thread in threads)
            Assert.True(thread.Join(Bounded), "an OpenSession did not finish");
        Exception?[] failures = [.. threads.Select(t => t.Failure)];
        using Pkcs11Session? firstOpened = sessions[0];
        using Pkcs11Session? secondOpened = sessions[1];

        Pkcs11Session lent = Assert.Single(sessions, s => s is not null)!;
        var refused = Assert.IsType<Pkcs11SessionException>(Assert.Single(failures, f => f is not null));
        Assert.Equal(CKR.CKR_SESSION_COUNT, refused.ReturnValue);
        Assert.Contains("lent", refused.Message, StringComparison.Ordinal);
        AssertLent(lent, AnchorId);
        Assert.Single(_module.OpenSessions);
    }

    // ---- Races between building the borrower and recording the loan (TryLend's two phases) ------------------------

    [Fact]
    public void LoginEndsBetweenLendPhases_OpenSessionThrowsDisposed_NothingLent()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        TokenLoginRecord record = Record;
        record.BetweenLendPhases = () => record.MarkEnded(CKR.CKR_DEVICE_REMOVED);

        var ex = Assert.Throws<Pkcs11LoginEndedException>(() => login.OpenSession());

        Assert.Contains("login has ended", ex.Message, StringComparison.Ordinal);
        Assert.Null(record.Loan);
        Assert.False(login.IsActive);
        Assert.False(record.IsLoggedIn);
        Assert.Empty(_module.OpenSessions);
        Assert.Equal(0, _module.LogoutCalls);
    }

    [Fact]
    public void OwnerDisposingBetweenLendPhases_OpenSessionThrowsDisposed_NothingLent()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        TokenLoginRecord record = Record;
        ulong anchor = AnchorId;
        // The instant inside Pkcs11Library.Dispose between its flag being set and the library's holds being released.
        record.BetweenLendPhases = _library.BeginDisposingForTest;

        var ex = Assert.Throws<ObjectDisposedException>(() => login.OpenSession());

        Assert.Equal(nameof(Pkcs11Library), ex.ObjectName);
        Assert.Null(record.Loan);
        Assert.True(login.IsActive);
        Assert.Equal(anchor, Assert.Single(_module.OpenSessions).Handle);
        Assert.Equal(0, _module.LogoutCalls);
    }

    [Fact]
    public void AnotherThreadLendsBetweenLendPhases_SecondRefusedNamingTheLoan_AnchorStaysOpen()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        TokenLoginRecord record = Record;
        ulong anchor = AnchorId;
        Pkcs11Session? other = null;
        Func<Exception?>? otherFailure = null;
        int lends = 0;
        record.BetweenLendPhases = () =>
        {
            if (Interlocked.Increment(ref lends) != 1)
                return; // the other thread's own lend
            var (thread, failure) = Start(() => other = login.OpenSession());
            otherFailure = failure;
            Assert.True(thread.Join(Bounded), "the other thread's OpenSession did not finish");
        };

        var ex = Assert.Throws<Pkcs11SessionException>(() => login.OpenSession());

        using Pkcs11Session lent = Assert.IsType<Pkcs11Session>(other);
        Assert.Null(otherFailure!());
        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Contains("lent", ex.Message, StringComparison.Ordinal);
        Assert.Same(lent.Core, record.Loan?.Borrower);
        AssertLent(lent, anchor);
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, lent.GetSessionInfo().State);
        Assert.Equal(anchor, Assert.Single(_module.OpenSessions).Handle);
    }

    // ---- The SO, and token initialization ------------------------------------------------------------------------

    // Decision G: the SO's own session is read/write, the one R/W session the token allows; it is lent, and C_InitPIN
    // is still sent on it.
    [Fact]
    public void SoLogin_OneReadWriteSession_LendsAnchor_InitUserPinWorks()
    {
        _module.MaxSessions = null;
        _module.MaxRwSessions = 1;
        using Pkcs11Login so = Slot.Login(TokenUser.SecurityOfficer, _pin);
        ulong anchor = AnchorId;

        using Pkcs11Session session = so.OpenSession();
        using var userPin = new SecurePin("5678");
        so.InitUserPinWithPin(userPin);

        AssertLent(session, anchor);
        Assert.Equal(CKS.CKS_RW_SO_FUNCTIONS, session.GetSessionInfo().State);
        Assert.Equal(anchor, _module.LastInitPin?.Session);
        Assert.Equal("5678"u8.ToArray(), _module.LastInitPin?.Pin);
        Assert.Single(_module.OpenSessions);
    }

    [Fact]
    public void InitToken_WhileLent_RefusedSessionExists_AfterwardsSucceeds()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();

        var ex = Assert.Throws<Pkcs11SessionException>(() => Slot.InitTokenWithPin(_pin, "fresh"));
        Assert.Equal(CKR.CKR_SESSION_EXISTS, ex.ReturnValue);
        Assert.Equal(0, _module.InitTokenCalls);

        session.Dispose();
        login.Dispose();
        Slot.InitTokenWithPin(_pin, "fresh");

        Assert.Equal(1, _module.InitTokenCalls);
    }

    // ---- The login ending while lent -----------------------------------------------------------------------------

    [Fact]
    public void PinLockedOnLentSession_EndsLogin_ClosesAnchor_SessionRefusesThereafter()
    {
        _module.LockAfter = 1;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        login.ContextAuthentication = ContextAuthentication.FromPinSource(_ => new SecurePin("9999"));
        using Pkcs11Session session = login.OpenSession();
        using (Pkcs11Key key = session.OpenKey(AlwaysAuthenticateEc))
        {
            var locked = Assert.ThrowsAny<Pkcs11Exception>(() => key.Sign(Ecdsa, "data"u8));
            Assert.Equal(CKR.CKR_PIN_LOCKED, locked.ReturnValue);
        }

        Assert.False(login.IsActive);
        Assert.Empty(_module.OpenSessions);
        Assert.Null(Record.Loan);
        var refused = Assert.Throws<Pkcs11LoginEndedException>(() => session.GetSessionInfo());
        Assert.Contains("lent", refused.Message, StringComparison.Ordinal);
        Assert.Contains("log in again", refused.Message, StringComparison.Ordinal);
        session.Dispose();
        Assert.Equal(0, _module.LogoutCalls);
    }

    // A loss seen through the borrower ends the login, as one seen on the anchor does.
    [Fact]
    public void AnchorLostThroughLentSession_EndsLogin_NewLoginSucceeds()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        using Pkcs11Key key = session.OpenKey(SigningKey);
        key.Sign(Ecdsa, "warm"u8);
        _module.FailSession(AnchorId, CKR.CKR_DEVICE_REMOVED);

        Assert.Throws<Pkcs11TokenException>(() => key.Sign(Ecdsa, "data"u8));

        Assert.False(login.IsActive);
        Assert.Empty(_module.OpenSessions);
        Assert.Throws<Pkcs11LoginEndedException>(() => session.GetSessionInfo());
        using Pkcs11Login again = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session next = again.OpenSession();
        AssertLent(next, AnchorId);
        Assert.Equal(0, _module.LogoutCalls);
    }

    [Fact]
    public void AnchorLostThroughShareSend_LentSessionRefusesThereafter()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        _module.FailSession(AnchorId, CKR.CKR_DEVICE_REMOVED);

        using Pkcs11Login again = Slot.Login(TokenUser.User, _pin);

        Assert.True(again.IsActive);
        Assert.False(login.IsActive);
        var refused = Assert.Throws<Pkcs11LoginEndedException>(() => session.GetSessionInfo());
        Assert.Contains("lent", refused.Message, StringComparison.Ordinal);
        Assert.Single(_module.OpenSessions);
        using Pkcs11Session next = again.OpenSession();
        AssertLent(next, AnchorId);
    }

    // ---- The library disposed while lent -------------------------------------------------------------------------

    // The library's disposal takes back its lent session before releasing its holds, so the final
    // logout runs on an anchor that is not lent.
    [Fact]
    public void LibraryDisposed_ReclaimsItsLentSession_ThenLogsOut()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        using ObjectTemplate sessionTemplate = ObjectTemplate.ForData().Label("session").Build();
        ulong sessionObject;
        using (Pkcs11Object created = session.CreateObject(sessionTemplate))
            sessionObject = created.Handle.ObjectId;

        _library.Dispose();

        Assert.Equal(1, _module.LogoutCalls);
        Assert.Empty(_module.OpenSessions);
        Assert.False(_module.HasObject(sessionObject));
        var refused = Assert.Throws<ObjectDisposedException>(() => session.GetSessionInfo());
        Assert.Equal(nameof(Pkcs11Session), refused.ObjectName);
        Assert.Contains("lent", refused.Message, StringComparison.Ordinal);
        Assert.Contains("library that lent it was disposed", refused.Message, StringComparison.Ordinal);
        session.Dispose();
        login.Dispose();
        Assert.Equal(1, _module.LogoutCalls);
    }

    [Fact]
    public void LibraryDisposed_WhileLentSessionSigns_WaitsForTheSign()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11Session session = login.OpenSession();
        using Pkcs11Key key = session.OpenKey(SigningKey);
        using var signing = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        _module.DuringSign = () => { signing.Set(); release.Wait(HookTimeout); };

        byte[]? signature = null;
        var (signer, signFailure) = Start(() => signature = key.Sign(Ecdsa, "data"u8));
        Assert.True(signing.Wait(Bounded, TestContext.Current.CancellationToken), "the sign never reached the module");
        var (disposer, disposeFailure) = Start(_library.Dispose);
        try
        {
            Assert.True(disposer.WaitUntilBlocked(Bounded),
                $"the library's disposal did not wait for the lent session's sign: {disposeFailure()}");
            Assert.Equal(0, _module.LogoutCalls);
        }
        finally
        {
            release.Set();
            Assert.True(signer.Join(Bounded), "the sign did not finish");
            Assert.True(disposer.Join(Bounded), "the library's disposal did not finish after the sign");
        }

        Assert.Null(signFailure());
        Assert.Null(disposeFailure());
        Assert.Equal(LoginTokenModule.SignatureLength, signature!.Length);
        Assert.Equal(1, _module.LogoutCalls);
        Assert.Empty(_module.OpenSessions);
        key.Dispose();
        session.Dispose();
        login.Dispose();
    }

    [Fact]
    public void OtherLibraryDisposed_LoanStays()
    {
        using Pkcs11Library other = _module.Load();
        Pkcs11Slot otherSlot = Assert.Single(other.GetSlotList());
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Assert.True(otherSlot.TryShareLogin(out Pkcs11Login? shared));
        using Pkcs11Login otherLogin = shared;
        using Pkcs11Session session = otherLogin.OpenSession();
        TokenLoginRecord record = Record;
        AssertLent(session, AnchorId);

        _library.Dispose();

        Assert.True(otherLogin.IsActive);
        Assert.Same(session.Core, record.Loan?.Borrower);
        using (Pkcs11Key key = session.OpenKey(SigningKey))
            Assert.Equal(LoginTokenModule.SignatureLength, key.Sign(Ecdsa, "data"u8).Length);
        Assert.Equal(0, _module.LogoutCalls);
        login.Dispose();
    }
}
