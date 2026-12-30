using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// <see cref="Pkcs11SessionPool"/> over <see cref="LoginTokenModule"/>: bounded renting (the options' maximum, the
/// token's advertised limits, and a <c>CKR_SESSION_COUNT</c> met while some sessions are open), waits that time out or
/// are canceled, what has a returned session closed rather than kept (each error trait, an operation the module could
/// not cancel, an open policy override, a disposed session), logging in again once the login ends, and disposal with
/// leases outstanding.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class SessionPoolTests : IDisposable
{
    private const string SigningKey = "plain-ec";
    private static readonly Mechanism Ecdsa = new(CKM.CKM_ECDSA_SHA256);

    // Every wait a test expects to end is bounded, so a regression fails it instead of hanging the run.
    private static readonly TimeSpan Bounded = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(100);

    private readonly LoginTokenModule _module = new();
    private readonly Pkcs11Library _library;
    private readonly SecurePin _pin;

    public SessionPoolTests()
    {
        _module.AddObject(CKO.CKO_PRIVATE_KEY, SigningKey, isPrivate: true, keyType: CKK.CKK_EC);
        _library = _module.Load();
        _pin = new SecurePin(_module.ExpectedPin);
    }

    public void Dispose()
    {
        _pin.Dispose();
        _library.Dispose();
        _module.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private Pkcs11Slot Slot => Assert.Single(_library.GetSlotList());

    // The sessions the module has open, the login's own (its anchor) aside.
    private int PoolSessionsOpen(Pkcs11Login login)
    {
        using Pkcs11Session probe = login.OpenSession();
        // The probe is one more, and the anchor one more.
        return _module.OpenSessions.Count - 2;
    }

    private static ulong IdOf(Pkcs11SessionLease lease) => lease.Session.Core.SessionId;

    [Fact]
    public void Rent_ReusesAReturnedSession_WithoutOpeningAnother()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 });
        int opened = _module.OpenSessionResults.Count;

        ulong first;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
            first = IdOf(lease);
        using (Pkcs11SessionLease again = pool.Rent(Ct))
            Assert.Equal(first, IdOf(again));

        Assert.Equal(opened + 1, _module.OpenSessionResults.Count);
        Assert.Equal(1, pool.IdleCount);
    }

    [Fact]
    public async Task Rent_PastMaxSessions_WaitsAndTimesOut_ThenGetsTheSessionReturned()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2, WaitTimeout = Short });

        Pkcs11SessionLease a = pool.Rent(Ct);
        using Pkcs11SessionLease b = pool.Rent(Ct);
        Assert.NotEqual(IdOf(a), IdOf(b));

        var ex = Assert.Throws<TimeoutException>(() => pool.Rent(Ct));
        Assert.Contains("all 2 sessions", ex.Message, StringComparison.Ordinal);
        Assert.Equal(2, pool.OpenCount);

        ulong aId = IdOf(a);
        Task<Pkcs11SessionLease> waiter = Task.Run(() => pool.Rent(Bounded, Ct), Ct);
        a.Dispose();
        using (Pkcs11SessionLease waited = await waiter.WaitAsync(Bounded, Ct))
            Assert.Equal(aId, IdOf(waited));
        Assert.Equal(2, pool.OpenCount);
    }

    [Fact]
    public async Task Rent_Canceled_WhileWaiting_ThrowsOperationCanceled()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 1, WaitTimeout = Timeout.InfiniteTimeSpan });
        using Pkcs11SessionLease held = pool.Rent(Ct);

        using var cts = new CancellationTokenSource();
        Task<Pkcs11SessionLease> sync = Task.Run(() => pool.Rent(cts.Token), TestContext.Current.CancellationToken);
        ValueTask<Pkcs11SessionLease> async = pool.RentAsync(cts.Token);
        await cts.CancelAsync();

        var syncEx = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sync.WaitAsync(Bounded, TestContext.Current.CancellationToken));
        Assert.Equal(cts.Token, syncEx.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await async);

        // The canceled rents took no permit: the held session is still the only one, and comes back to the next rent.
        ulong id = IdOf(held);
        held.Dispose();
        using Pkcs11SessionLease next = await pool.RentAsync(Bounded, Ct);
        Assert.Equal(id, IdOf(next));
    }

    [Fact]
    public void Rent_AlreadyCanceled_ThrowsWithoutTakingASession()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();

        Assert.ThrowsAny<OperationCanceledException>(() => pool.Rent(new CancellationToken(canceled: true)));
        Assert.Equal(0, pool.OpenCount);
    }

    [Fact]
    public void MaxSessions_IsCappedByTheTokensAdvertisedLimit()
    {
        _module.MaxSessions = 3;
        _module.MaxRwSessions = 2;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);

        using (Pkcs11SessionPool any = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 16 }))
            Assert.Equal(3, any.MaxSessions);
        using (Pkcs11SessionPool readWrite = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 16, Access = SessionAccess.ReadWrite }))
            Assert.Equal(2, readWrite.MaxSessions);
        using Pkcs11SessionPool small = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 1 });
        Assert.Equal(1, small.MaxSessions);
    }

    [Fact]
    public void Rent_WhenTheTokenRefusesASession_WhileOthersAreOpen_HoldsOneFewer()
    {
        // Two sessions in all, not advertised: the login's own, then one of the pool's, then the login's own lent.
        _module.MaxSessions = 2;
        _module.ReportSessionLimits = false;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 4, WaitTimeout = Short });
        Assert.Equal(4, pool.MaxSessions);

        using Pkcs11SessionLease own = pool.Rent(Ct);
        using Pkcs11SessionLease lent = pool.Rent(Ct);
        Assert.False(own.Session.IsLent);
        Assert.True(lent.Session.IsLent);

        // The third rent meets CKR_SESSION_COUNT: the pool holds the two it has from then on, and waits for one.
        Assert.Throws<TimeoutException>(() => pool.Rent(Ct));
        Assert.Equal(2, pool.MaxSessions);
        Assert.Equal(2, pool.OpenCount);
        Assert.Throws<TimeoutException>(() => pool.Rent(Ct));
        Assert.Equal(2, pool.MaxSessions);
    }

    [Fact]
    public void Rent_WhenTheTokenAllowsNoSessionAtAll_PropagatesSessionCount()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 });
        // The login's own session is lent to a session the test holds, so the token has none left for the pool.
        _module.MaxSessions = 1;
        using Pkcs11Session holder = login.OpenSession();

        var ex = Assert.Throws<Pkcs11SessionException>(() => pool.Rent(Ct));
        Assert.Equal(CKR.CKR_SESSION_COUNT, ex.ReturnValue);
        Assert.Equal(2, pool.MaxSessions);
        Assert.Equal(0, pool.OpenCount);
    }

    [Theory]
    [InlineData(CKR.CKR_SESSION_HANDLE_INVALID)]
    [InlineData(CKR.CKR_SESSION_CLOSED)]
    [InlineData(CKR.CKR_DEVICE_REMOVED)]
    public void Return_OfASessionTheModuleReportedGone_ClosesIt(CKR loss)
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 });

        ulong lost;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            lost = IdOf(lease);
            _module.FailSession(lost, loss);
            Assert.ThrowsAny<Pkcs11Exception>(() => lease.Session.GetSessionInfo());
        }

        Assert.Equal(0, pool.IdleCount);
        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.NotEqual(lost, IdOf(next));
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, next.Session.GetSessionInfo().State);
    }

    [Theory]
    [InlineData(CKR.CKR_SESSION_HANDLE_INVALID, Pkcs11ErrorTraits.InvalidatesSession)]
    [InlineData(CKR.CKR_DEVICE_REMOVED, Pkcs11ErrorTraits.TokenGone)]
    [InlineData(CKR.CKR_TOKEN_NOT_PRESENT, Pkcs11ErrorTraits.TokenGone)]
    public void Return_AfterAReportedFailureThatInvalidatesTheSession_ClosesIt_ThoughTheSessionSawNothing(CKR rv, Pkcs11ErrorTraits trait)
    {
        Pkcs11Exception reported = Pkcs11Exception.Create(rv, "C_Sign");
        Assert.True(reported.Traits.HasFlag(trait));
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 });

        ulong first;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            first = IdOf(lease);
            Assert.False(lease.ReportFailure(reported));
        }

        Assert.DoesNotContain(_module.OpenSessions, s => s.Handle == first);
        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.NotEqual(first, IdOf(next));
    }

    [Fact]
    public void Return_AfterAReportedFailureWithoutSessionTraits_KeepsTheSession()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();

        ulong first;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            first = IdOf(lease);
            lease.ReportFailure(Pkcs11Exception.Create(CKR.CKR_DATA_LEN_RANGE, "C_Sign"));
            lease.ReportFailure(new InvalidOperationException("not a token failure"));
        }

        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.Equal(first, IdOf(next));
    }

    [Fact]
    public void Return_WithAnOperationTheModuleCouldNotCancel_ClosesTheSession_AndTheNextLeaseSigns()
    {
        _module.SupportsSessionCancel = false;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();

        ulong abandoned;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            abandoned = IdOf(lease);
            using Pkcs11Key key = lease.Session.OpenKey(SigningKey);
            _module.FailNext("C_Sign", CKR.CKR_DEVICE_ERROR);
            Assert.Equal(CKR.CKR_DEVICE_ERROR, Assert.ThrowsAny<Pkcs11Exception>(() => key.Sign(Ecdsa, "data"u8)).ReturnValue);
            Assert.True(_module.HasActiveOperation(abandoned));
        }

        Assert.DoesNotContain(_module.OpenSessions, s => s.Handle == abandoned);
        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.NotEqual(abandoned, IdOf(next));
        Assert.False(_module.HasActiveOperation(IdOf(next)));
        using Pkcs11Key again = next.Session.OpenKey(SigningKey);
        Assert.Equal(LoginTokenModule.SignatureLength, again.Sign(Ecdsa, "data"u8).Length);
    }

    [Fact]
    public void Return_WithAPolicyOverrideStillOpen_ClosesTheSession()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();

        ulong first;
        IDisposable leaked;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            first = IdOf(lease);
            leaked = lease.Session.UsePolicy(CryptoPolicy.AllowInsecure);
        }

        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.NotEqual(first, IdOf(next));
        Assert.Same(_library.Policy, next.Session.Policy);
        leaked.Dispose();
    }

    [Fact]
    public void Return_OfASessionDisposedThroughTheLease_OrDiscarded_ClosesIt()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();

        using (Pkcs11SessionLease disposed = pool.Rent(Ct))
            disposed.Session.Dispose();
        Assert.Equal(0, pool.OpenCount);

        ulong discarded;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            discarded = IdOf(lease);
            lease.Discard();
        }
        Assert.Equal(0, pool.OpenCount);
        Assert.DoesNotContain(_module.OpenSessions, s => s.Handle == discarded);
    }

    [Fact]
    public void Rent_SetsThePoolsContextAuthenticationAgain_WhateverTheLastUserLeft()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        ContextAuthentication source = ContextAuthentication.FromPinSource(_ => new SecurePin(_module.ExpectedPin));
        login.ContextAuthentication = source;
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 1 });
        login.ContextAuthentication = null; // the pool kept the source it was made with

        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            Assert.Same(source, lease.Session.ContextAuthentication);
            lease.Session.ContextAuthentication = null;
        }
        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.Same(source, next.Session.ContextAuthentication);
    }

    [Fact]
    public void Lease_AfterDispose_RefusesItsSession_AndItsBoundKeys()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();
        using Pkcs11Session own = login.OpenSession();
        using Pkcs11Key key = own.OpenKey(SigningKey);

        Pkcs11SessionLease lease = pool.Rent(Ct);
        Pkcs11Key bound = lease.Bind(key);
        Assert.Same(lease.Session, bound.Session);
        Assert.Equal(LoginTokenModule.SignatureLength, bound.Sign(Ecdsa, "data"u8).Length);
        lease.Dispose();
        lease.Dispose(); // idempotent

        Assert.Throws<ObjectDisposedException>(() => lease.Session);
        Assert.Throws<ObjectDisposedException>(() => bound.Sign(Ecdsa, "data"u8));
        // The caller's key is untouched.
        Assert.Equal(LoginTokenModule.SignatureLength, key.Sign(Ecdsa, "data"u8).Length);
    }

    [Fact]
    public void Bind_ASessionObjectOfAPooledSession_IsRefused_ButOneOfAHeldSessionIsTiedToIt()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 });
        using ObjectTemplate template = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label("session-secret").Value(new byte[32]).Encrypt().OnToken(false).Build();

        using Pkcs11SessionLease first = pool.Rent(Ct);
        using Pkcs11Key pooledObject = first.Session.ImportKey(template);
        using (Pkcs11SessionLease second = pool.Rent(Ct))
        {
            Assert.Throws<ArgumentException>(() => second.Bind(pooledObject));
            // Its own session's object is bound within the lease.
        }
        Assert.Same(first.Session, first.Bind(pooledObject).Session);

        Pkcs11Session holder = login.OpenSession();
        Pkcs11Key held = holder.ImportKey(template);
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
            Assert.Same(lease.Session, lease.Bind(held).Session);
        holder.Dispose();
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
            Assert.Throws<ObjectDisposedException>(() => lease.Bind(held));
    }

    [Fact]
    public void Rent_AfterTheLoginEnded_WithoutACredential_FailsEveryRent()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            _module.DropLogin();
            lease.ReportFailure(Pkcs11Exception.Create(CKR.CKR_USER_NOT_LOGGED_IN, "C_Sign"));
        }

        Assert.Throws<Pkcs11LoginEndedException>(() => pool.Rent(Ct));
        Assert.Throws<Pkcs11LoginEndedException>(() => pool.Rent(Ct));
        Assert.Equal(0, pool.OpenCount);
        Assert.Equal(1, _module.LoginCalls);
    }

    [Fact]
    public void Rent_AfterTheModuleDroppedTheLogin_WithACredential_LogsInAgain_AndClosesTheOldSessions()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions
        {
            MaxSessions = 2,
            LoginCredential = LoginCredential.FromPinSource(() => new SecurePin(_module.ExpectedPin)),
        });
        Pkcs11SessionLease idle = pool.Rent(Ct);
        ulong idleId = IdOf(idle);
        ulong failedId;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            idle.Dispose();
            failedId = IdOf(lease);
            // An idle timeout on the module, say: the library sees nothing until a call answers CKR_USER_NOT_LOGGED_IN.
            _module.DropLogin();
            lease.ReportFailure(Pkcs11Exception.Create(CKR.CKR_USER_NOT_LOGGED_IN, "C_Sign"));
        }

        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.Equal(2, _module.LoginCalls);
        Assert.Equal(CKU.CKU_USER, _module.LoggedIn);
        Assert.NotEqual(idleId, IdOf(next));
        Assert.NotEqual(failedId, IdOf(next));
        Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, next.Session.GetSessionInfo().State);
        using Pkcs11Key reopened = next.Session.OpenKey(SigningKey);
        Assert.Equal(LoginTokenModule.SignatureLength, reopened.Sign(Ecdsa, "data"u8).Length);
        Assert.False(login.IsActive);
    }

    [Fact]
    public void Return_AfterUserNotLoggedIn_WhileTheTokenStillHasTheLogin_KeepsSessionAndLogin()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool();

        ulong first;
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            first = IdOf(lease);
            lease.ReportFailure(Pkcs11Exception.Create(CKR.CKR_USER_NOT_LOGGED_IN, "C_Sign"));
        }

        using Pkcs11SessionLease next = pool.Rent(Ct);
        Assert.Equal(first, IdOf(next));
        Assert.Equal(1, _module.LoginCalls);
        Assert.True(login.IsActive);
    }

    [Fact]
    public void Dispose_WithALeaseOutstanding_LeavesItUsable_ClosesItOnReturn_AndRefusesRents()
    {
        Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 });
        login.Dispose(); // the pool and its sessions keep the login

        Pkcs11SessionLease outstanding = pool.Rent(Ct);
        ulong idleId;
        using (Pkcs11SessionLease idle = pool.Rent(Ct))
            idleId = IdOf(idle);
        ulong outstandingId = IdOf(outstanding);

        pool.Dispose();
        pool.Dispose(); // idempotent

        Assert.DoesNotContain(_module.OpenSessions, s => s.Handle == idleId);
        Assert.Throws<ObjectDisposedException>(() => pool.Rent(Ct));
        using (Pkcs11Key key = outstanding.Session.OpenKey(SigningKey))
            Assert.Equal(LoginTokenModule.SignatureLength, key.Sign(Ecdsa, "data"u8).Length);
        Assert.Equal(CKU.CKU_USER, _module.LoggedIn);

        outstanding.Dispose();
        Assert.DoesNotContain(_module.OpenSessions, s => s.Handle == outstandingId);
        // The last holder gone, the login is logged out.
        Assert.Null(_module.LoggedIn);
    }

    [Fact]
    public async Task Dispose_FailsTheRentsWaiting()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 1, WaitTimeout = Timeout.InfiniteTimeSpan });
        Pkcs11SessionLease held = pool.Rent(Ct);
        Task<Pkcs11SessionLease> sync = Task.Run(() => pool.Rent(Ct), TestContext.Current.CancellationToken);
        ValueTask<Pkcs11SessionLease> async = pool.RentAsync(Ct);
        await Task.Delay(Short, TestContext.Current.CancellationToken);

        pool.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => sync.WaitAsync(Bounded, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await async);
        held.Dispose();
    }

    [Fact]
    public void SlotPool_OpensReadOnlySessionsWithoutALogin_AndRefusesACredential()
    {
        using (Pkcs11SessionPool pool = Slot.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 2 }))
        using (Pkcs11SessionLease lease = pool.Rent(Ct))
        {
            Assert.Equal(SessionAccess.ReadOnly, lease.Session.Access);
            Assert.Null(lease.Session.LoginInfo);
            Assert.Null(pool.LoginInfo);
            Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, lease.Session.GetSessionInfo().State);
        }

        Assert.Throws<ArgumentException>(() => Slot.CreateSessionPool(new Pkcs11SessionPoolOptions { LoginCredential = _pin }));
    }

    [Fact]
    public void CreateSessionPool_RefusesBadOptions()
    {
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        Assert.Throws<ArgumentOutOfRangeException>(() => login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => login.CreateSessionPool(new Pkcs11SessionPoolOptions { WaitTimeout = TimeSpan.FromSeconds(-2) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => login.CreateSessionPool(new Pkcs11SessionPoolOptions { Access = (SessionAccess)42 }));
        using Pkcs11SessionPool pool = login.CreateSessionPool();
        Assert.Throws<ArgumentOutOfRangeException>(() => pool.Rent(TimeSpan.FromSeconds(-2), Ct));
    }

    [Fact]
    public void CreateSessionPool_ForASecurityOfficer_RefusesACredential()
    {
        using Pkcs11Login so = Slot.Login(TokenUser.SecurityOfficer, _pin);
        Assert.Throws<ArgumentException>(() => so.CreateSessionPool(new Pkcs11SessionPoolOptions { LoginCredential = _pin }));
        using Pkcs11SessionPool pool = so.CreateSessionPool();
        using Pkcs11SessionLease lease = pool.Rent(Ct);
        Assert.Equal(CKS.CKS_RW_SO_FUNCTIONS, lease.Session.GetSessionInfo().State);
    }

    [Fact]
    public void ManyThreads_NeverHoldMoreSessionsThanTheCap_AndEachSignatureRunsOnALeasedSession()
    {
        const int threads = 8;
        const int iterations = 40;
        using Pkcs11Login login = Slot.Login(TokenUser.User, _pin);
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions { MaxSessions = 3, WaitTimeout = Bounded });
        using Pkcs11Session own = login.OpenSession();
        using Pkcs11Key key = own.OpenKey(SigningKey);
        int maxOpen = 0;

        Parallel.For(0, threads, new ParallelOptions { MaxDegreeOfParallelism = threads }, _ =>
        {
            for (int i = 0; i < iterations; i++)
            {
                using Pkcs11SessionLease lease = pool.Rent(Ct);
                int open = pool.OpenCount;
                int seen;
                do
                {
                    seen = Volatile.Read(ref maxOpen);
                }
                while (open > seen && Interlocked.CompareExchange(ref maxOpen, open, seen) != seen);
                Assert.Equal(LoginTokenModule.SignatureLength, lease.Bind(key).Sign(Ecdsa, "data"u8).Length);
            }
        });

        Assert.InRange(maxOpen, 1, 3);
        Assert.InRange(PoolSessionsOpen(login) - 1, 0, 3); // own is one of the module's sessions too
    }
}
