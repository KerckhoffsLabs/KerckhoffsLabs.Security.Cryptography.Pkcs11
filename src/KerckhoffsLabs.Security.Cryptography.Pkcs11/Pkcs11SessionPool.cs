using System.Diagnostics;
using System.Runtime.CompilerServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// A bounded set of sessions with one token, rented to one thread at a time: the way for several threads to use a
/// token at once, since a <see cref="Pkcs11Session"/>, and every <see cref="Pkcs11Key"/> and BCL adapter over one, is
/// not safe for concurrent use. Made by <see cref="Pkcs11Login.CreateSessionPool(Pkcs11SessionPoolOptions?)"/>, whose
/// sessions share that login, or by <see cref="Pkcs11Slot.CreateSessionPool(Pkcs11SessionPoolOptions?)"/>, whose
/// sessions keep none.
/// </summary>
/// <remarks>
/// <para>
/// <b>Renting.</b> <see cref="Rent()"/> hands out a <see cref="Pkcs11SessionLease"/>: an idle session if there is one,
/// else a new one while the pool holds fewer than <see cref="MaxSessions"/>, else the next one returned, waited for
/// up to <see cref="WaitTimeout"/>. Disposing the lease hands the session back. A key opened through any session of
/// the login is used through a lease with <see cref="Pkcs11SessionLease.Bind"/>; the signing adapters
/// (<see cref="Algorithms.RSAPkcs11"/>, <see cref="Algorithms.ECDsaPkcs11"/>, <see cref="Algorithms.MLDsaPkcs11"/>,
/// <see cref="Algorithms.SlhDsaPkcs11"/>) take a pool, and rent a session for each operation, so one instance can be
/// shared by every thread, as the BCL's own are.
/// </para>
/// <para>
/// <b>Login.</b> A login belongs to the application and the token, not to a session (PKCS#11 v3.2, "Session management
/// functions"), so every session of a login's pool runs under that one login: the pool holds a share of it
/// (<see cref="Pkcs11Login.Share"/>) until it is disposed, and each session holds one while open. Its sessions use the
/// login's <see cref="Pkcs11Login.ContextAuthentication"/> as it was when the pool was made, set again on every rent.
/// Once the login ends, the pool closes the sessions opened under it, and logs in again through
/// <see cref="Pkcs11SessionPoolOptions.LoginCredential"/>, or, without one, fails every rent with
/// <see cref="Pkcs11LoginEndedException"/>.
/// </para>
/// <para>
/// <b>Returning.</b> A session goes back to the pool only as a freshly opened one would be: see
/// <see cref="Pkcs11SessionLease"/> for what has the pool close it instead.
/// </para>
/// <para>
/// <b>Disposal.</b> <see cref="Dispose"/> closes the idle sessions, fails the rents waiting and every later one with
/// <see cref="ObjectDisposedException"/>, and releases the pool's share of the login. A lease held at that moment stays
/// usable until it is disposed, which closes its session: the pool never closes a session under its user.
/// </para>
/// <para>
/// Thread-safe. Disposing the <see cref="Pkcs11Library"/> closes the pool's sessions, leased or not, as it does every
/// session; dispose the pool first.
/// </para>
/// </remarks>
public sealed class Pkcs11SessionPool : IDisposable
{
    private const string RentOperation = "Pkcs11SessionPool.Rent";

    private readonly Pkcs11Slot _slot;
    private readonly SessionAccess? _access;
    private readonly LoginCredential? _credential;
    private readonly ContextAuthentication? _contextAuthentication;
    private readonly ILogger _logger;

    // The login the pool's sessions are opened under (a share of the caller's), or null for a slot's pool. Replaced, and
    // the old share released, when the pool logs in again; read without the lock.
    private volatile Pkcs11Login? _login;

    // Set when a session handed back showed the token no longer logged in under the pool's login, which the library
    // cannot see by itself (a module's idle timeout): the next rent logs in again, or fails. Cleared by that login.
    private volatile bool _loginDropped;

    // Serializes logging in again, so an ended login is replaced once, not once per waiting rent.
    private readonly Lock _loginLock = new();

    // The permits: one per session the pool may hold; a lease holds one from its rent to its return. Never disposed: see
    // Dispose.
    private readonly SemaphoreSlim _permits;

    // Canceled by Dispose, to fail the rents waiting for a permit.
    private readonly CancellationTokenSource _disposing = new();

    private readonly Lock _lock = new();
    private readonly Stack<Pkcs11SessionLease> _idle = new(); // the leases of idle sessions, each a fresh one at rent
    private int _open;      // the sessions open: idle and leased. Under _lock.
    private int _capacity;  // the permits that exist: MaxSessions, less those retired on CKR_SESSION_COUNT. Under _lock.
    // Per key bound through a lease, what Bind would otherwise read again on each bind (see PrototypeFor).
    private readonly ConditionalWeakTable<Pkcs11Key, Pkcs11Key> _prototypes = [];
    private int _excess;    // permits still to retire, by the rents that next take one, after a CKR_SESSION_COUNT. Under _lock.
    private bool _disposed; // under _lock

    internal Pkcs11SessionPool(Pkcs11Slot slot, Pkcs11Login? login, Pkcs11SessionPoolOptions options)
    {
        _slot = slot;
        _access = options.Access;
        _credential = options.LoginCredential;
        _logger = slot.Library.Logger;
        WaitTimeout = options.WaitTimeout;

        int capacity = Math.Min(options.MaxSessions, TokenSessionLimit(slot.GetTokenInfo(), options.Access));
        _capacity = capacity;
        _permits = new SemaphoreSlim(capacity, capacity);

        if (login is not null)
        {
            _contextAuthentication = login.ContextAuthentication;
            Pkcs11Login share = login.Share();
            share.ContextAuthentication = _contextAuthentication;
            _login = share;
        }
    }

    // The options' own checks, for both ways of making a pool.
    internal static void Validate(Pkcs11SessionPoolOptions options)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxSessions, 1, nameof(options));
        if (options.WaitTimeout != Timeout.InfiniteTimeSpan
            && (options.WaitTimeout < TimeSpan.Zero || options.WaitTimeout.TotalMilliseconds > int.MaxValue))
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.WaitTimeout,
                "Pkcs11SessionPoolOptions.WaitTimeout is zero or more, at most int.MaxValue milliseconds, or Timeout.InfiniteTimeSpan.");
        }
        if (options.Access is { } access && !Enum.IsDefined(access))
            throw new ArgumentOutOfRangeException(nameof(options), access, "Pkcs11SessionPoolOptions.Access is not a defined SessionAccess value.");
    }

    // The most sessions the token says this pool can have: ulMaxSessionCount, and ulMaxRwSessionCount where every
    // session is to be read/write. A login's default access falls back to read-only past the read/write limit, so only
    // the total applies to it. CK_EFFECTIVELY_INFINITE (0) and CK_UNAVAILABLE_INFORMATION are no limit.
    private static int TokenSessionLimit(TokenInfo token, SessionAccess? access)
    {
        int limit = Limit(token.MaxSessionCount);
        if (access == SessionAccess.ReadWrite)
            limit = Math.Min(limit, Limit(token.MaxRwSessionCount));
        return limit;

        static int Limit(ulong reported)
            => reported == 0 || CK.IsCkInformationUnavailable(reported) || reported > int.MaxValue ? int.MaxValue : (int)reported;
    }

    /// <summary>The slot whose token the pool's sessions are with.</summary>
    public Pkcs11Slot Slot => _slot;

    /// <summary>
    /// The most sessions the pool holds open at once now: <see cref="Pkcs11SessionPoolOptions.MaxSessions"/>, or fewer
    /// where the token allows fewer (see there).
    /// </summary>
    public int MaxSessions
    {
        get
        {
            lock (_lock)
                return _capacity;
        }
    }

    /// <summary>How long a rent without a timeout of its own waits: <see cref="Pkcs11SessionPoolOptions.WaitTimeout"/>.</summary>
    public TimeSpan WaitTimeout { get; }

    /// <summary>
    /// The login the pool's sessions run under now, or <see langword="null"/> for a slot's pool: a view, as
    /// <see cref="Pkcs11Session.LoginInfo"/> is. Another after the pool logs in again.
    /// </summary>
    public Pkcs11LoginInfo? LoginInfo
        => _login is { } login ? new Pkcs11LoginInfo(login.Slot, login.User, login.Username, login.Hold) : null;

    // The prototype every lease of this pool rebinds key from (Pkcs11SessionLease.Bind): made on the first bind, through
    // that bind's lease, with what each rebind would otherwise read again read once, and kept while key lives. Two first
    // binds at once both make one; the one stored first is kept.
    internal Pkcs11Key PrototypeFor(Pkcs11Key key, Pkcs11SessionLease lease)
    {
        if (_prototypes.TryGetValue(key, out Pkcs11Key? known))
            return known;

        Pkcs11Key made = lease.BindPrototype(key);
        try
        {
            made.ReadAheadForViews();
        }
        catch
        {
            made.Dispose();
            throw;
        }

        Pkcs11Key kept = _prototypes.GetValue(key, _ => made);
        if (!ReferenceEquals(kept, made))
            made.Dispose();
        return kept;
    }

    /// <summary>How many sessions are open, idle or leased. A test seam.</summary>
    internal int OpenCount
    {
        get
        {
            lock (_lock)
                return _open;
        }
    }

    /// <summary>How many sessions are idle. A test seam.</summary>
    internal int IdleCount
    {
        get
        {
            lock (_lock)
                return _idle.Count;
        }
    }

    /// <summary>Rents a session, waiting up to <see cref="WaitTimeout"/> for one.</summary>
    /// <returns>The lease; dispose it to hand the session back.</returns>
    /// <exception cref="TimeoutException">Every session was rented for all of <see cref="WaitTimeout"/>.</exception>
    /// <exception cref="ObjectDisposedException">The pool is disposed, or was while the rent waited.</exception>
    /// <exception cref="Pkcs11LoginEndedException">
    /// The pool's login has ended, and it has no <see cref="Pkcs11SessionPoolOptions.LoginCredential"/> to log in again.
    /// </exception>
    /// <exception cref="Pkcs11Exception">
    /// Propagated from <c>C_OpenSession</c> (<c>CKR_SESSION_COUNT</c> when the token allows no session at all), or
    /// from logging in again (<see cref="Pkcs11Slot.ShareOrLogin(LoginCredential, string?)"/>).
    /// </exception>
    public Pkcs11SessionLease Rent() => Rent(WaitTimeout, CancellationToken.None);

    /// <summary>Rents a session, waiting up to <see cref="WaitTimeout"/> for one, or until <paramref name="cancellationToken"/> is canceled.</summary>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The lease; dispose it to hand the session back.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    /// <exception cref="TimeoutException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11LoginEndedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11Exception">As for <see cref="Rent()"/>.</exception>
    public Pkcs11SessionLease Rent(CancellationToken cancellationToken) => Rent(WaitTimeout, cancellationToken);

    /// <summary>
    /// Rents a session, waiting up to <paramref name="timeout"/> for one, or until <paramref name="cancellationToken"/>
    /// is canceled.
    /// </summary>
    /// <param name="timeout">
    /// How long to wait for a session: <see cref="TimeSpan.Zero"/> not at all, <see cref="Timeout.InfiniteTimeSpan"/> with
    /// no bound.
    /// </param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The lease; dispose it to hand the session back.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="timeout"/> is negative, other than <see cref="Timeout.InfiniteTimeSpan"/>, or too long for a wait.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    /// <exception cref="TimeoutException">Every session was rented for all of <paramref name="timeout"/>.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11LoginEndedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11Exception">As for <see cref="Rent()"/>.</exception>
    public Pkcs11SessionLease Rent(TimeSpan timeout, CancellationToken cancellationToken)
    {
        ThrowIfBadTimeout(timeout);
        long started = Stopwatch.GetTimestamp();
        while (true)
        {
            ThrowIfDisposed();
            using (CancellationTokenSource wait = LinkWithDisposal(cancellationToken))
            {
                bool permitted;
                try
                {
                    permitted = _permits.Wait(Remaining(timeout, started), wait.Token);
                }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
                {
                    throw WaitEnded(ex, cancellationToken);
                }
                if (!permitted)
                    throw Exhausted(timeout);
            }
            if (TakeWithPermit() is { } lease)
                return lease;
        }
    }

    /// <summary>
    /// Rents a session, waiting asynchronously up to <see cref="WaitTimeout"/> for one, or until
    /// <paramref name="cancellationToken"/> is canceled. Opening a session, when one is opened, is a call into the module
    /// and runs on the calling thread.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The lease; dispose it to hand the session back.</returns>
    /// <exception cref="OperationCanceledException">As for <see cref="Rent(CancellationToken)"/>.</exception>
    /// <exception cref="TimeoutException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11LoginEndedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11Exception">As for <see cref="Rent()"/>.</exception>
    public ValueTask<Pkcs11SessionLease> RentAsync(CancellationToken cancellationToken)
        => RentAsync(WaitTimeout, cancellationToken);

    /// <summary>
    /// Rents a session, waiting asynchronously up to <see cref="WaitTimeout"/> for one. See
    /// <see cref="RentAsync(CancellationToken)"/>.
    /// </summary>
    /// <returns>The lease; dispose it to hand the session back.</returns>
    /// <exception cref="TimeoutException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11LoginEndedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11Exception">As for <see cref="Rent()"/>.</exception>
    public ValueTask<Pkcs11SessionLease> RentAsync() => RentAsync(WaitTimeout, CancellationToken.None);

    /// <summary>
    /// Rents a session, waiting asynchronously up to <paramref name="timeout"/> for one, or until
    /// <paramref name="cancellationToken"/> is canceled. See <see cref="RentAsync(CancellationToken)"/>.
    /// </summary>
    /// <param name="timeout">As for <see cref="Rent(TimeSpan, CancellationToken)"/>.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The lease; dispose it to hand the session back.</returns>
    /// <exception cref="ArgumentOutOfRangeException">As for <see cref="Rent(TimeSpan, CancellationToken)"/>.</exception>
    /// <exception cref="OperationCanceledException">As for <see cref="Rent(CancellationToken)"/>.</exception>
    /// <exception cref="TimeoutException">As for <see cref="Rent(TimeSpan, CancellationToken)"/>.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11LoginEndedException">As for <see cref="Rent()"/>.</exception>
    /// <exception cref="Pkcs11Exception">As for <see cref="Rent()"/>.</exception>
    public async ValueTask<Pkcs11SessionLease> RentAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        ThrowIfBadTimeout(timeout);
        long started = Stopwatch.GetTimestamp();
        while (true)
        {
            ThrowIfDisposed();
            using (CancellationTokenSource wait = LinkWithDisposal(cancellationToken))
            {
                bool permitted;
                try
                {
                    permitted = await _permits.WaitAsync(Remaining(timeout, started), wait.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
                {
                    throw WaitEnded(ex, cancellationToken);
                }
                if (!permitted)
                    throw Exhausted(timeout);
            }
            if (TakeWithPermit() is { } lease)
                return lease;
        }
    }

    private static void ThrowIfBadTimeout(TimeSpan timeout)
    {
        if (timeout != Timeout.InfiniteTimeSpan && (timeout < TimeSpan.Zero || timeout.TotalMilliseconds > int.MaxValue))
            throw new ArgumentOutOfRangeException(nameof(timeout), timeout, "A wait is zero or more, at most int.MaxValue milliseconds, or Timeout.InfiniteTimeSpan.");
    }

    private static TimeSpan Remaining(TimeSpan timeout, long started)
    {
        if (timeout == Timeout.InfiniteTimeSpan)
            return timeout;
        TimeSpan left = timeout - Stopwatch.GetElapsedTime(started);
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    private CancellationTokenSource LinkWithDisposal(CancellationToken cancellationToken)
    {
        try
        {
            return CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposing.Token);
        }
        catch (ObjectDisposedException)
        {
            throw new ObjectDisposedException(nameof(Pkcs11SessionPool));
        }
    }

    // A wait ended by the caller's token (its OperationCanceledException), or by the pool's disposal.
    private Exception WaitEnded(Exception ex, CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested
            ? new OperationCanceledException(ex.Message, ex, cancellationToken)
            : new ObjectDisposedException(nameof(Pkcs11SessionPool), "The session pool was disposed while the rent waited for a session.");

    private TimeoutException Exhausted(TimeSpan timeout)
        => new($"{RentOperation}: all {MaxSessions} sessions of the pool stayed rented for {timeout}. Return each lease " +
            "once done with it (dispose it), wait longer, or allow the pool more sessions where the token allows them.");

    private void ThrowIfDisposed()
    {
        lock (_lock)
            ObjectDisposedException.ThrowIf(_disposed, this);
    }

    // With a permit held: an idle session, else a new one; the permit stays with the lease. Null when the token
    // allowed no further session while others of the pool are open: the permit is retired, and the caller waits again.
    // Releases the permit when it throws.
    private Pkcs11SessionLease? TakeWithPermit()
    {
        bool handedOut = false;
        bool retired = false;
        try
        {
            lock (_lock)
            {
                if (_excess > 0)
                {
                    _excess--;
                    retired = true;
                    return null;
                }
            }
            long generation = EnsureLogin();
            Pkcs11SessionLease? lease = TakeIdle(generation) ?? Open(generation, out retired);
            handedOut = lease is not null;
            return lease;
        }
        finally
        {
            if (!handedOut && !retired)
                ReleasePermit();
        }
    }

    // An idle session opened under the login of generation, made ready for its next user; the others idle are closed.
    private Pkcs11SessionLease? TakeIdle(long generation)
    {
        List<Pkcs11SessionLease>? stale = null;
        Pkcs11SessionLease? taken = null;
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            while (_idle.TryPop(out Pkcs11SessionLease? idle))
            {
                if (idle.Generation == generation && !idle.RentedSession.IsDisposed && idle.RentedSession.Core.ReasonNotReusable() is null)
                {
                    taken = idle;
                    break;
                }
                (stale ??= []).Add(idle);
                _open--;
            }
        }
        if (stale is not null)
        {
            foreach (Pkcs11SessionLease idle in stale)
                Close(idle.RentedSession, "it was opened under a login that has ended, or is gone");
        }
        return taken is null ? null : Ready(taken.RentedSession, generation);
    }

    // A new session, under the login of generation. Null, with retired set, when the token allows no further session
    // and some of the pool's are open: the pool holds as many as are open now, from then on. This permit is given up
    // at once, and the others beyond that number by the rents that next take them (_excess).
    private Pkcs11SessionLease? Open(long generation, out bool retired)
    {
        retired = false;
        Pkcs11Session session;
        try
        {
            session = OpenSession();
        }
        catch (Pkcs11SessionException ex) when (ex.ReturnValue == CKR.CKR_SESSION_COUNT)
        {
            lock (_lock)
            {
                if (_open == 0 || _disposed)
                    throw;
                // _open leaves out a session another rent is opening right now: the pool then holds one fewer than
                // the token gave, never more.
                _excess += Math.Max(0, _capacity - _open - 1);
                _capacity = _open;
                retired = true;
                int capacity = _capacity;
                Log.Quietly(() => Log.PoolCapacityReduced(_logger, _slot.SlotId.Value, capacity));
            }
            return null;
        }

        bool disposedMeanwhile;
        lock (_lock)
        {
            disposedMeanwhile = _disposed;
            if (!disposedMeanwhile)
                _open++;
        }
        if (disposedMeanwhile)
        {
            session.Dispose();
            throw new ObjectDisposedException(nameof(Pkcs11SessionPool));
        }
        return Ready(session, generation);
    }

    private Pkcs11Session OpenSession()
    {
        Pkcs11Session session = _login is { } login
            ? _access is { } access ? login.OpenSession(access) : login.OpenSession()
            : _slot.OpenSession(_access ?? SessionAccess.ReadOnly);
        return session.MarkPooled();
    }

    // A lease of session for its next user: the pool's context-login source set again, in case the last user changed it.
    private Pkcs11SessionLease Ready(Pkcs11Session session, long generation)
    {
        if (_login is not null)
            session.ContextAuthentication = _contextAuthentication;
        return new Pkcs11SessionLease(this, session, generation);
    }

    // The generation of the login to open sessions under: the pool's, or a new one where it has ended and the pool has a
    // credential. 0 for a slot's pool.
    private long EnsureLogin()
    {
        if (_login is not { } login)
            return 0;
        if (login.IsActive && !_loginDropped)
            return login.Generation;

        lock (_loginLock)
        {
            login = _login!;
            if (login.IsActive && !_loginDropped)
                return login.Generation;
            ThrowIfDisposed();

            if (_credential is null)
            {
                Log.Quietly(() => Log.PoolLoginLost(_logger, _slot.SlotId.Value));
                throw new Pkcs11LoginEndedException(RentOperation,
                    $"{RentOperation}: the session pool's login has ended (logged out, the token reinserted, or the module " +
                    "dropped it), and the pool has no credential to log in again with. Dispose the pool, log in again, and " +
                    "make a new pool; or give the pool a Pkcs11SessionPoolOptions.LoginCredential.");
            }

            Log.Quietly(() => Log.PoolLoggingInAgain(_logger, _slot.SlotId.Value));
            // ShareOrLogin first asks the module whether the login it holds still holds (C_GetSessionInfo on its own
            // session): a login the module dropped is ended there, and made afresh; one still holding is shared.
            Pkcs11Login fresh = _slot.ShareOrLogin(_credential, login.Username);
            if (fresh.Generation == login.Generation && login.IsActive)
            {
                // The token says the login still holds: what reported it gone was about something else (a single
                // operation's context login, say).
                fresh.Dispose();
                _loginDropped = false;
                return login.Generation;
            }

            fresh.ContextAuthentication = _contextAuthentication;
            _login = fresh;
            _loginDropped = false;
            login.Dispose();
            return fresh.Generation;
        }
    }

    // A lease handed back: its session kept for the next rent, or closed. Never throws for the session's state.
    internal void Return(Pkcs11SessionLease lease)
    {
        Pkcs11Session session = lease.RentedSession;
        try
        {
            string? reason = ReasonToClose(lease);
            lock (_lock)
            {
                if (reason is null && _disposed)
                    reason = "the pool is disposed";
                if (reason is null)
                {
                    _idle.Push(lease);
                    return;
                }
                _open--;
            }
            Close(session, reason);
        }
        finally
        {
            ReleasePermit();
        }
    }

    private string? ReasonToClose(Pkcs11SessionLease lease)
    {
        if (lease.DiscardRequested)
            return "its lease asked for it to be closed";
        Pkcs11ErrorTraits traits = lease.ReportedTraits;
        if ((traits & (Pkcs11ErrorTraits.InvalidatesSession | Pkcs11ErrorTraits.TokenGone)) != 0)
            return $"a failure while it was rented says the session is gone ({traits})";

        Pkcs11Session session = lease.RentedSession;
        if (session.IsDisposed)
            return "it was disposed";
        if (session.Core.ReasonNotReusable() is { } notReusable)
            return notReusable;

        if (_login is { } login)
        {
            if (lease.Generation != login.Generation || !login.IsActive)
                return "it was opened under a login that has ended";
            if ((traits & Pkcs11ErrorTraits.InvalidatesLogin) != 0 && !StillLoggedIn(session, login.User))
            {
                _loginDropped = true;
                return "the token no longer has the pool's login";
            }
        }
        return null;
    }

    // Whether the token reports session in the login's state (C_GetSessionInfo), after a failure that said the login may
    // be gone. A probe that fails is no evidence: the session is closed, and the login left as it is.
    private static bool StillLoggedIn(Pkcs11Session session, TokenUser user)
    {
        CKS state;
        try
        {
            state = session.GetSessionInfo().State;
        }
        catch (Exception ex) when (ex is Pkcs11Exception or ObjectDisposedException)
        {
            return true;
        }
        return user == TokenUser.SecurityOfficer
            ? state == CKS.CKS_RW_SO_FUNCTIONS
            : state is CKS.CKS_RO_USER_FUNCTIONS or CKS.CKS_RW_USER_FUNCTIONS;
    }

    private void Close(Pkcs11Session session, string reason)
    {
        Log.Quietly(() => Log.PoolSessionDiscarded(_logger, _slot.SlotId.Value, session.Core.SessionId, reason));
        session.Dispose();
    }

    private void ReleasePermit()
    {
        lock (_lock)
        {
            if (_disposed)
                return;
        }
        try
        {
            _permits.Release();
        }
        catch (ObjectDisposedException)
        {
            // Disposed between the check and the release: nobody waits any more.
        }
    }

    /// <summary>
    /// Closes the idle sessions, fails the rents waiting and every later one with <see cref="ObjectDisposedException"/>,
    /// and releases the pool's share of the login. A lease held now stays usable until it is disposed, which closes its
    /// session. Idempotent.
    /// </summary>
    public void Dispose()
    {
        Pkcs11SessionLease[] idle;
        lock (_lock)
        {
            if (_disposed)
                return;
            _disposed = true;
            idle = [.. _idle];
            _idle.Clear();
            _open -= idle.Length;
        }

        try
        {
            _disposing.Cancel();
        }
        finally
        {
            try
            {
                foreach (Pkcs11SessionLease lease in idle)
                    Close(lease.RentedSession, "the pool is disposed");
            }
            finally
            {
                lock (_loginLock)
                    _login?.Dispose();
                // _permits is not disposed: SemaphoreSlim.Dispose drops its asynchronous waiters without completing
                // them, so a RentAsync canceled by _disposing an instant before would never finish. Without
                // AvailableWaitHandle, which the pool never reads, it holds nothing to release.
                _disposing.Dispose();
            }
        }
    }
}
