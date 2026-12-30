using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// A session rented from a <see cref="Pkcs11SessionPool"/>, for one thread's use until the lease is disposed, which
/// hands the session back to the pool.
/// </summary>
/// <remarks>
/// <para>
/// Use the session only through the lease, and only while it is held: once it is disposed, the session may be another
/// thread's. Keys bound with <see cref="Bind"/> are disposed with the lease, so a key used after it is refused with
/// <see cref="ObjectDisposedException"/>; a key or object opened through <see cref="Session"/> is not, so do not keep
/// one past the lease.
/// </para>
/// <para>
/// The pool decides on the return whether to keep the session for the next rent or close it: it closes a session the
/// module reported gone, one with an operation it could not cancel still active on it, one with a policy override
/// (<see cref="Pkcs11Session.UsePolicy"/>) or read-back still open, one disposed through <see cref="Session"/>, one of
/// a login that has ended, and one whose lease reported a failure that says the session is gone
/// (<see cref="ReportFailure"/>). Session objects (<c>CKA_TOKEN</c> false) made through the session die with it, so
/// destroy them, or make token objects, before handing the lease back.
/// </para>
/// <para>
/// Not safe for concurrent use, as the session is not.
/// </para>
/// </remarks>
public sealed class Pkcs11SessionLease : IDisposable
{
    private readonly Pkcs11SessionPool _pool;
    private readonly Pkcs11Session _session;
    private List<Pkcs11Key>? _views;
    private Pkcs11ErrorTraits _reported;
    private bool _discard;
    private int _returned;

    internal Pkcs11SessionLease(Pkcs11SessionPool pool, Pkcs11Session session, long generation)
    {
        _pool = pool;
        _session = session;
        Generation = generation;
    }

    /// <summary>The generation of the login the session was opened under; 0 for a slot's pool.</summary>
    internal long Generation { get; }

    /// <summary>The traits of the failures <see cref="ReportFailure"/> was told of, combined.</summary>
    internal Pkcs11ErrorTraits ReportedTraits => _reported;

    /// <summary>Whether <see cref="Discard"/> was called.</summary>
    internal bool DiscardRequested => _discard;

    /// <summary>The session, unchecked: for the pool, which takes it back.</summary>
    internal Pkcs11Session RentedSession => _session;

    /// <summary>The pool this lease is from.</summary>
    public Pkcs11SessionPool Pool => _pool;

    /// <summary>The rented session, while the lease is held.</summary>
    /// <exception cref="ObjectDisposedException">The lease was disposed: the session is back with the pool.</exception>
    public Pkcs11Session Session
    {
        get
        {
            ThrowIfReturned();
            return _session;
        }
    }

    /// <summary>
    /// <paramref name="key"/>, used through this lease's session: a new <see cref="Pkcs11Key"/> over the same token
    /// objects, which this lease disposes when it is disposed. For a key opened through another session of the same
    /// login (one held by a component, or one opened through an earlier lease), to use it on this thread now.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A PKCS#11 object handle names the same object in every session of the application, so the new key needs no
    /// lookup. A private key found under a login that has since ended is refused when it is used, as
    /// <paramref name="key"/> would be (<see cref="Pkcs11LoginEndedException"/>).
    /// </para>
    /// <para>
    /// A session object (<c>CKA_TOKEN</c> false) dies when the session that made it closes (v3.2 <c>C_CloseSession</c>),
    /// and its handle may then name another object. One made through a session the caller holds is bound, and refused
    /// with <see cref="ObjectDisposedException"/> by a later <see cref="Bind"/> once that session is disposed or lost:
    /// keep it open while the key is used. One made through another pooled session is refused here, as the pool may
    /// close that session at any return. One made through this lease's own session is bound, and lives as long as the
    /// lease.
    /// </para>
    /// <para>
    /// The first bind of a key in a pool reads what each bind would otherwise read again (the key's other half, whether
    /// it needs a context login, whether it is a session object), once, and the pool keeps that for as long as
    /// <paramref name="key"/> lives: later binds of it, on any lease of the pool, make no call to the module.
    /// </para>
    /// </remarks>
    /// <param name="key">The key to use through this lease's session. It is neither changed nor disposed.</param>
    /// <returns>The key, bound to <see cref="Session"/>; disposed with this lease.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="key"/> is on another token, or was opened through another module; or it is a session object
    /// made through another pooled session.
    /// </exception>
    /// <exception cref="ObjectDisposedException">
    /// The lease, or <paramref name="key"/>, is disposed; or <paramref name="key"/> is a session object whose session is
    /// closed.
    /// </exception>
    /// <exception cref="Pkcs11Exception">Propagated from the first bind's reads of the key.</exception>
    public Pkcs11Key Bind(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ThrowIfReturned();
        Pkcs11Key view;
        if (ReferenceEquals(key.Session, _session))
        {
            // A key of this lease's own session, session objects included: they live as long as the lease.
            view = key.RebindTo(_session);
        }
        else
        {
            key.ThrowIfUnusable();
            view = _pool.PrototypeFor(key, this).RebindTo(_session);
        }
        (_views ??= []).Add(view);
        return view;
    }

    // A key over key's objects, bound to this lease's session but not disposed with it: a pool's prototype of key, which
    // outlives the lease it was made in and is only ever rebound, never used. A session object of a pooled session is
    // refused, as the pool may close that session at any return.
    internal Pkcs11Key BindPrototype(Pkcs11Key key)
    {
        Pkcs11Key view = key.RebindTo(_session);

        try
        {
            if (view.IsSessionObject)
            {
                Pkcs11Session origin = key.OriginSession;
                if (origin.IsPooled)
                {
                    throw new ArgumentException(
                        "The key is a session object (CKA_TOKEN false) made through a pooled session, which the pool may " +
                        "close at any return, destroying the object: use a token object (CKA_TOKEN true), a session object " +
                        "made through a session the caller holds open, or, within one lease, one made through the lease's " +
                        "own session.",
                        nameof(key));
                }
                view.TieToOrigin(origin);
            }
        }
        catch
        {
            view.Dispose();
            throw;
        }
        return view;
    }

    /// <summary>
    /// Tells the pool what failed while this lease was held, so that it decides from the failure, as well as from the
    /// session's own state, whether to keep the session: it closes it on <see cref="Pkcs11ErrorTraits.InvalidatesSession"/>
    /// or <see cref="Pkcs11ErrorTraits.TokenGone"/>, and on <see cref="Pkcs11ErrorTraits.InvalidatesLogin"/> asks the
    /// token whether the login still holds, and logs in again or fails every later rent if not (see
    /// <see cref="Pkcs11SessionPoolOptions.LoginCredential"/>). Only a <see cref="Pkcs11Exception"/> carries traits; any
    /// other exception is ignored.
    /// </summary>
    /// <remarks>
    /// Optional: the library already stops using a session the module said is gone, and the pool sees that on the return.
    /// It cannot see a login the module dropped on its own (an idle timeout), whose calls answer
    /// <c>CKR_USER_NOT_LOGGED_IN</c>; report that one. Usable in an exception filter, as it returns
    /// <see langword="false"/>: <c>catch (Pkcs11Exception ex) when (lease.ReportFailure(ex))</c> never catches.
    /// </remarks>
    /// <param name="exception">What was thrown while this lease was held.</param>
    /// <returns><see langword="false"/>, always.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="exception"/> is <see langword="null"/>.</exception>
    public bool ReportFailure(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (exception is Pkcs11Exception pkcs11)
            _reported |= pkcs11.Traits;
        return false;
    }

    /// <summary>
    /// Has the pool close the session when this lease is disposed, rather than keep it: for a session the caller left in
    /// a state of its own the pool cannot see. The next rent opens a new one.
    /// </summary>
    public void Discard() => _discard = true;

    /// <summary>
    /// Hands the session back to the pool, which keeps it for the next rent or closes it (see the remarks on this type),
    /// and disposes the keys bound through <see cref="Bind"/>. Idempotent.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _returned, 1) != 0)
            return;
        if (_views is { } views)
        {
            foreach (Pkcs11Key view in views)
                view.Dispose();
        }
        _pool.Return(this);
    }

    private void ThrowIfReturned() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _returned) != 0, this);
}
