using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

// A key's view over another session of the same token login, for a session pool (Pkcs11SessionPool): the same
// objects, used through a session the pool lent.
public sealed partial class Pkcs11Key
{
    /// <summary>
    /// This key's objects, used through <paramref name="session"/> instead of <see cref="Session"/>: a new key that
    /// carries the same handles, the halves' login stamps, and what was read of the key so far (its size, whether it
    /// needs a context login, its RSA modulus). A PKCS#11 object handle names the same object in every session of the
    /// application (v3.2 section 4.4: session objects too, while the session that made them is open), so only the
    /// session that runs <c>C_*Init</c> and the call that follows changes.
    /// </summary>
    /// <remarks>
    /// A private half stays tied to the login it was found or made under, which the two sessions share: the view is
    /// refused (<see cref="Exceptions.Pkcs11LoginEndedException"/>) once that login ends, as this key is. What the view
    /// reads later (a companion half, the key's size) stays with the view.
    /// </remarks>
    /// <param name="session">A session of the same token login as <see cref="Session"/>.</param>
    /// <exception cref="ObjectDisposedException">This key is disposed or destroyed.</exception>
    /// <exception cref="ArgumentException"><paramref name="session"/> is not on the same token, through the same module.</exception>
    internal Pkcs11Key RebindTo(Pkcs11Session session)
    {
        ArgumentNullException.ThrowIfNull(session);
        ThrowIfUnusable();
        if (!ReferenceEquals(session.Core.LoginRecord, _session.Core.LoginRecord))
        {
            throw new ArgumentException(
                "The key is on another token, or was opened through another module, than the session it is to be used " +
                "through: its object handles mean nothing there.", nameof(session));
        }
        // The session whose close would have destroyed the key's objects, if they are session objects, is gone: only a key
        // known to be token objects is still the key it was. Any other's handle may now name another object.
        Pkcs11Session origin = OriginSession;
        if ((origin.IsDisposed || origin.Core.LostTo != CKR.CKR_OK) && Volatile.Read(ref _isSessionObject) != 0)
        {
            throw new ObjectDisposedException(nameof(Pkcs11Session), Volatile.Read(ref _isSessionObject) == 1
                ? "The key is a session object (CKA_TOKEN false), and the session that made it is closed, which destroyed " +
                    "it: its handle may now name another object. Keep that session open while the key is used."
                : "The session the key was opened through is closed, and the key may have been a session object it " +
                    "destroyed: open the key again.");
        }

        var view = new Pkcs11Key(session, _knownPrivateHandle, _knownPublicHandle, _keyType, Label, _id,
            Volatile.Read(ref _companionPending))
        {
            _privateHalfLogin = Volatile.Read(ref _privateHalfLogin),
            _publicHalfLogin = Volatile.Read(ref _publicHalfLogin),
            _alwaysAuthenticate = Volatile.Read(ref _alwaysAuthenticate),
            _keySizeBits = Volatile.Read(ref _keySizeBits),
            _rsaModulus = Volatile.Read(ref _rsaModulus),
            _montgomeryCurve = Volatile.Read(ref _montgomeryCurve),
            _isSessionObject = Volatile.Read(ref _isSessionObject),
            _sessionObjectOrigin = _sessionObjectOrigin,
        };
        return view;
    }

    // For a view of a session object (CKA_TOKEN false) made through another session: that session, whose close destroys
    // the object. Every later rebind checks it is still open.
    private Pkcs11Session? _sessionObjectOrigin;

    /// <summary>The session whose close destroys this key's objects if they are session objects: the one that made them.</summary>
    internal Pkcs11Session OriginSession => _sessionObjectOrigin ?? _session;

    /// <summary>Ties this view of a session object to <paramref name="origin"/>, the session that made it.</summary>
    internal void TieToOrigin(Pkcs11Session origin) => _sessionObjectOrigin = origin;

    // Whether a half of this key is a session object (CKA_TOKEN false): Unread until IsSessionObject reads it.
    private const int SessionObjectUnread = -1;
    private int _isSessionObject = SessionObjectUnread;

    /// <summary>
    /// Whether a half of this key is a session object (<c>CKA_TOKEN</c> false), which dies with the session that made it
    /// (v3.2 <c>C_CloseSession</c>). <see langword="false"/> where the token does not say. Read once, through this key's
    /// session, and kept.
    /// </summary>
    /// <exception cref="ObjectDisposedException">This key is disposed or destroyed.</exception>
    internal bool IsSessionObject
    {
        get
        {
            int known = Volatile.Read(ref _isSessionObject);
            if (known != SessionObjectUnread)
                return known == 1;
            using var use = Use();
            bool value = IsSessionObjectHalf(_knownPrivateHandle) || IsSessionObjectHalf(_knownPublicHandle);
            Volatile.Write(ref _isSessionObject, value ? 1 : 0);
            return value;
        }
    }

    private bool IsSessionObjectHalf(ObjectHandle handle)
        => !handle.IsInvalid && _session.Core.ReadBool(handle, CKA.CKA_TOKEN, out bool? token) == CKR.CKR_OK && token is false;

    /// <summary>
    /// Reads, through this key's session, what every use of the key would otherwise read again: its missing half, and
    /// whether it needs a context login. A key whose views are made for one operation each (a pool-bound adapter) reads it
    /// once, here, and each view starts from it.
    /// </summary>
    /// <exception cref="ObjectDisposedException">This key is disposed or destroyed.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The login a private half was found under has ended.</exception>
    /// <exception cref="Exceptions.Pkcs11Exception">Propagated from <c>C_FindObjects</c> or <c>C_GetAttributeValue</c>.</exception>
    internal void ReadAheadForViews()
    {
        using var use = Use();
        _ = PrivateHandle;
        _ = PublicHandle;
        _ = NeedsContextLogin;
        _ = IsSessionObject;
    }
}
