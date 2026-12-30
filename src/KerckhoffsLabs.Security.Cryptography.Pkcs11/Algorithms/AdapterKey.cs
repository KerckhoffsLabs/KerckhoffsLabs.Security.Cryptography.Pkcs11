namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The key a BCL adapter works with: the caller's own, used through its one session; or the caller's, bound for each
/// operation to a session rented from a <see cref="Pkcs11SessionPool"/>, so that the adapter is safe to share between
/// threads, as the BCL's own key objects are. Either way the adapter uses the caller's key, and refuses to run once it
/// is disposed.
/// </summary>
/// <remarks>
/// Each public operation of a pool-bound adapter rents once, at its start, and does all of its work with the key it is
/// handed (<see cref="Use.Key"/>): a helper that rented again while its caller holds a lease could wait for itself on a
/// pool of one session.
/// </remarks>
internal sealed class AdapterKey
{
    private readonly Pkcs11Key _key;
    private readonly Pkcs11SessionPool? _pool;

    private AdapterKey(Pkcs11Key key, Pkcs11SessionPool? pool)
    {
        _key = key;
        _pool = pool;
    }

    /// <summary>The caller's key, used through its own session.</summary>
    internal static AdapterKey Fixed(Pkcs11Key key) => new(key, pool: null);

    /// <summary>
    /// <paramref name="key"/>, used through <paramref name="pool"/>: binds it once here (<see cref="Pkcs11SessionLease.Bind"/>),
    /// which checks it can be, and has the pool read what every later bind would otherwise read again.
    /// </summary>
    /// <remarks>Only the library's public API, as every adapter: what a caller's own adapter could do too.</remarks>
    /// <exception cref="ArgumentException">
    /// <paramref name="key"/> is on another token than <paramref name="pool"/>'s sessions, or is a session object made
    /// through a pooled session.
    /// </exception>
    internal static AdapterKey Pooled(Pkcs11Key key, Pkcs11SessionPool pool)
    {
        using Pkcs11SessionLease lease = pool.Rent();
        try
        {
            _ = lease.Bind(key);
        }
        catch (Exception ex) when (lease.ReportFailure(ex))
        {
            throw;
        }
        return new AdapterKey(key, pool);
    }

    /// <summary>
    /// The key to run one operation with: the caller's own, or <see cref="_key"/> bound to a session rented from the
    /// pool, which <see cref="Use.Dispose"/> hands back.
    /// </summary>
    /// <exception cref="TimeoutException">Every session of the pool stayed rented for its wait timeout.</exception>
    internal Use Rent()
    {
        if (_pool is null)
            return new Use(_key, lease: null);

        Pkcs11SessionLease lease = _pool.Rent();
        try
        {
            return new Use(lease.Bind(_key), lease);
        }
        catch (Exception ex) when (lease.ReportFailure(ex))
        {
            throw;
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    /// <summary>One operation's key, and the lease it runs under, if any.</summary>
    internal readonly struct Use : IDisposable
    {
        private readonly Pkcs11SessionLease? _lease;

        internal Use(Pkcs11Key key, Pkcs11SessionLease? lease)
        {
            Key = key;
            _lease = lease;
        }

        /// <summary>The key to run the operation with.</summary>
        public Pkcs11Key Key { get; }

        /// <summary>
        /// Reports <paramref name="exception"/> to the lease (<see cref="Pkcs11SessionLease.ReportFailure"/>), for its
        /// pool to decide whether to keep the session. Returns <see langword="false"/>, for an exception filter that
        /// never catches.
        /// </summary>
        public bool Observe(Exception exception) => _lease?.ReportFailure(exception) ?? false;

        /// <summary>Hands the session back to the pool, if the key was rented; disposes the view with it.</summary>
        public void Dispose() => _lease?.Dispose();
    }
}
