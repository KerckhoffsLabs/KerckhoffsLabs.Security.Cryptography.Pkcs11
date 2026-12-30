namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// How a <see cref="Pkcs11SessionPool"/> is sized, how long a rent waits, which sessions it opens, and how it logs in
/// again: for <see cref="Pkcs11Login.CreateSessionPool(Pkcs11SessionPoolOptions?)"/> and
/// <see cref="Pkcs11Slot.CreateSessionPool(Pkcs11SessionPoolOptions?)"/>.
/// </summary>
public sealed class Pkcs11SessionPoolOptions
{
    /// <summary>
    /// The most sessions the pool keeps open at once, and so the most threads that use the token through it at once;
    /// at least 1. <see cref="Environment.ProcessorCount"/> by default.
    /// </summary>
    /// <remarks>
    /// The pool holds fewer where the token says it allows fewer (<see cref="TokenInfo.MaxSessionCount"/>, and
    /// <see cref="TokenInfo.MaxRwSessionCount"/> for read/write sessions asked for by <see cref="Access"/>), and fewer
    /// again, from then on, when <c>C_OpenSession</c> answers <c>CKR_SESSION_COUNT</c> while some of its sessions are
    /// open: the token's limits are optional, are shared with every other application and component of this one, and
    /// are not always right. <see cref="Pkcs11SessionPool.MaxSessions"/> reads what it holds now.
    /// </remarks>
    public int MaxSessions { get; init; } = Environment.ProcessorCount;

    /// <summary>
    /// How long <see cref="Pkcs11SessionPool.Rent()"/> and <see cref="Pkcs11SessionPool.RentAsync(CancellationToken)"/>
    /// wait for a session when all of them are rented, before they throw <see cref="TimeoutException"/>: 30 seconds by
    /// default. <see cref="TimeSpan.Zero"/> does not wait; <see cref="Timeout.InfiniteTimeSpan"/> waits until a session
    /// is returned, the wait is canceled or the pool is disposed.
    /// </summary>
    public TimeSpan WaitTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The access the pool's sessions have, or <see langword="null"/> (the default): for a login's pool, read/write where
    /// the token allows it, as <see cref="Pkcs11Login.OpenSession()"/>; for a slot's pool, read-only.
    /// </summary>
    /// <remarks>
    /// Every session of the pool has the access named, or the pool opens none: see
    /// <see cref="Pkcs11Login.OpenSession(SessionAccess)"/> and <see cref="Pkcs11Slot.OpenSession(SessionAccess)"/>.
    /// </remarks>
    public SessionAccess? Access { get; init; }

    /// <summary>
    /// How a login's pool logs the normal user in again once its login has ended (the module dropped it, the token was
    /// reinserted, an HSM failed over), through <see cref="Pkcs11Slot.ShareOrLogin(LoginCredential, string?)"/>; or
    /// <see langword="null"/> (the default) for a pool that does not, whose every rent then fails with
    /// <see cref="Exceptions.Pkcs11LoginEndedException"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Prefer <see cref="LoginCredential.FromPinSource(Func{SecurePin})"/>, which reads the PIN from a secret store only
    /// when the pool logs in again: a <see cref="SecurePin"/> credential must stay undisposed for as long as the pool
    /// lives. A login the token refuses is thrown from the rent that tried it. A PIN the token refused is not sent again
    /// (see <see cref="Pkcs11Slot.ForgetRefusedPins"/>), so a later rent with the same PIN fails the same way without
    /// reaching the token, and never counts toward its PIN lockout.
    /// </para>
    /// <para>
    /// For a normal user's login only; refused for a Security Officer's login and for a slot's pool. A private key found
    /// under the ended login stays refused under the new one (PKCS#11 v3.2 <c>C_Logout</c> invalidates its handle for
    /// good): open it again through a rented session.
    /// </para>
    /// </remarks>
    public LoginCredential? LoginCredential { get; init; }
}
