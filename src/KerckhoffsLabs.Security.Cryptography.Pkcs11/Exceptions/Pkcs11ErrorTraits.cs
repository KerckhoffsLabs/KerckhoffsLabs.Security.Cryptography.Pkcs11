namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// What a PKCS#11 return value implies for the caller's next step: whether retrying can help, and whether the session
/// or the login is still usable. Read it from <see cref="Pkcs11Exception.Traits"/>.
/// </summary>
/// <remarks>
/// <para>
/// Traits are hints from the specification's meaning of the code, not guarantees. A module may answer
/// <c>CKR_GENERAL_ERROR</c> for a lost session, which then carries no trait; and a code may carry a trait in a case the
/// module did not mean. Code that pools or retries should treat a trait as the reason to act, and the absence of one as
/// "not known", not as "safe".
/// </para>
/// <para>
/// No authentication code carries <see cref="Transient"/>. A <c>C_Login</c> retried unchanged sends the same PIN
/// again, and each refusal counts toward the token's lockout: never retry a login on a trait.
/// </para>
/// </remarks>
[Flags]
public enum Pkcs11ErrorTraits
{
    /// <summary>No trait: the code says nothing about retrying or about the session.</summary>
    None = 0,

    /// <summary>
    /// The same call, unchanged, may succeed later: the module or token was short of a resource (memory, sessions) or
    /// had not finished. Retry after a delay, with a bound on the number of attempts.
    /// </summary>
    Transient = 1,

    /// <summary>
    /// The session is gone: the module closed it, does not know its handle, or lost the token or its own
    /// initialization. Every later call on it fails; open a new session. A session pool discards it rather than
    /// returning it to the pool. The library already refuses every later call on such a session.
    /// </summary>
    InvalidatesSession = 2,

    /// <summary>
    /// The application is no longer logged in to the token: the module says so, or lost the token or its own
    /// initialization, which ends every login. Log in again, then open sessions and keys again.
    /// </summary>
    InvalidatesLogin = 4,

    /// <summary>
    /// The token is no longer reachable: removed, or the device holding it is gone. On a network HSM this can pass,
    /// but the sessions and login on it do not come back. Implies <see cref="InvalidatesSession"/> and
    /// <see cref="InvalidatesLogin"/>.
    /// </summary>
    TokenGone = 8,

    /// <summary>
    /// The call as made is what the module refused: an argument, input length, template, mechanism parameter, key
    /// choice or PIN that it refuses every time. Fix the call; retrying it unchanged cannot succeed. Without this
    /// trait the cause is the token's state, the input data's content, or not known.
    /// </summary>
    CallerError = 16,
}
