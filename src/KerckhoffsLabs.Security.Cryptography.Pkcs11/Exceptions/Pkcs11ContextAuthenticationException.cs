using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when an operation with a <c>CKA_ALWAYS_AUTHENTICATE</c> key cannot make its context login
/// (<c>C_Login(CKU_CONTEXT_SPECIFIC)</c>, PKCS#11 v3.2 §5.6 and §4.9 private key objects): the session has no
/// <see cref="ContextAuthentication"/>, its PIN callback returned no PIN or a disposed one, or it is the pinpad on a
/// token without a protected authentication path.
/// </summary>
/// <remarks>
/// <para>
/// A fault of the configuration, not of the token: set <see cref="Pkcs11Session.ContextAuthentication"/>, or
/// <see cref="Pkcs11Login.ContextAuthentication"/> before opening the session, to the source the message names. Refused
/// before the operation starts, so nothing reaches the module: <see cref="Pkcs11Exception.Origin"/> is
/// <see cref="Pkcs11ErrorOrigin.Library"/>, and <see cref="Pkcs11Exception.ReturnValue"/> is the code the module would
/// answer for the unauthenticated operation, <see cref="CKR.CKR_USER_NOT_LOGGED_IN"/>, as for
/// <see cref="Pkcs11LoginEndedException"/>. Unlike that code's, <see cref="Pkcs11Exception.Traits"/> is
/// <see cref="Pkcs11ErrorTraits.CallerError"/> alone: the token login is untouched, and logging in again does not help.
/// </para>
/// <para>
/// A <see cref="Pkcs11AuthenticationException"/>, and so a <c>System.Security.Cryptography.CryptographicException</c>:
/// code written against <c>RSA</c> or <c>ECDsa</c> catches it from an adapter's <c>SignData</c> or <c>Decrypt</c>. The
/// message names the missing configuration, never a PIN.
/// </para>
/// </remarks>
public sealed class Pkcs11ContextAuthenticationException : Pkcs11AuthenticationException
{
    /// <summary>Initializes a new instance for a context login that cannot be made.</summary>
    /// <param name="method">Name of the PKCS#11 function that was not sent, the context login's <c>C_Login</c>.</param>
    /// <param name="message">Optional explanatory message; must carry no secret.</param>
    public Pkcs11ContextAuthenticationException(string method, string? message)
        : base(CKR.CKR_USER_NOT_LOGGED_IN, method, message)
    {
        Origin = Pkcs11ErrorOrigin.Library;
        TraitsOverride = Pkcs11ErrorTraits.CallerError;
    }
}
