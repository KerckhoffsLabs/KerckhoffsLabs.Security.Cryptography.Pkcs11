using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a lookup that must identify exactly one object — such as
/// <see cref="Pkcs11Session.OpenKey(string)"/> — matched none.
/// </summary>
/// <remarks>
/// Like <see cref="Pkcs11AmbiguousObjectException"/>, raised by the library rather than relayed from the
/// module: every call succeeded, so <see cref="Pkcs11Exception.Origin"/> is <see cref="Pkcs11ErrorOrigin.Library"/>,
/// <see cref="Pkcs11Exception.ReturnValue"/> is <see cref="CKR.CKR_OK"/> (no module failed anything), and
/// <see cref="Pkcs11Exception.Method"/> names the search that returned nothing. Both derive from
/// <see cref="Pkcs11ObjectException"/>, so one <c>catch</c> covers both lookup outcomes. The
/// <c>TryOpen…</c> methods report this case as <see langword="false"/> instead.
/// </remarks>
public sealed class Pkcs11ObjectNotFoundException : Pkcs11ObjectException
{
    /// <summary>Initializes a new instance for a lookup that matched no object.</summary>
    /// <param name="method">Name of the PKCS#11 search that returned no object.</param>
    /// <param name="message">Optional explanatory message.</param>
    public Pkcs11ObjectNotFoundException(string method, string? message)
        : base(CKR.CKR_OK, method, message)
        => Origin = Pkcs11ErrorOrigin.Library;
}
