using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a lookup that must identify exactly one object — such as
/// <see cref="Pkcs11Session.OpenKey(string)"/> — matched more than one.
/// </summary>
/// <remarks>
/// <para>
/// Picking one of several matches would let whoever can create objects on the token decide which
/// key an operation uses, so the lookup refuses instead. Narrow it — with a filter naming a class or
/// type, or by <c>CKA_ID</c> rather than label — or enumerate the candidates with
/// <see cref="Pkcs11Session.FindKeys"/> and choose explicitly.
/// </para>
/// <para>
/// Like <see cref="Pkcs11ObjectNotFoundException"/>, raised by the library itself rather than
/// relayed from the module: every call succeeded, so <see cref="Pkcs11Exception.Origin"/> is
/// <see cref="Pkcs11ErrorOrigin.Library"/>, <see cref="Pkcs11Exception.ReturnValue"/> is <see cref="CKR.CKR_OK"/>,
/// and <see cref="Pkcs11Exception.Method"/> names the search that returned too many objects.
/// </para>
/// </remarks>
public sealed class Pkcs11AmbiguousObjectException : Pkcs11ObjectException
{
    /// <summary>Initializes a new instance for a lookup that matched more than one object.</summary>
    /// <param name="method">Name of the PKCS#11 search that returned more than one object.</param>
    /// <param name="message">Optional explanatory message.</param>
    public Pkcs11AmbiguousObjectException(string method, string? message)
        : base(CKR.CKR_OK, method, message)
        => Origin = Pkcs11ErrorOrigin.Library;
}
