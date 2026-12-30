using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails because of the object it names (<see cref="Pkcs11ErrorCategory.Object"/>):
/// CKR_OBJECT_HANDLE_INVALID, CKR_KEY_HANDLE_INVALID, CKR_WRAPPING_KEY_HANDLE_INVALID,
/// CKR_UNWRAPPING_KEY_HANDLE_INVALID, CKR_ATTRIBUTE_SENSITIVE, CKR_ACTION_PROHIBITED and CKR_INFORMATION_SENSITIVE;
/// or, as <see cref="Pkcs11TemplateException"/>, because of its attribute template.
/// </summary>
/// <remarks>
/// Not sealed so that <see cref="Pkcs11TemplateException"/> (a template the module refused),
/// <see cref="Pkcs11AmbiguousObjectException"/> (an object lookup that matched more than one object) and
/// <see cref="Pkcs11ObjectNotFoundException"/> are caught by the same <c>catch</c> as the module's own object errors.
/// </remarks>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public class Pkcs11ObjectException(CKR returnValue, string method, string? message)
    : Pkcs11Exception(returnValue, method, message);
