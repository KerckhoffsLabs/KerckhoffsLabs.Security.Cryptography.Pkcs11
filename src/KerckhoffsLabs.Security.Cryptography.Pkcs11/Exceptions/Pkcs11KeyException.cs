using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails because of the key it was given, or the key to wrap or unwrap
/// (<see cref="Pkcs11ErrorCategory.Key"/>): <c>CKR_KEY_TYPE_INCONSISTENT</c> and <c>CKR_KEY_SIZE_RANGE</c> (the wrong
/// key for the mechanism), <c>CKR_KEY_UNEXTRACTABLE</c> and <c>CKR_KEY_NOT_WRAPPABLE</c>, <c>CKR_WRAPPED_KEY_*</c>,
/// <c>CKR_WRAPPING_KEY_*</c> and <c>CKR_UNWRAPPING_KEY_*</c> for its size or type, <c>CKR_KEY_EXHAUSTED</c>, and
/// related values.
/// </summary>
/// <remarks>
/// A key handle that names no key is a <see cref="Pkcs11ObjectException"/> (<c>CKR_KEY_HANDLE_INVALID</c> and its
/// wrapping and unwrapping forms), as it is the same fault as <c>CKR_OBJECT_HANDLE_INVALID</c>; and a key whose
/// attributes do not allow the use is a <see cref="Pkcs11MechanismException"/> (<c>CKR_KEY_FUNCTION_NOT_PERMITTED</c>).
/// </remarks>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public sealed class Pkcs11KeyException(CKR returnValue, string method, string? message)
    : Pkcs11Exception(returnValue, method, message);
