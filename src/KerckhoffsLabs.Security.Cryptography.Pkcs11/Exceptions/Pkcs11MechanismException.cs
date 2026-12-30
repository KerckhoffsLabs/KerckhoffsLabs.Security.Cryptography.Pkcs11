using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails because of a mechanism or key-function constraint
/// (<see cref="Pkcs11ErrorCategory.Mechanism"/>): CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID and
/// CKR_KEY_FUNCTION_NOT_PERMITTED.
/// </summary>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public sealed class Pkcs11MechanismException(CKR returnValue, string method, string? message)
    : Pkcs11Exception(returnValue, method, message);
