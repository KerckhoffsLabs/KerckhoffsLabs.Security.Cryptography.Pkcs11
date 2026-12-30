using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails because of an invalid argument, input or buffer
/// (<see cref="Pkcs11ErrorCategory.Argument"/>): CKR_ARGUMENTS_BAD, CKR_DATA_INVALID, CKR_DATA_LEN_RANGE,
/// CKR_ENCRYPTED_DATA_LEN_RANGE and CKR_BUFFER_TOO_SMALL.
/// </summary>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public sealed class Pkcs11ArgumentException(CKR returnValue, string method, string? message)
    : Pkcs11Exception(returnValue, method, message);
