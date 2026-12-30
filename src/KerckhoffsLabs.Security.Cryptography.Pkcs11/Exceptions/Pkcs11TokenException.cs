using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails with a token-, device- or slot-related return value
/// (<see cref="Pkcs11ErrorCategory.Token"/>): CKR_TOKEN_*, CKR_DEVICE_*, CKR_SLOT_ID_INVALID,
/// CKR_FIPS_SELF_TEST_FAILED, CKR_SEED_RANDOM_REQUIRED and CKR_NO_EVENT.
/// </summary>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public sealed class Pkcs11TokenException(CKR returnValue, string method, string? message)
    : Pkcs11Exception(returnValue, method, message);
