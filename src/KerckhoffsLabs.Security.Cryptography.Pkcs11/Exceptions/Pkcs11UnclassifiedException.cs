using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails with a return value whose category has no exception type of its own:
/// <see cref="Pkcs11ErrorCategory.Verification"/>, <see cref="Pkcs11ErrorCategory.OperationState"/>,
/// <see cref="Pkcs11ErrorCategory.NotSupported"/>, <see cref="Pkcs11ErrorCategory.LibraryState"/>,
/// <see cref="Pkcs11ErrorCategory.Cancelled"/>, <see cref="Pkcs11ErrorCategory.General"/>, and
/// <see cref="Pkcs11ErrorCategory.Unclassified"/> (a vendor-defined code, or one newer than this library).
/// </summary>
/// <remarks>
/// Tell these apart by <see cref="Pkcs11Exception.Category"/> rather than by the type: a category may gain a type of
/// its own in a later version, raised in place of this one.
/// </remarks>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public sealed class Pkcs11UnclassifiedException(CKR returnValue, string method, string? message)
    : Pkcs11Exception(returnValue, method, message);
