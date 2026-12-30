using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when a PKCS#11 call fails because of its attribute template (<see cref="Pkcs11ErrorCategory.Template"/>):
/// <c>CKR_TEMPLATE_INCOMPLETE</c>, <c>CKR_TEMPLATE_INCONSISTENT</c>, <c>CKR_ATTRIBUTE_READ_ONLY</c>,
/// <c>CKR_ATTRIBUTE_TYPE_INVALID</c> and <c>CKR_ATTRIBUTE_VALUE_INVALID</c>.
/// </summary>
/// <remarks>
/// Derives from <see cref="Pkcs11ObjectException"/>, which the attribute codes were raised as before it, so a
/// <c>catch (Pkcs11ObjectException)</c> still catches them. <c>CKR_ATTRIBUTE_SENSITIVE</c> is not a template fault (the
/// object forbids revealing the value) and stays a <see cref="Pkcs11ObjectException"/>.
/// </remarks>
/// <param name="returnValue">The PKCS#11 return value.</param>
/// <param name="method">Name of the failing PKCS#11 method.</param>
/// <param name="message">Optional explanatory message.</param>
public sealed class Pkcs11TemplateException(CKR returnValue, string method, string? message)
    : Pkcs11ObjectException(returnValue, method, message);
