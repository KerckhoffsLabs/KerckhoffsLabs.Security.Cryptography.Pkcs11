using System.Globalization;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when the module cannot do what was asked (<see cref="Pkcs11ErrorCategory.NotSupported"/>): the function is
/// missing from the interface the library was bound through, or the module answered <c>CKR_FUNCTION_NOT_SUPPORTED</c>,
/// <c>CKR_CURVE_NOT_SUPPORTED</c>, <c>CKR_PARAMETER_SET_NOT_SUPPORTED</c> or another code of that category.
/// </summary>
/// <remarks>
/// <para>
/// Two origins, one type, so a single <see langword="catch"/> means "this module cannot do that":
/// </para>
/// <list type="bullet">
/// <item><description>
/// <see cref="Pkcs11Exception.Origin"/> <see cref="Pkcs11ErrorOrigin.Library"/>: the function's group is not in
/// <see cref="Pkcs11Library.ApiSet"/>, so the call was refused before the module, and nothing was sent.
/// <see cref="RequiredApi"/> names the group; <see cref="Pkcs11Exception.ReturnValue"/> is
/// <see cref="CKR.CKR_FUNCTION_NOT_SUPPORTED"/>, what the module would have had to answer. Test
/// <see cref="Pkcs11Library.ApiSet"/> first to avoid the exception.
/// </description></item>
/// <item><description>
/// <see cref="Pkcs11ErrorOrigin.Module"/>: the module was called and refused. <see cref="RequiredApi"/> is
/// <see langword="null"/>. A function can be in the table and still not be implemented, or be implemented for some
/// mechanisms, curves or parameter sets only.
/// </description></item>
/// </list>
/// <para>
/// A mechanism the token does not support at all (<c>CKR_MECHANISM_INVALID</c>) is a
/// <see cref="Pkcs11MechanismException"/>, not this type: that code is also the answer to a mechanism used with the
/// wrong function, which is the caller's error.
/// </para>
/// <para>
/// A <c>System.Security.Cryptography.CryptographicException</c>, not a <see cref="PlatformNotSupportedException"/>,
/// so that code written against the BCL shapes catches it as it catches the runtime's own provider failures.
/// </para>
/// </remarks>
public sealed class Pkcs11NotSupportedException : Pkcs11Exception
{
    /// <summary>Initializes a new instance for a module's answer of the not-supported category.</summary>
    /// <param name="returnValue">The PKCS#11 return value.</param>
    /// <param name="method">Name of the failing PKCS#11 method.</param>
    /// <param name="message">Optional explanatory message.</param>
    public Pkcs11NotSupportedException(CKR returnValue, string method, string? message)
        : base(returnValue, method, message)
    {
    }

    /// <summary>
    /// The function group the call needed and the bound interface lacks, when the library refused the call itself
    /// (<see cref="Pkcs11Exception.Origin"/> is <see cref="Pkcs11ErrorOrigin.Library"/>); <see langword="null"/> when
    /// the module refused it.
    /// </summary>
    public Pkcs11ApiSet? RequiredApi { get; private init; }

    /// <summary>
    /// The refusal of <paramref name="method"/> before the module: its group, <paramref name="required"/>, is not in
    /// the table the module was bound through as <paramref name="interfaceVersion"/>.
    /// </summary>
    internal static Pkcs11NotSupportedException MissingApi(Pkcs11ApiSet required, string method, Version interfaceVersion)
        => new(CKR.CKR_FUNCTION_NOT_SUPPORTED, method, string.Format(CultureInfo.InvariantCulture,
            "{0} was not sent: it needs {1}, which the PKCS#11 v{2} interface the module was bound through does not have " +
            "(see Pkcs11Library.InterfaceVersion and Pkcs11Library.ApiSet).", method, required, interfaceVersion))
        {
            Origin = Pkcs11ErrorOrigin.Library,
            RequiredApi = required,
        };
}
