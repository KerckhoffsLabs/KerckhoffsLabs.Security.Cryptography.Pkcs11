using System.Globalization;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Raised when the module answers a call with <c>CKR_OK</c> but breaks the specification's contract for what it
/// returns: it reports a length it cannot have written (more than the buffer it was given, or
/// <c>CK_UNAVAILABLE_INFORMATION</c> as a size to allocate), or an output whose length the mechanism fixes (a
/// ciphertext, signature, MAC, wrapped key, derived or shared secret) comes back longer or shorter.
/// </summary>
/// <remarks>
/// <para>
/// A fault of the module, not of the caller or the token's state, and the exception to attach to a report to the
/// module's vendor: <see cref="Pkcs11Exception.Method"/> names the function, the message gives the lengths, and
/// <see cref="Pkcs11Library.GetInfo"/> gives the module's manufacturer and version. The output is refused rather than
/// truncated, padded or read past, and any part of it already copied to the caller's buffer is cleared. Retrying does
/// not help with the same module.
/// </para>
/// <para>
/// <see cref="Pkcs11Exception.Origin"/> is <see cref="Pkcs11ErrorOrigin.Module"/>, and
/// <see cref="Pkcs11Exception.ReturnValue"/> is what the module returned with the faulty output,
/// <see cref="CKR.CKR_OK"/>; <see cref="Pkcs11Exception.Category"/> is <see cref="Pkcs11ErrorCategory.General"/>.
/// A <c>System.Security.Cryptography.CryptographicException</c>, so it reaches the <c>catch</c> of code written
/// against the BCL shapes, as the runtime's own providers throw for a native length they did not expect.
/// </para>
/// </remarks>
public sealed class Pkcs11ModuleContractException : Pkcs11Exception
{
    /// <summary>Initializes a new instance for an output the module got wrong.</summary>
    /// <param name="method">Name of the PKCS#11 function whose output broke the contract.</param>
    /// <param name="message">Optional explanatory message; must carry no secret.</param>
    public Pkcs11ModuleContractException(string method, string? message)
        : base(CKR.CKR_OK, method, message)
    {
    }

    // The wording of each refusal, one place for every layer: Algorithms, which builds only on the public API, formats
    // these constants itself (Algorithms/ModuleOutput.cs); the compiler copies a constant into its caller.
    internal const string WrongLengthFormat = "{0}: the module returned a {1}-byte {2}; expected {3} bytes. " + Refused;
    internal const string TooLongFormat = "{0}: the module needed more than {2} bytes for the {1}, which has {2}. " + Refused;
    internal const string ExceedsFormat = "{0}: the module returned a {1}-byte {2}; at most {3} bytes are possible. " + Refused;
    internal const string MisreportedFormat = "{0}: the module {1}. " + Refused;

    private const string Refused =
        "The output was refused rather than truncated or padded: this is a fault of the module, to report to its vendor.";

    /// <summary>
    /// The refusal of a fixed-length output of <paramref name="actual"/> bytes where the mechanism gives
    /// <paramref name="expected"/>: "the module returned a 31-byte HMAC; expected 32 bytes".
    /// </summary>
    /// <param name="method">The function that returned the output.</param>
    /// <param name="what">What the output is, such as <c>"HMAC"</c> or <c>"AES-GCM ciphertext"</c>.</param>
    /// <param name="actual">The length the module returned.</param>
    /// <param name="expected">The length the mechanism gives.</param>
    internal static Pkcs11ModuleContractException WrongLength(string method, string what, long actual, long expected)
        => new(method, string.Format(CultureInfo.InvariantCulture, WrongLengthFormat, method, actual, what, expected));

    /// <summary>A misreported length, in the module's own terms (<c>Native.ReportedLength</c>).</summary>
    internal static Pkcs11ModuleContractException Misreported(string method, string what)
        => new(method, string.Format(CultureInfo.InvariantCulture, MisreportedFormat, method, what));
}
