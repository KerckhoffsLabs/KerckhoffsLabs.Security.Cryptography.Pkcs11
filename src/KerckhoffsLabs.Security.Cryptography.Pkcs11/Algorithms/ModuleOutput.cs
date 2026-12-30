using System.Globalization;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The adapters' refusals of an output the module got wrong, as <see cref="Pkcs11ModuleContractException"/>, in the
/// wording the rest of the library uses (the exception's format constants). Built here through its public constructor:
/// <c>Algorithms</c> reaches no non-public member outside its namespace.
/// </summary>
internal static class ModuleOutput
{
    /// <summary>"the module returned a 31-byte HMAC; expected 32 bytes".</summary>
    internal static Pkcs11ModuleContractException WrongLength(string method, string what, long actual, long expected)
        => new(method, string.Format(CultureInfo.InvariantCulture,
            Pkcs11ModuleContractException.WrongLengthFormat, method, actual, what, expected));

    /// <summary>
    /// A fixed-length output the module would not fit into a buffer of exactly its length: "the module needed more
    /// than 32 bytes for the HMAC".
    /// </summary>
    internal static Pkcs11ModuleContractException TooLong(string method, string what, long limit)
        => new(method, string.Format(CultureInfo.InvariantCulture,
            Pkcs11ModuleContractException.TooLongFormat, method, what, limit));

    /// <summary>"the module returned a 40-byte unwrapped key; at most 32 bytes are possible".</summary>
    internal static Pkcs11ModuleContractException Exceeds(string method, string what, long actual, long limit)
        => new(method, string.Format(CultureInfo.InvariantCulture,
            Pkcs11ModuleContractException.ExceedsFormat, method, actual, what, limit));
}
