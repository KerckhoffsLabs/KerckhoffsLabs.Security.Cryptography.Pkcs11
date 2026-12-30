using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Base type for exceptions raised in response to a non-CKR_OK return value from a
/// PKCS#11 native call.
/// </summary>
/// <remarks>
/// Carries the PKCS#11 method name that failed and the underlying CKR. Every CKR PKCS#11 v3.2 defines has a
/// <see cref="Category"/> and <see cref="Traits"/>; typed subclasses (<see cref="Pkcs11AuthenticationException"/>,
/// <see cref="Pkcs11SessionException"/>, <see cref="Pkcs11KeyException"/>, <see cref="Pkcs11TemplateException"/>, etc.)
/// stand for the categories callers most often catch, and <see cref="Pkcs11UnclassifiedException"/> carries the rest,
/// told apart by <see cref="Category"/>.
///
/// Derives from <see cref="CryptographicException"/> because the BCL-shaped façades
/// (<c>RSAPkcs11</c>, <c>ECDsaPkcs11</c>, <c>MLDsaPkcs11</c>, <c>HMACPkcs11</c>) are documented as
/// drop-in substitutes for their BCL base types, and code written against those bases — including
/// generic wrappers that have never heard of PKCS#11 — funnels failures through
/// <c>catch (CryptographicException)</c>. An exception escaping <c>rsa.SignData(...)</c> that sat
/// outside that hierarchy would bypass the caller's error handling entirely.
/// Catching <see cref="Pkcs11Exception"/> remains available for callers that want the CKR.
///
/// The library raises these from its PKCS#11 call sites; the CKR-to-subclass routing is not part
/// of the public surface, so which subclass a code maps to can be refined without a breaking change
/// to any caller other than a <see langword="catch"/>. Code that must branch on a cause it can name tests
/// <see cref="Category"/>, <see cref="Traits"/> or <see cref="ReturnValue"/>, which do not move.
/// </remarks>
public abstract class Pkcs11Exception : CryptographicException
{
    /// <summary>Initializes a new instance carrying the CKR and method name.</summary>
    /// <param name="returnValue">The PKCS#11 return value.</param>
    /// <param name="method">Name of the failing PKCS#11 method.</param>
    /// <param name="message">Optional explanatory message.</param>
    protected Pkcs11Exception(CKR returnValue, string method, string? message)
        : this(returnValue, method, message, innerException: null)
    {
    }

    // For a refusal the library makes in place of an answer the module gave: that answer's exception is the inner one.
    private protected Pkcs11Exception(CKR returnValue, string method, string? message, Exception? innerException)
        : base(BuildMessage(method, returnValue, message), innerException)
    {
        ReturnValue = returnValue;
        Method = method;
    }

    /// <summary>
    /// The PKCS#11 return value: the code the module returned when <see cref="Origin"/> is
    /// <see cref="Pkcs11ErrorOrigin.Module"/>; for <see cref="Pkcs11ErrorOrigin.Library"/>, the code the module would
    /// have returned, or <see cref="CKR.CKR_OK"/> for a lookup in which every call succeeded.
    /// </summary>
    /// <remarks>See <see cref="Pkcs11ErrorOrigin"/> for how each library-raised type sets it.</remarks>
    public CKR ReturnValue { get; }

    /// <summary>
    /// Whether the module failed the call (<see cref="Pkcs11ErrorOrigin.Module"/>), or the library refused it or judged
    /// its outcome itself (<see cref="Pkcs11ErrorOrigin.Library"/>), which says how to read <see cref="ReturnValue"/>.
    /// </summary>
    public Pkcs11ErrorOrigin Origin { get; internal init; }

    /// <summary>Name of the PKCS#11 method whose return value triggered this exception.</summary>
    public string Method { get; }

    /// <summary>
    /// What <see cref="ReturnValue"/> is about, by the specification's meaning of the code;
    /// <see cref="Pkcs11ErrorCategory.Unclassified"/> for a vendor-defined code or one newer than this library.
    /// </summary>
    /// <remarks>
    /// For an exception the library raises without a module's code (<see cref="ReturnValue"/> is
    /// <see cref="CKR.CKR_OK"/>, as for <see cref="Pkcs11ObjectNotFoundException"/>), the category of its type.
    /// </remarks>
    public Pkcs11ErrorCategory Category
        => ReturnValue == CKR.CKR_OK ? ExceptionMapper.CategoryOf(this) : ExceptionMapper.Classify(ReturnValue).Category;

    /// <summary>
    /// What <see cref="ReturnValue"/> implies for retrying, and for the session and login it was returned on;
    /// <see cref="Pkcs11ErrorTraits.None"/> for a code this library does not know.
    /// </summary>
    /// <remarks>
    /// Hints, not guarantees: see <see cref="Pkcs11ErrorTraits"/>. No authentication code is
    /// <see cref="Pkcs11ErrorTraits.Transient"/>: never retry a login on a trait.
    /// </remarks>
    public Pkcs11ErrorTraits Traits => TraitsOverride ?? ExceptionMapper.Classify(ReturnValue).Traits;

    // For a library-raised type whose ReturnValue's traits do not describe it: a context login with no PIN source is
    // answered CKR_USER_NOT_LOGGED_IN, whose InvalidatesLogin would send a caller to log in again for a fault of its
    // configuration.
    private protected Pkcs11ErrorTraits? TraitsOverride { get; init; }

    // The runtime's convention for a native failure (CryptoThrowHelper, the OpenSSL error string): a message that says
    // what failed. Here: the method, the code, and what its name does not say. Never a secret: the table's descriptions
    // name none, and a caller's message is checked by its call site.
    private static string BuildMessage(string method, CKR returnValue, string? message)
    {
        ArgumentNullException.ThrowIfNull(method);
        if (message is not null)
            return message;
        string description = ExceptionMapper.Classify(returnValue).Description;
        return description.Length == 0
            ? $"PKCS#11 method {method} returned {FormatReturnValue(returnValue)}."
            : $"PKCS#11 method {method} returned {FormatReturnValue(returnValue)}: {description}.";
    }

    // Vendor-defined and not-yet-known codes have no enum name; render them as hex (the form
    // vendor documentation uses) instead of Enum.ToString's bare decimal.
    private static string FormatReturnValue(CKR returnValue) => returnValue switch
    {
        _ when Enum.IsDefined(returnValue) => returnValue.ToString(),
        >= CKR.CKR_VENDOR_DEFINED => $"vendor-defined CKR 0x{(ulong)returnValue:X8}",
        _ => $"unrecognized CKR 0x{(ulong)returnValue:X8}",
    };

    /// <summary>
    /// Throws the appropriate typed <see cref="Pkcs11Exception"/> subclass when
    /// <paramref name="returnValue"/> is anything other than <see cref="CKR.CKR_OK"/>.
    /// Returns immediately on success.
    /// </summary>
    /// <param name="returnValue">The PKCS#11 return value to inspect.</param>
    /// <param name="method">Name of the PKCS#11 method that produced the value.</param>
    /// <remarks>The normal guard-clause path at a PKCS#11 call site.</remarks>
    internal static void ThrowIfError(CKR returnValue, string method)
    {
        if (returnValue != CKR.CKR_OK) Throw(returnValue, method);
    }

    /// <summary>
    /// Unconditionally throws the typed <see cref="Pkcs11Exception"/> subclass that
    /// categorizes <paramref name="returnValue"/>. Use this when there is no need to
    /// satisfy definite-assignment analysis for an <see langword="out"/> parameter on the
    /// non-throwing branches of the surrounding control flow. When such analysis is
    /// required (e.g., the fall-through branch of a tri-state if/else-if/else),
    /// prefer <c>throw <see cref="Create(CKR, string)"/></c> — the C# compiler honors
    /// only literal <see langword="throw"/> expressions for CS0177, not <c>[DoesNotReturn]</c>.
    /// </summary>
    /// <param name="returnValue">The PKCS#11 return value to dispatch.</param>
    /// <param name="method">Name of the PKCS#11 method that produced the value.</param>
    [DoesNotReturn]
    internal static void Throw(CKR returnValue, string method)
        => throw ExceptionMapper.Map(returnValue, method);

    /// <summary>
    /// Builds (but does not throw) the typed <see cref="Pkcs11Exception"/> subclass that
    /// categorizes <paramref name="returnValue"/>. Use as the operand of a literal
    /// <see langword="throw"/> expression at call sites where definite-assignment analysis requires
    /// it — e.g., <c>throw Pkcs11Exception.Create(rv, "C_Verify");</c> in the
    /// fall-through branch of a tri-state if/else-if/else pattern.
    /// </summary>
    /// <param name="returnValue">The PKCS#11 return value to dispatch.</param>
    /// <param name="method">Name of the PKCS#11 method that produced the value.</param>
    /// <returns>The typed exception to throw.</returns>
    internal static Pkcs11Exception Create(CKR returnValue, string method)
        => ExceptionMapper.Map(returnValue, method);

    /// <summary>
    /// Builds the typed <see cref="Pkcs11Exception"/> subclass for the module's <paramref name="returnValue"/> with a
    /// message of the caller's, which explains the module's answer. For a failure the library finds itself, use
    /// <see cref="FromLibrary"/>.
    /// </summary>
    /// <param name="returnValue">The PKCS#11 return value the module returned.</param>
    /// <param name="method">Name of the PKCS#11 method that returned it.</param>
    /// <param name="message">The message; must carry no secret.</param>
    /// <returns>The typed exception to throw.</returns>
    internal static Pkcs11Exception Create(CKR returnValue, string method, string message)
        => ExceptionMapper.Map(returnValue, method, message);

    /// <summary>
    /// Builds the typed <see cref="Pkcs11Exception"/> subclass for a failure the library finds itself, with
    /// <see cref="Origin"/> <see cref="Pkcs11ErrorOrigin.Library"/>: a call it refuses before the module, with
    /// <paramref name="returnValue"/> the code the module would have answered; or an outcome it judges from the
    /// module's answers (an attribute reported unreadable, a value no key can have), with the code that names it.
    /// </summary>
    /// <param name="returnValue">The PKCS#11 return value that names the failure.</param>
    /// <param name="method">Name of the PKCS#11 method refused, or the operation and what was found.</param>
    /// <param name="message">The message, or <see langword="null"/> for the default; must carry no secret.</param>
    /// <returns>The typed exception to throw.</returns>
    internal static Pkcs11Exception FromLibrary(CKR returnValue, string method, string? message = null)
        => ExceptionMapper.Map(returnValue, method, message, Pkcs11ErrorOrigin.Library);
}
