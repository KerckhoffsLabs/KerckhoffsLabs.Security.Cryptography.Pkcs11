using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using Category = KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions.Pkcs11ErrorCategory;
using Traits = KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions.Pkcs11ErrorTraits;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

/// <summary>What the library knows of a return value: its category, its traits, and what it means.</summary>
/// <param name="Category">The part of the call, the token or the library that the code blames.</param>
/// <param name="Traits">What the code implies for retrying and for the session and login.</param>
/// <param name="Description">
/// What the code's name does not already say (a likely cause, or what to do), as the end of a sentence that names the
/// code: lower case, no final period, never naming a secret. Empty where the name says it all.
/// </param>
internal readonly record struct CkrInfo(Category Category, Traits Traits, string Description);

/// <summary>
/// The one place a return value is classified: <see cref="Table"/> gives every <see cref="CKR"/> member other than
/// <see cref="CKR.CKR_OK"/> and the <see cref="CKR.CKR_VENDOR_DEFINED"/> range marker its category, traits and
/// description, and <see cref="Map(CKR, string, string?, Pkcs11ErrorOrigin)"/> raises the exception type of its category. Called from
/// <see cref="Pkcs11Exception.ThrowIfError(CKR, string)"/>.
/// </summary>
/// <remarks>
/// A code not in the table, vendor-defined (at or above <c>CKR_VENDOR_DEFINED</c>) or newer than the <see cref="CKR"/>
/// enum, which <c>ToCKR()</c> passes through unvalidated, is <see cref="Category.Unclassified"/> with no trait and maps
/// to <see cref="Pkcs11UnclassifiedException"/>; its raw code stays in <see cref="Pkcs11Exception.ReturnValue"/>.
/// The library's own filters read the same table (<see cref="Pkcs11SessionCore.IsSessionLoss"/> is
/// <see cref="Traits.InvalidatesSession"/>), so a code's meaning lives in one place. A unit test fails for a
/// <see cref="CKR"/> member with no entry.
/// </remarks>
internal static class ExceptionMapper
{
    /// <summary>The classification of a code not in <see cref="Table"/>.</summary>
    internal static readonly CkrInfo Unknown = new(Category.Unclassified, Traits.None, "");

    // Which sessions and logins a code ends: the sessions the library stops using (Pkcs11SessionCore.ObserveSessionLoss),
    // and the login the library ends when its anchor session is lost (TokenLoginRecord.AnchorLost).
    private const Traits Gone = Traits.TokenGone | Traits.InvalidatesSession | Traits.InvalidatesLogin;

    /// <summary>Every defined return value but <c>CKR_OK</c> and <c>CKR_VENDOR_DEFINED</c>, classified.</summary>
    /// <remarks>Meanings follow PKCS#11 v3.2 §5.1 (return values) and the functions' own sections.</remarks>
    internal static ReadOnlyTable<CKR, CkrInfo> Table { get; } = new(
    [
        // General: the module failed and gives no narrower reason.
        E(CKR.CKR_GENERAL_ERROR, Category.General, Traits.None,
            "the module gave no reason; its own log may say more"),
        E(CKR.CKR_FUNCTION_FAILED, Category.General, Traits.None,
            "the module gave no narrower reason"),
        E(CKR.CKR_HOST_MEMORY, Category.General, Traits.Transient),
        E(CKR.CKR_EXCEEDED_MAX_ITERATIONS, Category.General, Traits.Transient,
            "a key pair or domain parameter generation gave up; retrying may succeed"),

        // Authentication. None is Transient: a login retried unchanged sends the same PIN, and each refusal counts
        // toward the token's lockout.
        E(CKR.CKR_PIN_INCORRECT, Category.Authentication, Traits.CallerError,
            "each refusal may count toward locking the PIN"),
        E(CKR.CKR_PIN_INVALID, Category.Authentication, Traits.CallerError,
            "the new PIN has characters the token does not accept"),
        E(CKR.CKR_PIN_LEN_RANGE, Category.Authentication, Traits.CallerError),
        E(CKR.CKR_PIN_EXPIRED, Category.Authentication, Traits.None,
            "change it with C_SetPIN first"),
        E(CKR.CKR_PIN_LOCKED, Category.Authentication, Traits.None,
            "too many refusals; the security officer must reset it"),
        E(CKR.CKR_PIN_TOO_WEAK, Category.Authentication, Traits.CallerError),
        E(CKR.CKR_USER_ALREADY_LOGGED_IN, Category.Authentication, Traits.None),
        E(CKR.CKR_USER_NOT_LOGGED_IN, Category.Authentication, Traits.InvalidatesLogin,
            "the call needs a login"),
        E(CKR.CKR_USER_PIN_NOT_INITIALIZED, Category.Authentication, Traits.None,
            "the security officer must set it with C_InitPIN"),
        E(CKR.CKR_USER_TYPE_INVALID, Category.Authentication, Traits.CallerError),
        E(CKR.CKR_USER_ANOTHER_ALREADY_LOGGED_IN, Category.Authentication, Traits.None,
            "log out first"),
        E(CKR.CKR_USER_TOO_MANY_TYPES, Category.Authentication, Traits.None),
        E(CKR.CKR_NEW_PIN_MODE, Category.Authentication, Traits.None,
            "the OTP token requires a new PIN to be set"),
        E(CKR.CKR_NEXT_OTP, Category.Authentication, Traits.None,
            "the token requires the next one-time password as well"),

        // Session.
        E(CKR.CKR_SESSION_CLOSED, Category.Session, Traits.InvalidatesSession),
        E(CKR.CKR_SESSION_COUNT, Category.Session, Traits.Transient,
            "the token allows this application no further session; close one"),
        E(CKR.CKR_SESSION_HANDLE_INVALID, Category.Session, Traits.InvalidatesSession,
            "the module closed the session"),
        E(CKR.CKR_SESSION_PARALLEL_NOT_SUPPORTED, Category.Session, Traits.CallerError,
            "open serial sessions (CKF_SERIAL_SESSION)"),
        E(CKR.CKR_SESSION_READ_ONLY, Category.Session, Traits.None,
            "changing token objects needs a read/write session"),
        E(CKR.CKR_SESSION_EXISTS, Category.Session, Traits.None,
            "the call (such as C_InitToken) needs every session closed"),
        E(CKR.CKR_SESSION_READ_ONLY_EXISTS, Category.Session, Traits.None,
            "the security officer cannot log in while one is open"),
        E(CKR.CKR_SESSION_READ_WRITE_SO_EXISTS, Category.Session, Traits.None,
            "no read-only session while the security officer has a read/write one"),
        E(CKR.CKR_SESSION_ASYNC_NOT_SUPPORTED, Category.Session, Traits.None),

        // Token, device and slot.
        E(CKR.CKR_SLOT_ID_INVALID, Category.Token, Traits.None,
            "a hot-plug reader may have gone"),
        E(CKR.CKR_TOKEN_NOT_PRESENT, Category.Token, Gone),
        E(CKR.CKR_TOKEN_NOT_RECOGNIZED, Category.Token, Traits.None),
        E(CKR.CKR_TOKEN_WRITE_PROTECTED, Category.Token, Traits.None),
        E(CKR.CKR_TOKEN_RESOURCE_EXCEEDED, Category.Token, Traits.None),
        E(CKR.CKR_TOKEN_NOT_INITIALIZED, Category.Token, Traits.None,
            "initialize it with C_InitToken"),
        E(CKR.CKR_DEVICE_ERROR, Category.Token, Traits.None),
        E(CKR.CKR_DEVICE_MEMORY, Category.Token, Traits.Transient),
        E(CKR.CKR_DEVICE_REMOVED, Category.Token, Gone),
        E(CKR.CKR_FIPS_SELF_TEST_FAILED, Category.Token, Traits.None,
            "the token is in an error state"),
        E(CKR.CKR_SEED_RANDOM_REQUIRED, Category.Token, Traits.None,
            "seed it with C_SeedRandom first"),
        E(CKR.CKR_NO_EVENT, Category.Token, Traits.None),

        // Mechanism.
        E(CKR.CKR_MECHANISM_INVALID, Category.Mechanism, Traits.CallerError,
            "the token does not support the mechanism, or not for this function"),
        E(CKR.CKR_MECHANISM_PARAM_INVALID, Category.Mechanism, Traits.CallerError),
        E(CKR.CKR_KEY_FUNCTION_NOT_PERMITTED, Category.Mechanism, Traits.CallerError,
            "the key's attributes (CKA_SIGN, CKA_DECRYPT, CKA_WRAP, CKA_DERIVE...) forbid this use"),

        // Key.
        E(CKR.CKR_KEY_SIZE_RANGE, Category.Key, Traits.CallerError,
            "the key's size is outside what the mechanism supports"),
        E(CKR.CKR_KEY_TYPE_INCONSISTENT, Category.Key, Traits.CallerError,
            "the key's type is not one the mechanism accepts"),
        E(CKR.CKR_KEY_INDIGESTIBLE, Category.Key, Traits.CallerError),
        E(CKR.CKR_KEY_NOT_WRAPPABLE, Category.Key, Traits.None,
            "the key has CKA_WRAP_WITH_TRUSTED, or a type the token does not wrap"),
        E(CKR.CKR_KEY_UNEXTRACTABLE, Category.Key, Traits.None,
            "the key is sensitive, or its CKA_EXTRACTABLE is false"),
        E(CKR.CKR_WRAPPED_KEY_INVALID, Category.Key, Traits.None,
            "corrupt, or wrapped under another key"),
        E(CKR.CKR_WRAPPED_KEY_LEN_RANGE, Category.Key, Traits.CallerError),
        E(CKR.CKR_WRAPPING_KEY_SIZE_RANGE, Category.Key, Traits.CallerError),
        E(CKR.CKR_WRAPPING_KEY_TYPE_INCONSISTENT, Category.Key, Traits.CallerError),
        E(CKR.CKR_UNWRAPPING_KEY_SIZE_RANGE, Category.Key, Traits.CallerError),
        E(CKR.CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, Category.Key, Traits.CallerError),
        E(CKR.CKR_DOMAIN_PARAMS_INVALID, Category.Key, Traits.CallerError),
        E(CKR.CKR_PUBLIC_KEY_INVALID, Category.Key, Traits.None,
            "the public key failed the token's consistency check"),
        E(CKR.CKR_KEY_EXHAUSTED, Category.Key, Traits.None,
            "a stateful key's signatures are used up, or the key is past its usage limit"),

        // Template.
        E(CKR.CKR_TEMPLATE_INCOMPLETE, Category.Template, Traits.CallerError,
            "the template lacks an attribute the object needs"),
        E(CKR.CKR_TEMPLATE_INCONSISTENT, Category.Template, Traits.CallerError,
            "its attributes conflict with each other or with the mechanism"),
        E(CKR.CKR_ATTRIBUTE_READ_ONLY, Category.Template, Traits.CallerError,
            "the template sets an attribute that cannot be set this way"),
        E(CKR.CKR_ATTRIBUTE_TYPE_INVALID, Category.Template, Traits.CallerError,
            "the template names an attribute the object does not have"),
        E(CKR.CKR_ATTRIBUTE_VALUE_INVALID, Category.Template, Traits.CallerError,
            "the template gives an attribute an invalid value"),

        // Object. A key handle that names no key gets the code of the role it plays (PKCS#11 v3.2 §5.1.6): it is the
        // same fault as CKR_OBJECT_HANDLE_INVALID, which modules answer in its place, so both are caught the same way.
        E(CKR.CKR_OBJECT_HANDLE_INVALID, Category.Object, Traits.None,
            "destroyed, or its session or login ended"),
        E(CKR.CKR_KEY_HANDLE_INVALID, Category.Object, Traits.None,
            "destroyed, or its session or login ended"),
        E(CKR.CKR_WRAPPING_KEY_HANDLE_INVALID, Category.Object, Traits.None),
        E(CKR.CKR_UNWRAPPING_KEY_HANDLE_INVALID, Category.Object, Traits.None),
        E(CKR.CKR_ATTRIBUTE_SENSITIVE, Category.Object, Traits.None,
            "the value is sensitive or unextractable"),
        E(CKR.CKR_ACTION_PROHIBITED, Category.Object, Traits.None,
            "the object's CKA_COPYABLE, CKA_MODIFIABLE or CKA_DESTROYABLE is false"),
        E(CKR.CKR_INFORMATION_SENSITIVE, Category.Object, Traits.None),

        // Argument.
        E(CKR.CKR_ARGUMENTS_BAD, Category.Argument, Traits.CallerError,
            "a null pointer, bad flag or bad length"),
        E(CKR.CKR_DATA_INVALID, Category.Argument, Traits.CallerError),
        E(CKR.CKR_DATA_LEN_RANGE, Category.Argument, Traits.CallerError),
        E(CKR.CKR_ENCRYPTED_DATA_LEN_RANGE, Category.Argument, Traits.CallerError),
        E(CKR.CKR_BUFFER_TOO_SMALL, Category.Argument, Traits.CallerError),

        // Verification: the expected outcome for forged or corrupted data, so not CallerError.
        E(CKR.CKR_SIGNATURE_INVALID, Category.Verification, Traits.None),
        E(CKR.CKR_SIGNATURE_LEN_RANGE, Category.Verification, Traits.None,
            "invalid by its length alone"),
        E(CKR.CKR_ENCRYPTED_DATA_INVALID, Category.Verification, Traits.None,
            "its structure, padding or integrity check failed"),
        E(CKR.CKR_AEAD_DECRYPT_FAILED, Category.Verification, Traits.None,
            "the tag does not match; nothing was decrypted"),

        // Operation state.
        E(CKR.CKR_OPERATION_ACTIVE, Category.OperationState, Traits.None,
            "finish or cancel it first"),
        E(CKR.CKR_OPERATION_NOT_INITIALIZED, Category.OperationState, Traits.CallerError,
            "its C_*Init failed or was never called"),
        E(CKR.CKR_OPERATION_CANCEL_FAILED, Category.OperationState, Traits.None),
        E(CKR.CKR_PENDING, Category.OperationState, Traits.Transient),
        E(CKR.CKR_SAVED_STATE_INVALID, Category.OperationState, Traits.CallerError),
        E(CKR.CKR_STATE_UNSAVEABLE, Category.OperationState, Traits.None),
        E(CKR.CKR_KEY_NEEDED, Category.OperationState, Traits.CallerError,
            "restoring the operation state needs a key"),
        E(CKR.CKR_KEY_NOT_NEEDED, Category.OperationState, Traits.CallerError,
            "restoring the operation state needs no key"),
        E(CKR.CKR_KEY_CHANGED, Category.OperationState, Traits.CallerError,
            "not the key the operation state was saved with"),

        // Not supported.
        E(CKR.CKR_FUNCTION_NOT_SUPPORTED, Category.NotSupported, Traits.None),
        E(CKR.CKR_FUNCTION_NOT_PARALLEL, Category.NotSupported, Traits.None,
            "a legacy C_GetFunctionStatus answer"),
        E(CKR.CKR_CURVE_NOT_SUPPORTED, Category.NotSupported, Traits.None),
        E(CKR.CKR_PARAMETER_SET_NOT_SUPPORTED, Category.NotSupported, Traits.None),
        E(CKR.CKR_RANDOM_SEED_NOT_SUPPORTED, Category.NotSupported, Traits.None),
        E(CKR.CKR_RANDOM_NO_RNG, Category.NotSupported, Traits.None),
        E(CKR.CKR_OPERATION_NOT_VALIDATED, Category.NotSupported, Traits.None,
            "outside the token's validated (FIPS) set"),

        // Library state.
        E(CKR.CKR_CRYPTOKI_NOT_INITIALIZED, Category.LibraryState, Traits.InvalidatesSession | Traits.InvalidatesLogin,
            "another component may have finalized the module, closing every session"),
        E(CKR.CKR_CRYPTOKI_ALREADY_INITIALIZED, Category.LibraryState, Traits.None),
        E(CKR.CKR_NEED_TO_CREATE_THREADS, Category.LibraryState, Traits.None,
            "the initialization arguments forbid it"),
        E(CKR.CKR_CANT_LOCK, Category.LibraryState, Traits.None,
            "the module cannot lock as the initialization arguments asked"),
        E(CKR.CKR_MUTEX_BAD, Category.LibraryState, Traits.None),
        E(CKR.CKR_MUTEX_NOT_LOCKED, Category.LibraryState, Traits.None),
        E(CKR.CKR_LIBRARY_LOAD_FAILED, Category.LibraryState, Traits.None,
            "the module could not load a library it depends on"),

        // Cancelled.
        E(CKR.CKR_CANCEL, Category.Cancelled, Traits.None,
            "the notification callback asked to cancel"),
        E(CKR.CKR_FUNCTION_CANCELED, Category.Cancelled, Traits.None),
        E(CKR.CKR_FUNCTION_REJECTED, Category.Cancelled, Traits.None,
            "by the user at the token, or by its policy"),
    ]);

    private static KeyValuePair<CKR, CkrInfo> E(CKR returnValue, Category category, Traits traits, string description = "")
        => new(returnValue, new CkrInfo(category, traits, description));

    /// <summary>
    /// The classification of <paramref name="returnValue"/>; <see cref="Unknown"/> for a code not in
    /// <see cref="Table"/>.
    /// </summary>
    internal static CkrInfo Classify(CKR returnValue)
        => Table.TryGetValue(returnValue, out CkrInfo info) ? info : Unknown;

    /// <summary>Whether <paramref name="returnValue"/> carries every trait in <paramref name="traits"/>.</summary>
    internal static bool Has(CKR returnValue, Traits traits) => (Classify(returnValue).Traits & traits) == traits;

    /// <summary>
    /// The category an exception type stands for; <see cref="Category.Unclassified"/> for
    /// <see cref="Pkcs11UnclassifiedException"/> and the base type. For an exception the library raises without a
    /// module's code (<see cref="CKR.CKR_OK"/>: an object lookup that found none, or more than one).
    /// </summary>
    internal static Category CategoryOf(Pkcs11Exception exception) => exception switch
    {
        Pkcs11AuthenticationException => Category.Authentication,
        Pkcs11SessionException => Category.Session,
        Pkcs11TokenException or Pkcs11AmbiguousTokenException => Category.Token,
        Pkcs11ModuleContractException => Category.General,
        Pkcs11MechanismException => Category.Mechanism,
        Pkcs11KeyException => Category.Key,
        Pkcs11TemplateException => Category.Template,
        Pkcs11ObjectException => Category.Object,
        Pkcs11ArgumentException => Category.Argument,
        Pkcs11NotSupportedException => Category.NotSupported,
        _ => Category.Unclassified,
    };

    internal static Pkcs11Exception Map(CKR returnValue, string method) => Map(returnValue, method, message: null);

    /// <summary>
    /// The typed exception for <paramref name="returnValue"/>, with <paramref name="message"/> instead of the default
    /// one when it is not <see langword="null"/>. <paramref name="origin"/> is <see cref="Pkcs11ErrorOrigin.Library"/>
    /// for a call the library refuses before the module, with the code the module would have answered.
    /// </summary>
    /// <remarks>
    /// The type is the category's: a category with no type of its own (<see cref="Category.Verification"/>,
    /// <see cref="Category.OperationState"/>, <see cref="Category.LibraryState"/>, <see cref="Category.Cancelled"/>,
    /// <see cref="Category.General"/> and <see cref="Category.Unclassified"/>) is
    /// raised as <see cref="Pkcs11UnclassifiedException"/>, told apart by <see cref="Pkcs11Exception.Category"/>.
    /// </remarks>
    internal static Pkcs11Exception Map(CKR returnValue, string method, string? message,
        Pkcs11ErrorOrigin origin = Pkcs11ErrorOrigin.Module)
        => Classify(returnValue).Category switch
        {
            Category.Authentication => new Pkcs11AuthenticationException(returnValue, method, message) { Origin = origin },
            Category.Session => new Pkcs11SessionException(returnValue, method, message) { Origin = origin },
            Category.Token => new Pkcs11TokenException(returnValue, method, message) { Origin = origin },
            Category.Mechanism => new Pkcs11MechanismException(returnValue, method, message) { Origin = origin },
            Category.Key => new Pkcs11KeyException(returnValue, method, message) { Origin = origin },
            Category.Template => new Pkcs11TemplateException(returnValue, method, message) { Origin = origin },
            Category.Object => new Pkcs11ObjectException(returnValue, method, message) { Origin = origin },
            Category.Argument => new Pkcs11ArgumentException(returnValue, method, message) { Origin = origin },
            Category.NotSupported => new Pkcs11NotSupportedException(returnValue, method, message) { Origin = origin },
            _ => new Pkcs11UnclassifiedException(returnValue, method, message) { Origin = origin },
        };
}
