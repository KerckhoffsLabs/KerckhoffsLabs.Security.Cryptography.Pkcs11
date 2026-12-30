namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// What a PKCS#11 return value is about: the part of the call, the token or the library that it blames. Read it from
/// <see cref="Pkcs11Exception.Category"/>.
/// </summary>
/// <remarks>
/// <para>
/// Every return value PKCS#11 v3.2 defines (§5.1) has exactly one category. A category with an exception type of its
/// own (<see cref="Authentication"/>, <see cref="Session"/>, <see cref="Token"/>, <see cref="Mechanism"/>,
/// <see cref="Key"/>, <see cref="Template"/>, <see cref="Object"/>, <see cref="Argument"/>, <see cref="NotSupported"/>) is
/// raised as that type; the others are raised as <see cref="Pkcs11UnclassifiedException"/>, and told apart by this value.
/// </para>
/// <para>
/// A category says what the code means by the specification. A module may answer a code that does not fit what went
/// wrong (many answer <c>CKR_GENERAL_ERROR</c> or <c>CKR_FUNCTION_FAILED</c> for anything), so treat it as the
/// module's word, not a diagnosis. <see cref="Pkcs11Exception.ReturnValue"/> stays the raw code.
/// </para>
/// </remarks>
public enum Pkcs11ErrorCategory
{
    /// <summary>
    /// A code this library does not know: vendor-defined (at or above <c>CKR_VENDOR_DEFINED</c>) or newer than its
    /// <see cref="Common.CKR"/> enum. The module's documentation says what it means.
    /// </summary>
    Unclassified = 0,

    /// <summary>
    /// The module failed and gave no narrower reason (<c>CKR_GENERAL_ERROR</c>, <c>CKR_FUNCTION_FAILED</c>), or ran
    /// out of host memory or iterations.
    /// </summary>
    General,

    /// <summary>A PIN or user error: <c>CKR_PIN_*</c>, <c>CKR_USER_*</c>, and the OTP answers of <c>C_Login</c>.</summary>
    Authentication,

    /// <summary>
    /// A session error: <c>CKR_SESSION_*</c>, a session closed or unknown to the module, read-only, or one too many.
    /// </summary>
    Session,

    /// <summary>
    /// A token, device or slot error: <c>CKR_TOKEN_*</c>, <c>CKR_DEVICE_*</c>, <c>CKR_SLOT_ID_INVALID</c>, and a token
    /// that failed its self-test or has no seeded random generator.
    /// </summary>
    Token,

    /// <summary>
    /// The mechanism or its parameters: <c>CKR_MECHANISM_INVALID</c>, <c>CKR_MECHANISM_PARAM_INVALID</c>, and
    /// <c>CKR_KEY_FUNCTION_NOT_PERMITTED</c> (a key whose attributes do not allow the mechanism's use of it).
    /// </summary>
    Mechanism,

    /// <summary>
    /// The key used, or the key to wrap or unwrap: its type or size does not suit the mechanism, it cannot be wrapped
    /// or extracted, a wrapped key is malformed, or a stateful key is used up.
    /// </summary>
    Key,

    /// <summary>
    /// The attribute template of a call that creates, copies or changes an object: incomplete, inconsistent, or with
    /// an attribute that is read-only, unknown for the object or has an invalid value.
    /// </summary>
    Template,

    /// <summary>
    /// The object named: a handle that names no object (or no key, for the role a key plays), or an object whose
    /// attributes forbid what was asked (sensitive, not copyable, not destroyable).
    /// </summary>
    Object,

    /// <summary>
    /// The arguments or data of the call: a bad pointer or flag, input data of the wrong length or content, or an
    /// output buffer too small.
    /// </summary>
    Argument,

    /// <summary>
    /// The input failed a cryptographic check: a signature or MAC that does not verify, an AEAD tag that does not
    /// match, or a ciphertext whose structure or padding is invalid. The expected outcome for forged or corrupted
    /// data, not a fault of the call.
    /// </summary>
    Verification,

    /// <summary>
    /// The state of an operation on the session: one already active, none active, or a saved operation state that
    /// cannot be saved or restored.
    /// </summary>
    OperationState,

    /// <summary>
    /// The module does not implement what was asked: a function, curve, parameter set, random seeding, or an
    /// operation outside its validated (FIPS) set. Raised as <see cref="Pkcs11NotSupportedException"/>, which is also
    /// what the library raises when it refuses a call the bound interface lacks (<see cref="Pkcs11Library.ApiSet"/>).
    /// </summary>
    NotSupported,

    /// <summary>
    /// The module's own state: not initialized (another component may have finalized it), initialized already, or
    /// unable to load or lock.
    /// </summary>
    LibraryState,

    /// <summary>The call was cancelled or rejected: by an application callback, or by the user at the token.</summary>
    Cancelled,
}
