using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

// The *Init functions called with pMechanism = NULL_PTR, which PKCS#11 v3.0 and later define as ending the session's
// active operation of that kind (v3.2 §5.8, §5.10, §5.12, §5.13, §5.15). A module written to v2.40 may answer
// CKR_ARGUMENTS_BAD, or dereference the NULL: nothing in the library calls these, and a caller must know the module
// before it does.
internal sealed partial class LowLevelPkcs11Library
{
    /// <summary>
    /// Ends the active encryption operation: <c>C_EncryptInit</c> with a NULL mechanism (PKCS#11 v3.0 and later).
    /// </summary>
    /// <param name="session">The session's handle</param>
    /// <returns>CKR_OK, or CKR_OPERATION_CANCEL_FAILED when the operation cannot be ended; what a module that does
    /// not implement it answers is its own.</returns>
    public unsafe CKR C_EncryptInit(NativeCULong session)
    {
        using ModuleCall call = EnterModule();
        var encryptInit = call.Functions.C_EncryptInit;
        return encryptInit is null ? CKR.CKR_FUNCTION_NOT_SUPPORTED : encryptInit(session, null, default).ToCKR();
    }

    /// <summary>
    /// Ends the active decryption operation: <c>C_DecryptInit</c> with a NULL mechanism (PKCS#11 v3.0 and later).
    /// </summary>
    /// <param name="session">The session's handle</param>
    /// <returns>CKR_OK, or CKR_OPERATION_CANCEL_FAILED when the operation cannot be ended; what a module that does
    /// not implement it answers is its own.</returns>
    public unsafe CKR C_DecryptInit(NativeCULong session)
    {
        using ModuleCall call = EnterModule();
        var decryptInit = call.Functions.C_DecryptInit;
        return decryptInit is null ? CKR.CKR_FUNCTION_NOT_SUPPORTED : decryptInit(session, null, default).ToCKR();
    }

    /// <summary>
    /// Ends the active digest operation: <c>C_DigestInit</c> with a NULL mechanism (PKCS#11 v3.0 and later).
    /// </summary>
    /// <param name="session">The session's handle</param>
    /// <returns>CKR_OK, or CKR_OPERATION_CANCEL_FAILED when the operation cannot be ended; what a module that does
    /// not implement it answers is its own.</returns>
    public unsafe CKR C_DigestInit(NativeCULong session)
    {
        using ModuleCall call = EnterModule();
        var digestInit = call.Functions.C_DigestInit;
        return digestInit is null ? CKR.CKR_FUNCTION_NOT_SUPPORTED : digestInit(session, null).ToCKR();
    }

    /// <summary>
    /// Ends the active signature operation: <c>C_SignInit</c> with a NULL mechanism (PKCS#11 v3.0 and later).
    /// </summary>
    /// <param name="session">The session's handle</param>
    /// <returns>CKR_OK, or CKR_OPERATION_CANCEL_FAILED when the operation cannot be ended; what a module that does
    /// not implement it answers is its own.</returns>
    public unsafe CKR C_SignInit(NativeCULong session)
    {
        using ModuleCall call = EnterModule();
        var signInit = call.Functions.C_SignInit;
        return signInit is null ? CKR.CKR_FUNCTION_NOT_SUPPORTED : signInit(session, null, default).ToCKR();
    }

    /// <summary>
    /// Ends the active verification operation: <c>C_VerifyInit</c> with a NULL mechanism (PKCS#11 v3.0 and later).
    /// </summary>
    /// <param name="session">The session's handle</param>
    /// <returns>CKR_OK, or CKR_OPERATION_CANCEL_FAILED when the operation cannot be ended; what a module that does
    /// not implement it answers is its own.</returns>
    public unsafe CKR C_VerifyInit(NativeCULong session)
    {
        using ModuleCall call = EnterModule();
        var verifyInit = call.Functions.C_VerifyInit;
        return verifyInit is null ? CKR.CKR_FUNCTION_NOT_SUPPORTED : verifyInit(session, null, default).ToCKR();
    }
}
