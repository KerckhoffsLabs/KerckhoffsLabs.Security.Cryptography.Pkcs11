using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

// Source-generated, allocation-free logging — avoids the value-type boxing CA1873 flags on the
// LoggerExtensions params-object overloads. Method-entry traces share one method per class with the
// operation name passed as a parameter; the rendered message text is identical to the previous form.
internal static partial class Log
{
    /// <summary>
    /// Logs on a disposal path: a logger that throws must not make a disposal throw, or stop it before the state it
    /// changes (a session closed, a hold released). Loggers are not supposed to throw; this one's exception is dropped.
    /// </summary>
    public static void Quietly(Action log)
    {
        try
        {
            log();
        }
        catch (Exception ex) when (!IsFatal(ex))
        {
            // Dropped: see above.
        }
    }

    /// <summary>
    /// Whether <paramref name="exception"/> is one no disposal or logging path may swallow: the process is out of memory
    /// or stack, and carrying on would hide that.
    /// </summary>
    public static bool IsFatal(Exception exception)
        => exception is OutOfMemoryException or InsufficientExecutionStackException;

    [LoggerMessage(Level = LogLevel.Debug, Message = "Session({SessionId})::{Operation}")]
    public static partial void SessionTrace(ILogger logger, ulong sessionId, string operation);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Pkcs11Library({LibraryPath})::{Operation}")]
    public static partial void LibraryTrace(ILogger logger, string? libraryPath, string operation);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Pkcs11Slot({SlotId})::{Operation}")]
    public static partial void SlotTrace(ILogger logger, ulong slotId, string operation);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Session({SessionId})::CancelOperations flags=0x{Flags:X}")]
    public static partial void SessionCancelOperations(ILogger logger, ulong sessionId, ulong flags);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Session({SessionId})::GetSessionValidationFlags type=0x{Type:X}")]
    public static partial void SessionGetValidationFlags(ILogger logger, ulong sessionId, ulong type);

    [LoggerMessage(Level = LogLevel.Information, Message = "Logging as {UserType} into session {SessionId}")]
    public static partial void LoggingIn(ILogger logger, UserTypeLabel userType, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Logging as {UserType} into session {SessionId} via protected authentication path")]
    public static partial void LoggingInProtectedPath(ILogger logger, UserTypeLabel userType, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Logging in as {UserType} (username supplied) on session {SessionId}")]
    public static partial void LoggingInUser(ILogger logger, UserTypeLabel userType, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Logging out of session {SessionId}")]
    public static partial void LoggingOutSession(ILogger logger, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Opened {SessionType} session {SessionId} with token in slot {SlotId} under {PolicyName} policy")]
    public static partial void SessionOpened(ILogger logger, string sessionType, ulong sessionId, ulong slotId, string policyName);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId})::{Operation}: C_SessionCancel returned {Rv} during cleanup")]
    public static partial void SessionCancelFailed(ILogger logger, ulong sessionId, string operation, CKR rv);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId})::{Operation}: the module answered {Rv}, so the session is treated as closed: later calls on it fail, and no C_Logout or C_CloseSession is sent for it")]
    public static partial void SessionClosedByModule(ILogger logger, ulong sessionId, string operation, CKR rv);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId})::{Operation}: the module answered {Rv}, so the session is treated as lost: later calls on it fail, no C_Logout is sent for it, and C_CloseSession is sent once, now")]
    public static partial void SessionTokenLost(ILogger logger, ulong sessionId, string operation, CKR rv);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId})::FindAllObjects: C_FindObjectsFinal returned {Rv}")]
    public static partial void FindObjectsFinalFailed(ILogger logger, ulong sessionId, CKR rv);

    [LoggerMessage(Level = LogLevel.Warning, Message = "C_MessageEncryptFinal returned {Rv}")]
    public static partial void MessageEncryptFinalFailed(ILogger logger, CKR rv);

    // Once per sign or decrypt with a CKA_ALWAYS_AUTHENTICATE key: Debug, not the Information of a token login.
    [LoggerMessage(Level = LogLevel.Debug, Message = "Context login (CKU_CONTEXT_SPECIFIC) for the operation on session {SessionId}{Pinpad}")]
    public static partial void ContextLoggingIn(ILogger logger, ulong sessionId, string pinpad);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Context login on session {SessionId} answered CKR_OPERATION_NOT_INITIALIZED: the module takes no re-authentication for this operation (the key needs none, or the module has no login to check it against), which goes on; the module decides at its end")]
    public static partial void ContextLoginNotNeeded(ILogger logger, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session {SessionId} was closed to end a {Operation} whose context login failed: the module has no C_SessionCancel, and the operation must not be finished unauthenticated")]
    public static partial void SessionClosedToEndOperation(ILogger logger, ulong sessionId, string operation);

    [LoggerMessage(Level = LogLevel.Warning, Message = "A logout step handed to the thread finishing a login on slot {SlotId} failed")]
    public static partial void TokenHandOffFailed(ILogger logger, ulong slotId, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "C_MessageDecryptFinal returned {Rv}")]
    public static partial void MessageDecryptFinalFailed(ILogger logger, CKR rv);

    [LoggerMessage(Level = LogLevel.Information, Message = "Loading PKCS#11 library {LibraryPath}")]
    public static partial void LoadingLibrary(ILogger logger, string libraryPath);

    [LoggerMessage(Level = LogLevel.Warning, Message = "PKCS#11 library {LibraryPath} refused CKF_OS_LOCKING_OK; retrying without OS locking, and serializing every call into it")]
    public static partial void OsLockingRefused(ILogger logger, string? libraryPath);

    [LoggerMessage(Level = LogLevel.Warning, Message = "PKCS#11 library {LibraryPath} was already initialized by another component in this process, in a threading mode this library cannot know, so every call into it is serialized. To have it called concurrently, initialize it through this library before any other component does, or leave its initialization to this library alone")]
    public static partial void InitializedElsewhere(ILogger logger, string? libraryPath);

    [LoggerMessage(Level = LogLevel.Information, Message = "Unloading PKCS#11 library {LibraryPath}")]
    public static partial void UnloadingLibrary(ILogger logger, string? libraryPath);

    [LoggerMessage(Level = LogLevel.Warning, Message = "C_Finalize on {LibraryPath} returned {ReturnValue}")]
    public static partial void FinalizeFailed(ILogger logger, string? libraryPath, CKR returnValue);

    [LoggerMessage(Level = LogLevel.Information, Message = "C_Finalize on {LibraryPath} deferred until the calls and sessions still using the module release it")]
    public static partial void FinalizeDeferred(ILogger logger, string? libraryPath);

    [LoggerMessage(Level = LogLevel.Information, Message = "C_Finalize on {LibraryPath} left to another load of the module that is still live")]
    public static partial void FinalizeHandedOff(ILogger logger, string? libraryPath);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Loading PKCS#11 library {LibraryPath} from a relative path, resolved against the current directory to {ResolvedPath}; pass a fully qualified path from trusted configuration")]
    public static partial void LoadingModuleFromRelativePath(ILogger logger, string libraryPath, string resolvedPath);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId}): {PolicyName} policy refused {Request}")]
    public static partial void PolicyDenied(ILogger logger, ulong sessionId, string policyName, string request);

    // A key the token created and the policy then refused could not be destroyed: it stays on the token,
    // and only an operator who reads this can remove it. The handle is not secret.
    [LoggerMessage(Level = LogLevel.Error, Message = "Session({SessionId}): {PolicyName} policy refused a created key, which could not be destroyed and remains on the token as handle {ObjectHandle}")]
    public static partial void PolicyCleanupFailed(ILogger logger, ulong sessionId, string policyName, ulong objectHandle);

    // Written before the first derivation on a slot: sent the structure it does not read, a module may
    // crash the process, and this line is then the only trace of the choice.
    [LoggerMessage(Level = LogLevel.Debug, Message = "Session({SessionId}): CKM_PKCS5_PBKD2 sends {Structure} to slot {SlotId} ({Reason})")]
    public static partial void Pbkdf2Layout(ILogger logger, ulong sessionId, string structure, ulong slotId, string reason);

    // Once per load, for an explicit module-behaviour fact that, set wrongly, crashes the process or has the module
    // use other values than the caller's: the only trace of the choice when it goes wrong.
    [LoggerMessage(Level = LogLevel.Warning, Message = "Module behaviour {Fact} is set explicitly to {Value}: the library neither detects nor learns it, and a module that does not behave so may crash the process or compute with other values than the caller's")]
    public static partial void ModuleBehaviorOverridden(ILogger logger, string fact, string value);

    [LoggerMessage(Level = LogLevel.Information, Message = "Module behaviour learned: {Fact} is {Value}")]
    public static partial void ModuleBehaviorLearned(ILogger logger, string fact, string value);

    [LoggerMessage(Level = LogLevel.Information, Message = "Module behaviour learned: {Fact} for {Mechanism} on slot {SlotId}")]
    public static partial void ModuleBehaviorLearnedForSlot(ILogger logger, string fact, string mechanism, ulong slotId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId}): policy override {FromPolicy} -> {ToPolicy}")]
    public static partial void PolicyOverridden(ILogger logger, ulong sessionId, string fromPolicy, string toPolicy);

    // Both name the kind and the policy only; the exported bytes are never an argument. The warning is
    // written for the first export of a kind a policy allows on a session, the debug line for every later
    // one, so a hot KDF or KEM path does not flood the log at Warning.
    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId}): policy {PolicyName} allowed export of {Kind} off the token; further exports of {Kind} under it log at Debug")]
    public static partial void KeyMaterialExportAllowed(ILogger logger, ulong sessionId, string policyName, KeyMaterialExportKind kind);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Session({SessionId}): policy {PolicyName} allowed export of {Kind} off the token")]
    public static partial void KeyMaterialExported(ILogger logger, ulong sessionId, string policyName, KeyMaterialExportKind kind);

    [LoggerMessage(Level = LogLevel.Information, Message = "Session({SessionId}): policy restored {FromPolicy} -> {ToPolicy}")]
    public static partial void PolicyRestored(ILogger logger, ulong sessionId, string fromPolicy, string toPolicy);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Slot({SlotId}): C_Logout for the last holder of the login returned {Rv}; closing its anchor session anyway")]
    public static partial void TokenLogoutFailed(ILogger logger, ulong slotId, CKR rv);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Slot({SlotId}): the login's anchor session was already closed, so no C_Logout was sent for its last holder")]
    public static partial void TokenLogoutAnchorClosed(ILogger logger, ulong slotId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Slot({SlotId}): the module reported the login ended ({Reason}); its holders are no longer logged in")]
    public static partial void TokenLoginEnded(ILogger logger, ulong slotId, CKR reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Slot({SlotId}): the token allows this application no further session of the kind asked for, so the login lends its own session {SessionId} as a working session")]
    public static partial void AnchorLent(ILogger logger, ulong slotId, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Slot({SlotId}): the login's own session {SessionId} was returned by the session it was lent to")]
    public static partial void AnchorReturned(ILogger logger, ulong slotId, ulong sessionId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId}): returning the lent session, C_DestroyObject on its session object {ObjectHandle} returned {Rv}; the object stays until the login's session closes")]
    public static partial void LentSessionObjectNotDestroyed(ILogger logger, ulong sessionId, ulong objectHandle, CKR rv);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Session({SessionId}): returning the lent session, its session object {ObjectHandle} is gone or no longer the one it created (CKA_TOKEN, CKA_CLASS or CKA_LABEL differ or cannot be read); not destroyed")]
    public static partial void LentSessionObjectNotTheOneCreated(ILogger logger, ulong sessionId, ulong objectHandle);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session({SessionId}): returning the lent session with operations 0x{Operations:X} still active, which the module cannot cancel; the next session it is lent to cannot start operations of those kinds")]
    public static partial void LentSessionOperationsCarried(ILogger logger, ulong sessionId, ulong operations);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Slot({SlotId}): the session pool closes session {SessionId} rather than hand it on: {Reason}")]
    public static partial void PoolSessionDiscarded(ILogger logger, ulong slotId, ulong sessionId, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Slot({SlotId}): the token allows this application no further session, so the session pool holds {Capacity} from now on")]
    public static partial void PoolCapacityReduced(ILogger logger, ulong slotId, int capacity);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Slot({SlotId}): the session pool's login has ended; it logs in again through its credential")]
    public static partial void PoolLoggingInAgain(ILogger logger, ulong slotId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Slot({SlotId}): the session pool's login has ended and it has no credential to log in again with; every rent now fails")]
    public static partial void PoolLoginLost(ILogger logger, ulong slotId);

    /// <summary>
    /// A user type as a log argument: converts from <see cref="CKU"/> without work, and renders as
    /// <see cref="UserTypeName"/> only when a message is formatted, so a disabled level costs nothing.
    /// </summary>
    public readonly struct UserTypeLabel(CKU userType)
    {
        public static implicit operator UserTypeLabel(CKU userType) => new(userType);

        public override string ToString() => UserTypeName(userType);
    }

    /// <summary>
    /// A short label for a user type in log messages (<c>"security officer"</c>, <c>"normal user"</c>, ...),
    /// falling back to the enum name.
    /// </summary>
    public static string UserTypeName(CKU userType) => userType switch
    {
        CKU.CKU_SO => "security officer",
        CKU.CKU_USER => "normal user",
        CKU.CKU_CONTEXT_SPECIFIC => "context specific user",
        _ => userType.ToString(),
    };
}
