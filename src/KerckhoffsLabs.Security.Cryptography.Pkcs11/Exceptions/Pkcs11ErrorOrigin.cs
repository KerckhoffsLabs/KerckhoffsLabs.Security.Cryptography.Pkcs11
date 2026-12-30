namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

/// <summary>
/// Who decided that a call failed: the module, by its return value or its output, or this library, on its own
/// knowledge. Read it from <see cref="Pkcs11Exception.Origin"/>.
/// </summary>
/// <remarks>
/// It says how to read <see cref="Pkcs11Exception.ReturnValue"/>. For <see cref="Module"/>, the code is what the module
/// returned to the call that failed. For <see cref="Library"/>, no module call returned it: it is the code the module
/// would have returned had the call been sent, or the module answer the library's conclusion rests on
/// (<see cref="Pkcs11ForeignLoginException"/>), or <see cref="Common.CKR.CKR_OK"/> for a lookup in which every call
/// succeeded (<see cref="Pkcs11ObjectNotFoundException"/>). A log line or vendor report about the module's behaviour
/// should therefore print <see cref="Pkcs11Exception.ReturnValue"/> as the module's answer only for
/// <see cref="Module"/>.
/// </remarks>
public enum Pkcs11ErrorOrigin
{
    /// <summary>
    /// The module failed the call: <see cref="Pkcs11Exception.ReturnValue"/> is what it returned. Also a
    /// <see cref="Pkcs11ModuleContractException"/>, where the module answered <c>CKR_OK</c> but broke the
    /// specification's contract for its output.
    /// </summary>
    Module = 0,

    /// <summary>
    /// The library refused the call or judged its outcome itself, without the module returning
    /// <see cref="Pkcs11Exception.ReturnValue"/> for it: a call PKCS#11 forbids in the state the library knows, a PIN
    /// the token refused before, a login that has ended, a lookup that matched no object or several, a context login
    /// with no PIN source, a function the interface the module was bound through does not have
    /// (<see cref="Pkcs11NotSupportedException"/>).
    /// </summary>
    Library = 1,
}
