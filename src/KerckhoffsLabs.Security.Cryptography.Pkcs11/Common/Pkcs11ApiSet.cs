namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

/// <summary>
/// The groups of PKCS#11 v3.x functions present in the function table a <see cref="Pkcs11Library"/> was bound
/// through. Read it from <see cref="Pkcs11Library.ApiSet"/>.
/// </summary>
/// <remarks>
/// <para>
/// A flag is set when every function it names has a non-NULL slot in the table, and is decided once, when the module
/// is loaded. It says the functions exist in the table, not that the module implements them for every token,
/// mechanism or session: a module that does not implement a function usually fills its slot with one that returns
/// <c>CKR_FUNCTION_NOT_SUPPORTED</c>, and some leave the slot NULL (wolfPKCS11 does, for authenticated wrapping).
/// </para>
/// <para>
/// A call whose function has a NULL slot is refused before the module with
/// <see cref="Exceptions.Pkcs11NotSupportedException"/>, whose <see cref="Exceptions.Pkcs11NotSupportedException.RequiredApi"/>
/// names the group; a module that answers <c>CKR_FUNCTION_NOT_SUPPORTED</c> raises the same type. So a set flag
/// means the library sends the group's calls and the module decides; a clear flag means at least one of them is
/// refused before the module.
/// </para>
/// <para>
/// The v2.40 functions are not listed: every binding has their slots. A module bound through
/// <c>C_GetFunctionList</c> (<see cref="Pkcs11Library.InterfaceVersion"/> 2.40) has <see cref="None"/>.
/// </para>
/// </remarks>
[Flags]
public enum Pkcs11ApiSet
{
    /// <summary>No v3.x function: the v2.40 table.</summary>
    None = 0,

    /// <summary><c>C_GetInterfaceList</c> and <c>C_GetInterface</c> (PKCS#11 v3.0 §5.4).</summary>
    InterfaceDiscovery = 1 << 0,

    /// <summary><c>C_LoginUser</c>, a login with a username (PKCS#11 v3.0 §5.6).</summary>
    LoginUser = 1 << 1,

    /// <summary><c>C_SessionCancel</c>, ending operations on a session without closing it (PKCS#11 v3.0 §5.6.8).</summary>
    SessionCancel = 1 << 2,

    /// <summary>
    /// The message-based encryption and decryption functions the library calls: <c>C_MessageEncryptInit</c>,
    /// <c>C_EncryptMessage</c>, <c>C_MessageEncryptFinal</c>, <c>C_MessageDecryptInit</c>, <c>C_DecryptMessage</c> and
    /// <c>C_MessageDecryptFinal</c> (PKCS#11 v3.0 §5.9, §5.10). The multi-part <c>…MessageBegin</c> and
    /// <c>…MessageNext</c> functions are not required.
    /// </summary>
    MessageEncryption = 1 << 3,

    /// <summary>
    /// The message-based signing and verification functions: <c>C_MessageSignInit</c>, <c>C_SignMessage</c>,
    /// <c>C_MessageSignFinal</c>, <c>C_MessageVerifyInit</c>, <c>C_VerifyMessage</c> and <c>C_MessageVerifyFinal</c>
    /// (PKCS#11 v3.0 §5.13, §5.15). The multi-part <c>…MessageBegin</c> and <c>…MessageNext</c> functions are not
    /// required.
    /// </summary>
    MessageSigning = 1 << 4,

    /// <summary><c>C_EncapsulateKey</c> and <c>C_DecapsulateKey</c>, key encapsulation such as ML-KEM (PKCS#11 v3.2 §5.18).</summary>
    Kem = 1 << 5,

    /// <summary><c>C_WrapKeyAuthenticated</c> and <c>C_UnwrapKeyAuthenticated</c> (PKCS#11 v3.2 §5.18).</summary>
    AuthenticatedWrap = 1 << 6,

    /// <summary>
    /// <c>C_VerifySignatureInit</c>, <c>C_VerifySignature</c>, <c>C_VerifySignatureUpdate</c> and
    /// <c>C_VerifySignatureFinal</c>, verification with the signature given up front (PKCS#11 v3.2 §5.16.10).
    /// </summary>
    VerifySignature = 1 << 7,

    /// <summary><c>C_GetSessionValidationFlags</c> (PKCS#11 v3.2 §5.6.10).</summary>
    ValidationFlags = 1 << 8,

    /// <summary><c>C_AsyncComplete</c>, <c>C_AsyncGetID</c> and <c>C_AsyncJoin</c> (PKCS#11 v3.2 §5.20).</summary>
    AsyncCompletion = 1 << 9,
}
