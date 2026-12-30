using System.Collections.Concurrent;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

[System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "S6640:Using unsafe code blocks is security-sensitive",
    Justification = "This type is the cryptoki dispatch boundary. Its unsafe regions do only what C# permits " +
    "nowhere else: invoke a module function pointer, pin a buffer for the duration of one call, and pass the " +
    "address of a struct as a CK_*_PTR. Every function pointer is checked for NULL before it is invoked, every " +
    "pointer is pinned by a fixed statement scoped to the call or is the address of a local, and every output " +
    "length the module reports is checked against the buffer before a caller sees it. Suppressed at the type " +
    "so that an unsafe block outside this boundary is still reported. Each wrapper is exercised through the " +
    "real function table by the FakeModule smoke tests and LowLevelPkcs11LibraryWrapperContractTests.")]
internal sealed partial class LowLevelPkcs11Library : IDisposable
{
    /// <summary>
    /// The loaded module. It owns the function table, so a call can reach the module only while it holds
    /// a reference on this handle (<see cref="EnterModule"/>), and <c>C_Finalize</c> and the unmap wait
    /// for the last such reference.
    /// </summary>
    private readonly Pkcs11ModuleHandle _module;

    /// <summary>The module this library calls into. Sessions reference and are tracked by it.</summary>
    public Pkcs11ModuleHandle Module => _module;

    /// <summary>
    /// A use of the module for one call. Throws <see cref="ObjectDisposedException"/> once this
    /// library has been disposed; there is no window between that check and the call, because the
    /// use itself keeps the module from being finalized or unmapped.
    /// </summary>
    /// <param name="holdsOffFinalize"><see langword="false"/> only for a blocking <c>C_WaitForSlotEvent</c>.</param>
    private ModuleCall EnterModule(bool holdsOffFinalize = true) => new(_module, holdsOffFinalize, _underOpenSession);

    /// <summary>Set on a view from <see cref="ForSessionOutlivingItsLoad"/>.</summary>
    private readonly bool _underOpenSession;

    /// <summary>
    /// A view of this library for one session that may outlive the disposal of this load of the module: a
    /// token login's anchor session, which every load shares. Its calls still reach the module once this
    /// library is disposed, which is sound only because each one is made while the session's handle is open
    /// and referenced: that handle's use of the module keeps it initialized and mapped. The view is never
    /// disposed and calls nothing on its own.
    /// </summary>
    /// <remarks>
    /// Why the use is sound once the load is disposed: the load's module handle is only marked disposed; it is
    /// released, and <c>C_Finalize</c> and the unmap run, when its last use goes. Every call on the anchor goes
    /// through the session's lease, which takes a reference on the open <see cref="Pkcs11SessionHandle"/> first
    /// (and fails once it is closed); that handle holds a use of the module, holding off <c>C_Finalize</c>, from
    /// <c>C_OpenSession</c> until after its <c>C_CloseSession</c>. So while a call through this view can start,
    /// the module is still initialized and mapped. Proved by <c>Pkcs11LoginTests.DisposingTheFirstLibrary_KeepsTheSecondsLogin</c>
    /// (a second login's probe and the final <c>C_Logout</c> on the first library's anchor after that library is
    /// disposed).
    /// </remarks>
    internal LowLevelPkcs11Library ForSessionOutlivingItsLoad() => new(this);

    private LowLevelPkcs11Library(LowLevelPkcs11Library load)
    {
        _module = load._module;
        _underOpenSession = true;
        Pbkdf2PasswordLengthByReference = load.Pbkdf2PasswordLengthByReference;
    }

    /// <summary>What has happened to a requested <c>C_Finalize</c> so far.</summary>
    internal (FinalizeOutcome Outcome, CKR ReturnValue) FinalizeStatus => _module.FinalizeStatus;

    /// <summary>
    /// Loads PKCS#11 library at <paramref name="libraryPath"/> and acquires function
    /// pointers via <c>C_GetFunctionList</c>.
    /// </summary>
    /// <param name="libraryPath">
    /// Path of the module. A bare name is searched for without the current directory or <c>PATH</c>; see
    /// <see cref="ModulePath"/>.
    /// </param>
    /// <param name="maximumInterfaceVersion">
    /// The newest interface to bind (<see cref="Pkcs11LibraryOptions.MaximumInterfaceVersion"/>), or
    /// <see langword="null"/> for the newest the module offers.
    /// </param>
    public LowLevelPkcs11Library(string libraryPath, Version? maximumInterfaceVersion = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(libraryPath);
        _module = Pkcs11ModuleHandle.Load(libraryPath, maximumInterfaceVersion);
    }

    /// <summary>
    /// Binds to a statically-linked PKCS#11 implementation. The cryptoki symbols are expected to be
    /// linked into the host executable and exported from it, so <c>C_GetFunctionList</c> resolves
    /// against the entry-point module's own symbol table. All subsequent calls go through the
    /// returned function-pointer table, same as the dynamic-load path.
    /// </summary>
    /// <param name="maximumInterfaceVersion">The newest interface to bind, or <see langword="null"/> for the newest the module offers.</param>
    internal LowLevelPkcs11Library(Version? maximumInterfaceVersion = null)
        : this((out Version version) => LoadTable(IntPtr.Zero, maximumInterfaceVersion, out version), Pkcs11ModuleHandle.StaticallyLinked)
    {
    }

    /// <summary>
    /// Binds to a module whose exports come from <paramref name="resolveExport"/> rather than from a
    /// loaded library. This is the test seam: a test hands in a module built from managed
    /// <c>[UnmanagedCallersOnly]</c> functions, and every call then goes through the same loader,
    /// wrappers, pinning and struct packing as a real module.
    /// </summary>
    /// <param name="resolveExport">Maps an export name to its address, or <see cref="IntPtr.Zero"/> when absent.</param>
    /// <param name="maximumInterfaceVersion">The newest interface to bind, or <see langword="null"/> for the newest the module offers.</param>
    internal LowLevelPkcs11Library(Func<string, IntPtr> resolveExport, Version? maximumInterfaceVersion = null)
        : this((out Version version) => LoadTable(resolveExport, maximumInterfaceVersion, out version), resolveExport.Target ?? resolveExport)
    {
    }

    // identity: which module this is, so two bindings of the same one share its Cryptoki state. A test
    // module is identified by the object whose method resolves its exports.
    private LowLevelPkcs11Library(Pkcs11ModuleHandle.TableBinder bind, object identity)
    {
        _module = Pkcs11ModuleHandle.Bind(bind, identity);
    }

    /// <summary>
    /// True when the loaded PKCS#11 library exposes the v3.0 message-based AEAD
    /// functions (C_MessageEncryptInit / C_EncryptMessage / C_MessageEncryptFinal +
    /// matching Decrypt variants). False on v2.40 libraries.
    /// </summary>
    public bool IsMessageApiSupported => (ApiSet & Pkcs11ApiSet.MessageEncryption) != 0;

    /// <summary>
    /// The version of the interface the module was bound through: 3.2, 3.1 or 3.0 for a table from
    /// <c>C_GetInterface</c>, 2.40 for the one from <c>C_GetFunctionList</c>. See <see cref="Pkcs11Library.InterfaceVersion"/>.
    /// </summary>
    public Version InterfaceVersion => _module.InterfaceVersion;

    /// <summary>The v3.x function groups present in the bound table. See <see cref="Pkcs11Library.ApiSet"/>.</summary>
    public Pkcs11ApiSet ApiSet => _module.ApiSet;

    /// <summary>
    /// Refuses, before the module, a call that goes through <paramref name="functions"/> when the bound table has a
    /// NULL slot for one of them: the module could only have answered <c>CKR_FUNCTION_NOT_SUPPORTED</c>, possibly after
    /// the call's earlier functions had started an operation.
    /// </summary>
    /// <param name="group">The group the functions belong to, for <see cref="Exceptions.Pkcs11NotSupportedException.RequiredApi"/>.</param>
    /// <param name="functions">The v3.x functions the call goes through, by their <c>C_</c> names.</param>
    /// <exception cref="Exceptions.Pkcs11NotSupportedException">A slot of <paramref name="functions"/> is NULL; it names the first.</exception>
    internal void ThrowIfNotSupported(Pkcs11ApiSet group, params ReadOnlySpan<string> functions)
    {
        foreach (string function in functions)
        {
            if (!IsBound(function))
                throw Exceptions.Pkcs11NotSupportedException.MissingApi(group, function, InterfaceVersion);
        }
    }

    // Whether the table has the v3.x function named: the functions a call is refused for when absent.
    private unsafe bool IsBound(string function) => function switch
    {
        nameof(CryptokiTable.C_GetInterfaceList) => _module.Table.C_GetInterfaceList is not null,
        nameof(CryptokiTable.C_GetInterface) => _module.Table.C_GetInterface is not null,
        nameof(CryptokiTable.C_LoginUser) => _module.Table.C_LoginUser is not null,
        nameof(CryptokiTable.C_SessionCancel) => _module.Table.C_SessionCancel is not null,
        nameof(CryptokiTable.C_MessageEncryptInit) => _module.Table.C_MessageEncryptInit is not null,
        nameof(CryptokiTable.C_EncryptMessage) => _module.Table.C_EncryptMessage is not null,
        nameof(CryptokiTable.C_MessageEncryptFinal) => _module.Table.C_MessageEncryptFinal is not null,
        nameof(CryptokiTable.C_MessageDecryptInit) => _module.Table.C_MessageDecryptInit is not null,
        nameof(CryptokiTable.C_DecryptMessage) => _module.Table.C_DecryptMessage is not null,
        nameof(CryptokiTable.C_MessageDecryptFinal) => _module.Table.C_MessageDecryptFinal is not null,
        nameof(CryptokiTable.C_EncapsulateKey) => _module.Table.C_EncapsulateKey is not null,
        nameof(CryptokiTable.C_DecapsulateKey) => _module.Table.C_DecapsulateKey is not null,
        nameof(CryptokiTable.C_WrapKeyAuthenticated) => _module.Table.C_WrapKeyAuthenticated is not null,
        nameof(CryptokiTable.C_UnwrapKeyAuthenticated) => _module.Table.C_UnwrapKeyAuthenticated is not null,
        nameof(CryptokiTable.C_VerifySignatureInit) => _module.Table.C_VerifySignatureInit is not null,
        nameof(CryptokiTable.C_VerifySignature) => _module.Table.C_VerifySignature is not null,
        nameof(CryptokiTable.C_VerifySignatureUpdate) => _module.Table.C_VerifySignatureUpdate is not null,
        nameof(CryptokiTable.C_VerifySignatureFinal) => _module.Table.C_VerifySignatureFinal is not null,
        nameof(CryptokiTable.C_GetSessionValidationFlags) => _module.Table.C_GetSessionValidationFlags is not null,
        _ => throw new ArgumentOutOfRangeException(nameof(function), function, "Not a v3.x function the library guards."),
    };

    /// <summary>
    /// True when the module was bound through a v3.x interface table from <c>C_GetInterface</c>, false
    /// when through the v2.40 table from <c>C_GetFunctionList</c>. Every v3.x table carries
    /// <c>C_GetInterface</c> itself, which the module implements since the table came from it, and a
    /// v2.40 binding leaves every v3.x slot NULL.
    /// </summary>
    public unsafe bool IsBoundThroughV3Interface => _module.Table.C_GetInterface is not null;

    /// <summary>
    /// Whether <c>CKM_PKCS5_PBKD2</c> sends every slot of this module <c>CK_PKCS5_PBKD2_PARAMS</c>, whose
    /// <c>ulPasswordLen</c> is a pointer, rather than <c>CK_PKCS5_PBKD2_PARAMS2</c>, as configured;
    /// <see langword="null"/> to decide slot by slot (<see cref="Pbkdf2PasswordLengthByReferenceBySlot"/>).
    /// Set once, before any session exists.
    /// </summary>
    internal bool? Pbkdf2PasswordLengthByReference { get; set; }

    /// <summary>
    /// Per slot ID, whether <c>CKM_PKCS5_PBKD2</c> sends that slot <c>CK_PKCS5_PBKD2_PARAMS</c>. A cache
    /// only: a session decides the first time it derives on its slot and stores the answer here, so it
    /// is decided once per slot of a module binding.
    /// </summary>
    internal ConcurrentDictionary<ulong, bool> Pbkdf2PasswordLengthByReferenceBySlot { get; } = new();

    /// <summary>
    /// The (slot ID, mechanism) pairs whose single-part <c>C_Decrypt</c> has answered
    /// <c>CKR_BUFFER_TOO_SMALL</c> for a destination that then held the whole result: the module wants
    /// a buffer the size of the input, not of the output (SoftHSM 2.7's AEAD decrypt does). Once a pair
    /// is here, a destination shorter than the input goes straight to a scratch buffer, so the decrypt
    /// takes one call instead of two. Only ever added to: a wrong entry costs one pooled copy, not a
    /// wrong result. Keyed by slot because one library can front several modules (p11-kit).
    /// </summary>
    internal ConcurrentDictionary<(ulong Slot, CKM Mechanism), bool> DecryptWantsInputSizedOutput { get; } = new();

    /// <summary>
    /// True when the loaded PKCS#11 library exposes the v3.2 surface (ML-KEM
    /// encapsulate/decapsulate, authenticated wrap/unwrap, signature-only verify, and
    /// validation-flags inspection). False on v2.40 / v3.0 / v3.1 libraries.
    /// </summary>
    public bool IsV32ApiSupported => (ApiSet & V32Api) == V32Api;

    private const Pkcs11ApiSet V32Api =
        Pkcs11ApiSet.Kem | Pkcs11ApiSet.AuthenticatedWrap | Pkcs11ApiSet.VerifySignature | Pkcs11ApiSet.ValidationFlags;

    /// <summary>
    /// Asks for <c>C_Finalize</c> on the module's last release instead of now. A call still in flight, or
    /// a session still open, holds a reference, so the module is finalized only once nothing is using it.
    /// Has no effect unless <c>C_Initialize</c> through this library succeeded.
    /// </summary>
    public void FinalizeOnLastRelease() => _module.FinalizeOnRelease();

    /// <summary>
    /// Releases this library's reference on the module. Calls that begin afterwards throw
    /// <see cref="ObjectDisposedException"/>; one already in flight completes, and the module is
    /// finalized (if requested) and unmapped when it, and every session, has released its reference.
    /// </summary>
    public void Dispose() => _module.Dispose();
}
