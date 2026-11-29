using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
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
    public LowLevelPkcs11Library(string libraryPath)
    {
        EnsureCkUlongWidthMatchesPlatform();
        ArgumentException.ThrowIfNullOrEmpty(libraryPath);
        _module = Pkcs11ModuleHandle.Load(libraryPath);
    }

    /// <summary>
    /// Binds to a statically-linked PKCS#11 implementation. The cryptoki symbols are expected to be
    /// linked into the host executable and exported from it, so <c>C_GetFunctionList</c> resolves
    /// against the entry-point module's own symbol table. All subsequent calls go through the
    /// returned function-pointer table, same as the dynamic-load path.
    /// </summary>
    internal LowLevelPkcs11Library()
        : this(() => LoadTable(IntPtr.Zero), Pkcs11ModuleHandle.StaticallyLinked)
    {
    }

    /// <summary>
    /// Binds to a module whose exports come from <paramref name="resolveExport"/> rather than from a
    /// loaded library. This is the test seam: a test hands in a module built from managed
    /// <c>[UnmanagedCallersOnly]</c> functions, and every call then goes through the same loader,
    /// wrappers, pinning and struct packing as a real module.
    /// </summary>
    /// <param name="resolveExport">Maps an export name to its address, or <see cref="IntPtr.Zero"/> when absent.</param>
    internal LowLevelPkcs11Library(Func<string, IntPtr> resolveExport)
        : this(() => LoadTable(resolveExport), resolveExport.Target ?? resolveExport)
    {
    }

    // identity: which module this is, so two bindings of the same one share its Cryptoki state. A test
    // module is identified by the object whose method resolves its exports.
    private LowLevelPkcs11Library(Func<CryptokiTable> bind, object identity)
    {
        EnsureCkUlongWidthMatchesPlatform();
        _module = Pkcs11ModuleHandle.Bind(bind, identity);
    }

    /// <summary>
    /// Verifies the resolved build's CK_ULONG width (<see cref="NativeCULong"/>) matches the
    /// host's native CK_ULONG: 4 bytes on Windows (LLP64), the pointer width on Unix (LP64/ILP32).
    /// KerckhoffsLabs.Runtime.InteropServices ships <see cref="NativeCULong"/> as <see langword="nuint"/> in its
    /// <c>lib/net10.0</c> assembly and as <see langword="uint"/> in its <c>runtimes/win-x64</c> and
    /// <c>runtimes/win-arm64</c> assets, so 64-bit Windows running the <c>lib</c> assembly (8 bytes)
    /// would silently mis-marshal every CK_ULONG-bearing struct. Fail loudly instead: the
    /// runtime-specific asset was not resolved.
    /// </summary>
    private static void EnsureCkUlongWidthMatchesPlatform()
    {
        int expected = OperatingSystem.IsWindows() ? sizeof(uint) : IntPtr.Size;
        // Unsafe.SizeOf, not Marshal.SizeOf: what can mis-marshal is the by-value CK_ULONG in the
        // delegate* unmanaged[Cdecl] signatures, and [assembly: DisableRuntimeMarshalling] makes those
        // use the blittable layout. NativeCULong wraps a single primitive so the two sizes agree, but
        // this guard should measure the layout that actually crosses the boundary.
        int actual = Unsafe.SizeOf<NativeCULong>();
        ThrowIfWidthMismatch(actual, expected);
    }

    /// <summary>
    /// The actual throw condition behind <see cref="EnsureCkUlongWidthMatchesPlatform"/>, split out
    /// as a pure function so the mismatch branch is testable without an actually-mismatched build:
    /// a correctly-built test run can never observe <paramref name="actual"/> != <paramref name="expected"/>
    /// from <see cref="EnsureCkUlongWidthMatchesPlatform"/> itself.
    /// </summary>
    internal static void ThrowIfWidthMismatch(int actual, int expected)
    {
        if (actual != expected)
        {
            throw new PlatformNotSupportedException(
                $"CK_ULONG width mismatch: NativeCULong is {actual} bytes but the native CK_ULONG on " +
                $"this platform is {expected} bytes. The runtime-specific KerckhoffsLabs.Runtime.InteropServices " +
                "assembly for this platform was not loaded. Deploy the application's .deps.json with it, or " +
                "restore and publish with a RuntimeIdentifier, and check that no version of " +
                "KerckhoffsLabs.Runtime.InteropServices older than 1.2.0 is referenced or overrides it.");
        }
    }

    /// <summary>
    /// True when the loaded PKCS#11 library exposes the v3.0 message-based AEAD
    /// functions (C_MessageEncryptInit / C_EncryptMessage / C_MessageEncryptFinal +
    /// matching Decrypt variants). False on v2.40 libraries.
    /// </summary>
    public unsafe bool IsMessageApiSupported
        => _module.Table.C_MessageEncryptInit is not null
           && _module.Table.C_EncryptMessage is not null
           && _module.Table.C_MessageEncryptFinal is not null
           && _module.Table.C_MessageDecryptInit is not null
           && _module.Table.C_DecryptMessage is not null
           && _module.Table.C_MessageDecryptFinal is not null;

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
    public unsafe bool IsV32ApiSupported
        => _module.Table.C_EncapsulateKey is not null
           && _module.Table.C_DecapsulateKey is not null
           && _module.Table.C_WrapKeyAuthenticated is not null
           && _module.Table.C_UnwrapKeyAuthenticated is not null
           && _module.Table.C_VerifySignatureInit is not null
           && _module.Table.C_VerifySignature is not null
           && _module.Table.C_GetSessionValidationFlags is not null;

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
