using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

/// <summary>
/// A <see cref="FakeModule"/> for tests that drive a <see cref="Pkcs11SessionCore"/> directly: it accepts
/// <c>C_CloseSession</c>, and <see cref="CreateSession"/> opens a session over the module through the real
/// loader and wrappers. A test overrides only the functions its scenario calls; any other is absent, so the
/// session sees <c>CKR_FUNCTION_NOT_SUPPORTED</c> for it.
/// </summary>
/// <remarks>
/// Dispose the session before the module (declare the module first): the module disposes the library the
/// session calls through.
/// </remarks>
internal abstract class SessionTestModule : FakeModule
{
    private LowLevelPkcs11Library? _lowLevel;
    private Pkcs11Library? _library;

    protected SessionTestModule()
    {
    }

    /// <summary>A module whose one interface is the v3.<paramref name="interfaceMinor"/> table; see <see cref="FakeModule(byte)"/>.</summary>
    protected SessionTestModule(byte interfaceMinor)
        : base(interfaceMinor)
    {
    }

    /// <summary>The cap <see cref="LowLevel"/> binds with; <see langword="null"/> (the default) for none.</summary>
    protected virtual Version? MaximumInterfaceVersion => null;

    /// <summary>This module bound through the real loader, once; disposed with the module.</summary>
    public LowLevelPkcs11Library LowLevel => _lowLevel ??= LoadLowLevel(MaximumInterfaceVersion);

    /// <summary>
    /// This module loaded and initialized as an application loads it, once, for what needs a
    /// <see cref="Pkcs11Library"/> (a <see cref="Pkcs11Slot"/>); disposed with the module.
    /// </summary>
    public Pkcs11Library Library => _library ??= Load();

    /// <summary>A session on a slot of this module (0 unless given), as the library would hand out after <c>C_OpenSession</c>.</summary>
    /// <param name="sessionId">The session's handle; a fresh one that routes to this module when omitted.</param>
    /// <param name="loggerFactory">Passed to the session.</param>
    /// <param name="policy">
    /// The session's policy; when omitted, <see cref="CryptoPolicy.Recommended"/>, or for a module that answers no
    /// attributes <see cref="TestPolicies.RecommendedWithoutKeyInspection"/> (see <see cref="FakeModule.DefaultPolicy"/>).
    /// </param>
    /// <param name="slotId">The slot the session was opened on.</param>
    public Pkcs11SessionCore CreateSession(ulong? sessionId = null, ILoggerFactory? loggerFactory = null, ICryptoPolicy? policy = null,
        ulong slotId = 0)
        => new(LowLevel, (NativeCULong)slotId, sessionId ?? (ulong)NewSessionHandle(), loggerFactory, policy ?? DefaultPolicy);

    protected override CKR C_CloseSession(NativeCULong session) => CKR.CKR_OK;

    protected override void Disposing()
    {
        _library?.Dispose();
        _lowLevel?.Dispose();
    }
}
