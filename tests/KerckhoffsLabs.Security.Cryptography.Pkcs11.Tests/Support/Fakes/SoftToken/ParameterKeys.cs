using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

/// <summary>
/// A session over a fake module plus keys with chosen object handles, for tests that marshal
/// key-valued mechanism parameters and assert the handle that lands in the struct. The keys are built
/// through the internal <c>Pkcs11Key</c> constructor, so no token operation is needed, and
/// <see cref="NewScope"/> binds the call scope to this session. The keys resolve against any session of the same
/// token (<see cref="OtherSession"/>), and are refused through one of another token (<see cref="OtherToken"/>).
/// </summary>
internal sealed class ParameterKeys : IDisposable
{
    private readonly Pkcs11Library _library;
    private readonly bool _ownsLibrary;
    private readonly ulong _slotId;
    private ulong _lastSessionId;

    public ParameterKeys(ICryptoPolicy? policy = null)
        : this(new AttributeResponseModule(_ => (CKR.CKR_ATTRIBUTE_TYPE_INVALID, null)).Load(), ownsLibrary: true, sessionId: 1, slotId: 0, policy)
    {
        _lastSessionId = 1;
    }

    private ParameterKeys(Pkcs11Library library, bool ownsLibrary, ulong sessionId, ulong slotId, ICryptoPolicy? policy)
    {
        _library = library;
        _ownsLibrary = ownsLibrary;
        _slotId = slotId;
        var lowLevel = library.LowLevelLibrary!;
        var slot = new Pkcs11Slot(library, slotId);
        var session = new Pkcs11SessionCore(lowLevel, (NativeCULong)slotId, sessionId, policy: policy);
        Session = new Pkcs11Session(library, slot, session);
    }

    public Pkcs11Session Session { get; }

    /// <summary>
    /// Another session of the same token, on the same module (only one fake module may be alive at
    /// a time), for keys that belong to a different session. Dispose it before this one.
    /// </summary>
    public ParameterKeys OtherSession(ICryptoPolicy? policy = null)
        => new(_library, ownsLibrary: false, sessionId: ++_lastSessionId, _slotId, policy);

    /// <summary>
    /// A session of another token (another slot) of the same module, for keys whose handles mean nothing through this
    /// session. Dispose it before this one.
    /// </summary>
    public ParameterKeys OtherToken(ICryptoPolicy? policy = null)
        => new(_library, ownsLibrary: false, sessionId: ++_lastSessionId, _slotId + 1, policy);

    /// <summary>A scope for a call made on this session.</summary>
    public MechanismParameterScope NewScope() => new SessionParameterScope(Session.Core);

    /// <summary>
    /// A scope for a key derivation on this session, carrying the secure defaults the session would
    /// have prepared for each SP 800-108 additional derived key.
    /// </summary>
    public MechanismParameterScope NewDeriveScope(IReadOnlyList<IReadOnlyList<ObjectAttribute>> additionalDerivedKeyDefaults)
        => new SessionParameterScope(Session.Core) { AdditionalDerivedKeyDefaults = additionalDerivedKeyDefaults };

    /// <summary>A secret key whose single object has handle <paramref name="handle"/>.</summary>
    public Pkcs11Key Secret(ulong handle) => Key(handle, 0, CKK.CKK_GENERIC_SECRET);

    /// <summary>A key pair with the given private- and public-object handles.</summary>
    public Pkcs11Key Pair(ulong privateHandle, ulong publicHandle) => Key(privateHandle, publicHandle, CKK.CKK_EC_MONTGOMERY);

    /// <summary>A public key with no private half on the token.</summary>
    public Pkcs11Key PublicOnly(ulong publicHandle) => Key(0, publicHandle, CKK.CKK_EC_MONTGOMERY);

    private Pkcs11Key Key(ulong privateHandle, ulong publicHandle, CKK keyType) => new(
        Session,
        privateHandle: new ObjectHandle(privateHandle),
        publicHandle: new ObjectHandle(publicHandle),
        keyType: keyType,
        label: null,
        id: []);

    public void Dispose()
    {
        Session.Dispose();
        if (_ownsLibrary)
            _library.Dispose();
    }
}
