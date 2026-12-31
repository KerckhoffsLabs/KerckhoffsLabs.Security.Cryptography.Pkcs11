using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.KeyMaterial;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// Handle wrapper over a PKCS#11 key object. Carries the session it belongs to, the
/// private and/or public handles, and the cached identifying metadata (label, ID, key
/// type). Mechanism-level operations (Sign, Verify, Encrypt, Decrypt, Wrap, Unwrap,
/// Derive) delegate through that session.
/// </summary>
/// <remarks>
/// <para>
/// Instances are produced by <see cref="Pkcs11Session"/> factory methods
/// (<c>OpenKey</c>, <c>GenerateKey</c>, <c>ImportKey</c>). A key never owns its session or
/// library: their lifetimes stay with whoever opened them. The <see langword="internal"/> constructor
/// remains visible to the test assembly via <c>InternalsVisibleTo</c>.
/// </para>
/// <para>
/// Asymmetric keys may carry both a private and a public handle or only one. A key opened or
/// found through one half is paired with the other half (same <c>CKA_ID</c> and
/// <c>CKA_KEY_TYPE</c>) the first time an operation needs it, not when it is opened: a listing of
/// many keys then costs no searches for halves nobody uses. A public-only key has
/// <c>privateHandle == ObjectHandle.Invalid</c>; a private-only key on a token without a stored
/// <c>CKO_PUBLIC_KEY</c> companion has <c>publicHandle == ObjectHandle.Invalid</c>.
/// </para>
/// <para>
/// <b>Disposal never destroys token state.</b> <c>Dispose</c> releases the managed wrapper only;
/// <c>Destroy</c> is the only member that calls
/// <c>C_DestroyObject</c>. The two are kept apart deliberately: whether a handle refers to a
/// short-lived session object or to a persistent key is decided at creation by <c>CKA_TOKEN</c> —
/// a runtime template attribute, or the <c>persistOnToken</c> argument of the session factories —
/// so the wrapper cannot tell the two apart. Destroying when it should not is irreversible loss of
/// key material; failing to destroy a session object costs nothing, because PKCS#11 collects those
/// at <c>C_CloseSession</c>. Given that asymmetry, disposal stays inert and destruction stays
/// explicit.
/// </para>
/// <para>
/// After its own <see cref="Destroy"/> completes, a key is spent like a disposed one: every member that
/// would reach the token throws <see cref="ObjectDisposedException"/> rather than send a handle the
/// module may have given to another object.
/// </para>
/// <para>
/// <b>Private keys and logout.</b> A half that is a private object (<c>CKA_PRIVATE</c>: a private or secret key,
/// as a rule) is tied to the token login it was found or made under, through whichever session. When that login
/// ends (its last holder is disposed, or the module reports it gone), PKCS#11 invalidates its handle for good, even
/// after a new login: every member that would send it (<see cref="Sign"/>, <see cref="Decrypt"/>, ...) throws
/// <see cref="Exceptions.Pkcs11LoginEndedException"/> before the handle reaches the module. A public half is unaffected, so <see cref="Verify"/> and
/// <see cref="Encrypt"/> through it keep working. Open the key again under the new login to sign or decrypt.
/// </para>
/// </remarks>
public sealed partial class Pkcs11Key : IDisposable
{
    private readonly Pkcs11Session _session;
    // The halves known so far. Read them only through PrivateHandle and PublicHandle, which look up
    // a pending companion first.
    private ObjectHandle _knownPrivateHandle;
    private ObjectHandle _knownPublicHandle;
    private bool _companionPending;
    private readonly CKK _keyType;
    private readonly byte[] _id;
    private bool _disposed;
    private bool _destroyed;

    // For each half that is a private object (CKA_PRIVATE), the login state it was found or made under (see
    // PrivateObjectLogin); null for a half that is public, or not known yet. C_Logout invalidates only private
    // handles, so each half is checked on its own when it is selected for a call. Set at construction, and when the
    // other half is found later (under the session's lease); a reference, so a read never tears.
    private HalfLogin? _privateHalfLogin;
    private HalfLogin? _publicHalfLogin;

    private sealed record HalfLogin(LoginStamp Stamp);

    internal Pkcs11Key(
        Pkcs11Session session,
        ObjectHandle privateHandle,
        ObjectHandle publicHandle,
        CKK keyType,
        string? label,
        byte[] id,
        bool companionPending = false)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (privateHandle.IsInvalid && publicHandle.IsInvalid)
            throw new ArgumentException(
                "Pkcs11Key must carry at least one valid handle.",
                nameof(privateHandle));

        _session = session;
        _knownPrivateHandle = privateHandle;
        _knownPublicHandle = publicHandle;
        _companionPending = companionPending && (privateHandle.IsInvalid || publicHandle.IsInvalid);
        _keyType = keyType;
        Label = label;
        _id = id ?? [];
    }

    /// <summary>
    /// Ties each half that is a private object to the login state it was found or made under (see
    /// <see cref="PrivateObjectLogin"/>). Called once, by the session that built the key, before the key is handed out.
    /// </summary>
    /// <param name="privateHalfIsPrivate">Whether the private-key or secret-key half is a private object.</param>
    /// <param name="publicHalfIsPrivate">Whether the public-key half is a private object.</param>
    /// <param name="loginStamp">The token's login state when the halves were found or made.</param>
    /// <returns>This key.</returns>
    internal Pkcs11Key WithLoginStamp(bool privateHalfIsPrivate, bool publicHalfIsPrivate, LoginStamp loginStamp)
    {
        _privateHalfLogin = privateHalfIsPrivate && !_knownPrivateHandle.IsInvalid ? new HalfLogin(loginStamp) : null;
        _publicHalfLogin = publicHalfIsPrivate && !_knownPublicHandle.IsInvalid ? new HalfLogin(loginStamp) : null;
        return this;
    }

    /// <summary>
    /// Whether a half this key carries is a private object (<c>CKA_PRIVATE</c>, or by class when the token does not
    /// report it): that half is then usable only while the login it was found or made under lasts.
    /// </summary>
    internal bool IsPrivate => Volatile.Read(ref _privateHalfLogin) is not null || Volatile.Read(ref _publicHalfLogin) is not null;

    /// <summary>
    /// The generation of the token login this key's private object was found or made under (see
    /// <see cref="LoginStamp"/>); the private-key or secret-key half's when both are private.
    /// </summary>
    internal long LoginGeneration
        => (Volatile.Read(ref _privateHalfLogin) ?? Volatile.Read(ref _publicHalfLogin))?.Stamp.Generation ?? 0;

    /// <summary>The PKCS#11 key type (e.g. <see cref="CKK.CKK_AES"/>, <see cref="CKK.CKK_RSA"/>).</summary>
    public CKK KeyType => _keyType;

    /// <summary>
    /// The key's size in bits, or <see langword="null"/> when the key type has no single size or the
    /// token doesn't expose it. Read from the token on first access and cached: a key's size never changes.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><see cref="CKK.CKK_EC"/>: the curve's field size from the library's
    /// <see cref="Pkcs11LibraryOptions.CurveCatalog"/>; <see langword="null"/> for a curve it doesn't list
    /// (a coordinate's byte length is not a bit size: prime239v1 is 239 bits in 30 bytes).</item>
    /// <item><see cref="CKK.CKK_RSA"/>: <c>CKA_MODULUS_BITS</c>, else the bit length of <c>CKA_MODULUS</c>.</item>
    /// <item>Secret keys: <c>CKA_VALUE_LEN</c> × 8 when the token exposes it.</item>
    /// <item><see cref="CKK.CKK_DSA"/>: the bit length of <c>CKA_PRIME</c>.</item>
    /// <item>Other asymmetric types (DH, EdDSA, X25519/X448, ML-DSA, ML-KEM, SLH-DSA, ...): <see langword="null"/>.</item>
    /// </list>
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_GetAttributeValue</c> call; nothing is cached then.</exception>
    public int? KeySize
    {
        get
        {
            ThrowIfUnusable();
            // One int, so a racing reader sees either "not read" or the final answer; both readers
            // compute the same value.
            int bits = _keySizeBits;
            if (bits == KeySizeNotRead)
            {
                using var use = Use();
                _keySizeBits = bits = ReadKeySizeBits() ?? KeySizeUnknown;
            }
            return bits == KeySizeUnknown ? null : bits;
        }
    }

    /// <summary>
    /// Whether the token wants the PIN again for each use of this key: <c>CKA_ALWAYS_AUTHENTICATE</c> on its private
    /// key (PKCS#11 v3.2 private_key_objects.md). Read once, on first access or first sign or decrypt, and cached.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <see langword="false"/> for a secret key or a key with no private half (the attribute exists only on private
    /// keys, so neither is read), and when the token does not report the attribute or it cannot be read.
    /// </para>
    /// <para>
    /// When <see langword="true"/>, every sign and decrypt with the key re-authenticates inside the operation with
    /// the PIN from its session's <see cref="Pkcs11Session.ContextAuthentication"/>, and is refused before it starts
    /// when that is <see langword="null"/>. See <see cref="ContextAuthentication"/>.
    /// </para>
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The key is disposed or destroyed.</exception>
    /// <exception cref="Pkcs11LoginEndedException">On the first read, the login its private key was found under has ended.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_GetAttributeValue</c> call; nothing is cached then.</exception>
    public bool AlwaysAuthenticate
    {
        get
        {
            ThrowIfUnusable();
            if (Volatile.Read(ref _alwaysAuthenticate) is var known && known != AlwaysAuthenticateNotRead)
                return known == 1;
            using var use = Use();
            return NeedsContextLogin;
        }
    }

    // The context login for a sign or decrypt with this key, or null when it needs none: called before the operation's
    // lease, so the PIN callback runs outside every session lock and is not counted on the token's operation gate
    // (see ContextLogin). The caller disposes it, which zeroes the PIN.
    private ContextLogin? PrepareContextLogin()
        => AlwaysAuthenticate ? ContextLogin.Prepare(this, _session.Core.ContextAuthentication, _session.Library.RefusedPinLifetime) : null;

    private const int AlwaysAuthenticateNotRead = -1;
    private int _alwaysAuthenticate = AlwaysAuthenticateNotRead;

    /// <summary>
    /// <see cref="AlwaysAuthenticate"/>, read under the key's lease, on the private half through
    /// <see cref="PrivateHandle"/>, so a private key whose login has ended is refused here as everywhere else.
    /// </summary>
    internal bool NeedsContextLogin
    {
        get
        {
            int known = Volatile.Read(ref _alwaysAuthenticate);
            if (known != AlwaysAuthenticateNotRead)
                return known == 1;
            bool value = ReadAlwaysAuthenticate();
            Volatile.Write(ref _alwaysAuthenticate, value ? 1 : 0);
            return value;
        }
    }

    private bool ReadAlwaysAuthenticate()
    {
        if (!IsAsymmetricKeyType(_keyType))
            return false;
        ObjectHandle handle = PrivateHandle;
        if (handle.IsInvalid)
            return false;

        // One call into a one-byte buffer. An attribute the key lacks or will not reveal reads as false, as the generic
        // read below decodes it; the answer is kept on the key, so anything else (an error, a value that is not one
        // CK_BBOOL long) goes to the generic read, which reports it as before rather than remembering a guess.
        CKR rv = _session.Core.ReadBool(handle, CKA.CKA_ALWAYS_AUTHENTICATE, out bool? value);
        if (value is { } read)
            return read;
        if (rv is CKR.CKR_ATTRIBUTE_TYPE_INVALID or CKR.CKR_ATTRIBUTE_SENSITIVE)
            return false;
        using var attrs = _session.Core.GetAttributeValue(handle, [CKA.CKA_ALWAYS_AUTHENTICATE]);
        return Decode(attrs[0], static a => a.GetValueAsBool(), false);
    }

    private const int KeySizeNotRead = -1;
    private const int KeySizeUnknown = 0;
    private int _keySizeBits = KeySizeNotRead;

    private int? ReadKeySizeBits() => _keyType switch
    {
        CKK.CKK_EC => ReadEcKeySizeBits(),
        CKK.CKK_RSA => ReadRsaKeySizeBits(),
        CKK.CKK_DSA => ReadDsaKeySizeBits(),
        CKK.CKK_DH or CKK.CKK_X9_42_DH or CKK.CKK_EC_MONTGOMERY or CKK.CKK_KEA or CKK.CKK_GOSTR3410 => null,
        var t when IsAsymmetricKeyType(t) => null,
        _ => ReadSecretKeySizeBits(),
    };

    // The curve's field size from the library's catalog; null for a curve it doesn't list.
    private int? ReadEcKeySizeBits() => ReadEcCurve()?.FieldSizeBits;

    // CKA_MODULUS_BITS, else the bit length of CKA_MODULUS: also when CKA_MODULUS_BITS is too large for an
    // int, which no key's is. Without a public half these are the private one's, so its modulus is kept
    // for decryption.
    private int? ReadRsaKeySizeBits()
    {
        bool privateHalf = PublicHandle.IsInvalid;
        using var attrs = GetAttributeValue(CKA.CKA_MODULUS_BITS, CKA.CKA_MODULUS);
        if (privateHalf && !attrs[1].CannotBeRead)
            KeepRsaModulus(attrs[1].GetValueAsByteArray());
        if (!attrs[0].CannotBeRead && attrs[0].GetValueAsUlong() is var bits and <= int.MaxValue)
            return (int)bits;
        return attrs[1].CannotBeRead ? null : BitLength(attrs[1].GetValueAsByteArray());
    }

    // The bit length of CKA_PRIME: PKCS#11 has no CKA_PRIME_BITS (unlike RSA's CKA_MODULUS_BITS).
    private int? ReadDsaKeySizeBits()
    {
        using var attrs = GetAttributeValue(CKA.CKA_PRIME);
        return attrs[0].CannotBeRead ? null : BitLength(attrs[0].GetValueAsByteArray());
    }

    // CKA_VALUE_LEN, in bytes, as bits.
    private int? ReadSecretKeySizeBits()
    {
        using var attrs = GetAttributeValue(CKA.CKA_VALUE_LEN);
        if (attrs[0].CannotBeRead)
            return null;
        return attrs[0].GetValueAsUlong() is var bytes and <= int.MaxValue / 8 ? (int)bytes * 8 : null;
    }

    /// <summary>
    /// The curve of an EC key as the library's <see cref="Pkcs11LibraryOptions.CurveCatalog"/> describes it,
    /// read from <c>CKA_EC_PARAMS</c>; <see langword="null"/> when that can't be read, is not a DER-encoded
    /// named-curve OID, or names a curve the catalog doesn't list. Not cached.
    /// </summary>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_GetAttributeValue</c> call.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    public Pkcs11CurveInfo? ReadEcCurve()
    {
        using var attrs = GetAttributeValue(CKA.CKA_EC_PARAMS);
        if (attrs[0].CannotBeRead)
            return null;
        try
        {
            string oid = Pkcs11ECCurve.FromEcParams(attrs[0].GetValueAsByteArray()).Oid!;
            return _session.Library.CurveCatalog.TryGetByOid(oid, out Pkcs11CurveInfo? curve) ? curve : null;
        }
        catch (ArgumentException)
        {
            return null; // not a DER-encoded named-curve OID
        }
    }

    // Bit length of a big-endian unsigned integer, ignoring leading zero bytes.
    private static int? BitLength(ReadOnlySpan<byte> value)
    {
        value = TrimLeadingZeros(value);
        if (value.IsEmpty)
            return null;
        return (value.Length - 1) * 8 + 32 - System.Numerics.BitOperations.LeadingZeroCount((uint)value[0]);
    }

    // A big-endian unsigned integer without its leading zero bytes; empty for zero.
    private static ReadOnlySpan<byte> TrimLeadingZeros(ReadOnlySpan<byte> value)
    {
        int i = value.IndexOfAnyExcept((byte)0);
        return i < 0 ? [] : value[i..];
    }

    /// <summary>The key's CKA_LABEL, or <see langword="null"/> if not set on the token.</summary>
    public string? Label { get; }

    /// <summary>The key's CKA_ID. Returns an empty span if not set on the token.</summary>
    public ReadOnlySpan<byte> Id => _id;

    /// <summary>
    /// Returns <see langword="true"/> when the token backing this key advertises support for the given
    /// mechanism. Convenience for adapter logic that picks between a combined-hash mechanism and a
    /// hash-then-sign fallback. The answer is probed from the token once and cached on the session.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Thrown if another thread is currently inside an operation on the underlying session. The
    /// probe is a session operation like any other; use a separate session per thread.
    /// </exception>
    /// <exception cref="ObjectDisposedException">
    /// Thrown when the underlying session has been disposed — including when the answer is already
    /// cached, since a cached capability describes a session that no longer exists.
    /// </exception>
    public bool SupportsMechanism(CKM mechanism) => _session.Core.SupportsMechanism(mechanism);

    /// <summary>
    /// <see cref="SupportsMechanism(CKM)"/>, and the token's C_GetMechanismInfo flags for the mechanism
    /// include every <c>CKF_*</c> operation in <paramref name="requiredFlags"/> when it reports them.
    /// </summary>
    /// <remarks>
    /// A token can list a mechanism for some operations only: <c>CKM_AES_KEY_WRAP_KWP</c> for <c>C_WrapKey</c>
    /// but not <c>C_Encrypt</c>, for example. When <c>C_GetMechanismInfo</c> fails, the flags are unknown and
    /// the listing alone decides, as for <see cref="SupportsMechanism(CKM)"/>. Answers are cached per mechanism
    /// on the session.
    /// </remarks>
    /// <param name="mechanism">The mechanism.</param>
    /// <param name="requiredFlags">The <see cref="CKF"/> operation flags the mechanism must allow, such as
    /// <see cref="CKF.CKF_ENCRYPT"/> or <see cref="CKF.CKF_DIGEST"/>, combined with <c>|</c>.</param>
    /// <exception cref="InvalidOperationException">
    /// Thrown if another thread is currently inside an operation on the underlying session.
    /// </exception>
    /// <exception cref="ObjectDisposedException">Thrown when the underlying session has been disposed.</exception>
    public bool SupportsMechanism(CKM mechanism, ulong requiredFlags) => _session.Core.SupportsMechanism(mechanism, requiredFlags);

    /// <summary>
    /// Reads the requested attribute values from this key. Uses the public-key handle for
    /// asymmetric keys when it is available (matching the rule <see cref="Encrypt"/> follows), and
    /// the private-key handle otherwise — covering both public-companion key pairs and private-only
    /// keys that carry their own attributes.
    /// </summary>
    /// <remarks>
    /// On a key pair this reads the <b>public</b> key: <c>CKA_CLASS</c> is <c>CKO_PUBLIC_KEY</c>,
    /// <c>CKA_SIGN</c> and <c>CKA_SENSITIVE</c> are not the private key's. To read the private key's
    /// attributes (whether it is sensitive, extractable, may sign, …), name the object with
    /// <see cref="GetAttributeValue(KeyHandlePart, ReadOnlySpan{CKA})"/>.
    /// </remarks>
    /// <param name="types">CKA types to read.</param>
    /// <returns>The attribute values, in the same order as <paramref name="types"/>. Attributes the
    /// token does not expose come back with <see cref="ObjectAttribute.CannotBeRead"/> set. The list
    /// owns the values: dispose it (a <see langword="using"/> will do) to release and zeroize their buffers.</returns>
    /// <exception cref="ObjectDisposedException">Thrown when the key has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="types"/> is empty.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key exposes no readable handle; otherwise propagated from the underlying <c>C_GetAttributeValue</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public ReadOnlyDisposableList<ObjectAttribute> GetAttributeValue(params ReadOnlySpan<CKA> types)
    {
        using var use = Use();

        ObjectHandle handle = (IsAsymmetricKeyType(_keyType) && !PublicHandle.IsInvalid)
            ? PublicHandle
            : PrivateHandle;

        if (handle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.GetAttributeValue (no readable handle)");

        return _session.Core.GetAttributeValue(handle, types);
    }

    /// <summary>
    /// Reads the requested attribute values from one of this key's token objects: the private-key object
    /// of a key pair (or the single object of a secret key), or the public-key object of a key pair.
    /// </summary>
    /// <remarks>
    /// A key pair is two PKCS#11 objects with attributes of their own. Read the private key's
    /// <c>CKA_SENSITIVE</c>, <c>CKA_EXTRACTABLE</c> or <c>CKA_SIGN</c> with <see cref="KeyHandlePart.Private"/>;
    /// <see cref="GetAttributeValue(ReadOnlySpan{CKA})"/> reads the public key whenever the pair has one.
    /// </remarks>
    /// <param name="part">Which object to read.</param>
    /// <param name="types">CKA types to read.</param>
    /// <returns>The attribute values, in the same order as <paramref name="types"/>. Attributes the
    /// token does not expose come back with <see cref="ObjectAttribute.CannotBeRead"/> set. The list
    /// owns the values: dispose it (a <see langword="using"/> will do) to release and zeroize their buffers.</returns>
    /// <exception cref="ObjectDisposedException">Thrown when the key has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="part"/> is not a defined <see cref="KeyHandlePart"/> member.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="types"/> is empty.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key has no object of that
    /// kind (a public part of a secret key, or a private part of a public-only key); otherwise propagated from the
    /// underlying <c>C_GetAttributeValue</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public ReadOnlyDisposableList<ObjectAttribute> GetAttributeValue(KeyHandlePart part, params ReadOnlySpan<CKA> types)
    {
        using var use = Use();

        ObjectHandle handle = part switch
        {
            KeyHandlePart.Private => PrivateHandle,
            KeyHandlePart.Public => PublicHandle,
            _ => throw new ArgumentOutOfRangeException(nameof(part), part, "Not a defined KeyHandlePart member."),
        };

        if (handle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                part == KeyHandlePart.Private
                    ? "Pkcs11Key.GetAttributeValue (the key has no private-key or secret-key object)"
                    : "Pkcs11Key.GetAttributeValue (the key has no public-key object)");

        return _session.Core.GetAttributeValue(handle, types);
    }

    /// <summary>
    /// What an export policy judges about this key as the source of a secret read off the token: a KDF's base key
    /// (<see cref="KeyMaterialExportRequest.KdfBaseKey"/>) or an agreement's or decapsulation's private key
    /// (<see cref="KeyMaterialExportRequest.PrivateKey"/>), read off the secret or private object in one
    /// <c>C_GetAttributeValue</c>, never off a public companion. An attribute the token does not report, or a key with
    /// no secret or private object, reads as protected and persistent (<see cref="ExportKeyInfo.Unread"/>), so an
    /// unknown key never passes for an unprotected or ephemeral one.
    /// </summary>
    internal ExportKeyInfo ReadExportKeyInfo()
    {
        using var use = Use();
        ObjectHandle handle = PrivateHandle;
        if (handle.IsInvalid)
            return ExportKeyInfo.Unread;

        using var attrs = _session.Core.GetAttributeValue(handle,
            [CKA.CKA_KEY_TYPE, CKA.CKA_ID, CKA.CKA_LABEL, CKA.CKA_TOKEN, CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE]);
        return new ExportKeyInfo(
            KeyType: Decode(attrs[0], static a => (CKK?)(CKK)a.GetValueAsUlong(), null),
            Id: Decode(attrs[1], static a => (ReadOnlyMemory<byte>)a.GetValueAsByteArray(), ReadOnlyMemory<byte>.Empty),
            Label: Decode(attrs[2], static a => a.GetValueAsString(), null),
            Token: Decode(attrs[3], static a => a.GetValueAsBool(), true),
            AlwaysSensitive: Decode(attrs[4], static a => a.GetValueAsBool(), true),
            NeverExtractable: Decode(attrs[5], static a => a.GetValueAsBool(), true));
    }

    // An attribute the token does not report, or reports in a form that does not decode (a module that stops filling
    // the template at its first invalid attribute leaves the rest zero-length), reads as the fail-closed fallback.
    private static T Decode<T>(ObjectAttribute attribute, Func<ObjectAttribute, T> decode, T fallback)
    {
        if (attribute.CannotBeRead) return fallback;
        try
        {
            return decode(attribute);
        }
        catch (Pkcs11AttributeException)
        {
            return fallback;
        }
    }

    /// <summary>
    /// Opens this key's X.509 certificate: the certificate object with the same <c>CKA_ID</c>. Returns
    /// <see langword="null"/> when the key has no <c>CKA_ID</c> or no certificate has it. The caller owns
    /// the returned certificate.
    /// </summary>
    /// <remarks>
    /// The counterpart of <see cref="Pkcs11Certificate.GetPrivateKey"/>; certificates are stored with
    /// their key's id by <see cref="Pkcs11Session.ImportCertificate"/>.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="Pkcs11AmbiguousObjectException">More than one certificate on the token has this key's <c>CKA_ID</c>.</exception>
    /// <exception cref="Pkcs11Exception">Thrown (<see cref="CKR.CKR_ATTRIBUTE_SENSITIVE"/>) if the certificate's <c>CKA_VALUE</c> cannot be read; otherwise propagated from the underlying <c>C_FindObjects</c> or <c>C_GetAttributeValue</c> call.</exception>
    public Pkcs11Certificate? GetCertificate()
    {
        ThrowIfUnusable();
        return _session.OpenCertificateById(_id);
    }

    /// <summary>
    /// The session this key was opened, generated, derived or unwrapped in. Operations on the key run in it,
    /// under its <see cref="Pkcs11Session.Policy"/>; the key does not own it.
    /// </summary>
    public Pkcs11Session Session => _session;

    /// <summary>
    /// Internal accessor for the private handle. <see cref="ObjectHandle.Invalid"/> for public-only keys.
    /// Looks up a pending private companion first.
    /// </summary>
    /// <remarks>
    /// This is where a member selects the half it sends, so this is where a private half whose login has ended is
    /// refused (<see cref="ObjectDisposedException"/>). Members read it under the session's lease (<see cref="Use"/>),
    /// which holds the login gate, so no logout lands between this check and the native call.
    /// </remarks>
    internal ObjectHandle PrivateHandle
    {
        get
        {
            if (_knownPrivateHandle.IsInvalid)
                ResolveCompanion();
            ObjectHandle handle = _knownPrivateHandle;
            if (!handle.IsInvalid)
                ThrowIfLoginEnded(Volatile.Read(ref _privateHalfLogin));
            return handle;
        }
    }

    /// <summary>
    /// Internal accessor for the public handle. <see cref="ObjectHandle.Invalid"/> when no companion
    /// exists and synthesis is unavailable. Looks up a pending public companion first.
    /// </summary>
    /// <remarks>
    /// Refuses the half when it is itself a private object whose login has ended, as <see cref="PrivateHandle"/> does;
    /// a public half (the usual case) stays usable after logout.
    /// </remarks>
    internal ObjectHandle PublicHandle
    {
        get
        {
            if (_knownPublicHandle.IsInvalid)
                ResolveCompanion();
            ObjectHandle handle = _knownPublicHandle;
            if (!handle.IsInvalid)
                ThrowIfLoginEnded(Volatile.Read(ref _publicHalfLogin));
            return handle;
        }
    }

    /// <summary>
    /// Searches for the missing half of the pair, once, the first time it is needed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The search runs under the session's lease, and the pending flag is cleared only after it
    /// returns. Clearing it first would let a second thread see "no companion" mid-search and quietly
    /// take <see cref="Verify"/>'s managed fallback; under the lease that thread gets the session's
    /// concurrent-use error instead, as for any other call. A search that throws leaves the flag set,
    /// so the next use searches again rather than settling for "none".
    /// </para>
    /// <para>
    /// The lease is reentrant on its own thread, so the search's own <c>C_FindObjects*</c> calls take it
    /// again without contention.
    /// </para>
    /// </remarks>
    private void ResolveCompanion()
    {
        if (!Volatile.Read(ref _companionPending))
            return;

        using var _ = _session.Core.AcquireExclusive();
        if (!_companionPending)
            return;

        CKO companionClass = _knownPublicHandle.IsInvalid ? CKO.CKO_PUBLIC_KEY : CKO.CKO_PRIVATE_KEY;
        ObjectHandle companion = _session.FindCompanion(companionClass, _id, _keyType);

        // A private companion is tied to the login state it was found under: the lease holds the gate, so that is
        // the state now. One CKA_PRIVATE read per found companion.
        HalfLogin? companionLogin = !companion.IsInvalid && _session.IsPrivateObject(companion, companionClass)
            ? new HalfLogin(_session.CurrentLoginStamp())
            : null;

        if (companionClass == CKO.CKO_PUBLIC_KEY)
        {
            Volatile.Write(ref _publicHalfLogin, companionLogin);
            _knownPublicHandle = companion;
        }
        else
        {
            Volatile.Write(ref _privateHalfLogin, companionLogin);
            _knownPrivateHandle = companion;
        }

        Volatile.Write(ref _companionPending, false);
    }

    /// <summary>
    /// Checks that this key has the token object a mechanism parameter asks for, so a parameter type
    /// can reject an unusable key when it is constructed rather than when the operation runs.
    /// </summary>
    /// <param name="part">Which object the parameter refers to.</param>
    /// <param name="paramName">The parameter-type argument the key was passed as, for the exception.</param>
    /// <exception cref="ArgumentException">The key has no object of that kind — for example a public
    /// part requested from a secret key, or a private part from a public-only key.</exception>
    internal void EnsureHasParameterHandle(KeyHandlePart part, string paramName) =>
        _ = SelectParameterHandle(part, paramName);

    /// <summary>
    /// Resolves the handle a mechanism parameter carries for this key, at the moment the parameter is
    /// marshalled for <paramref name="session"/>.
    /// </summary>
    /// <remarks>
    /// A key from another session of the same token is accepted: an object handle names the same object in every
    /// session of the application (v3.2 section 4.4). A key of another token or module, or of a closed session, is
    /// refused rather than sent (see <see cref="ThrowIfNotUsableThrough"/>).
    /// </remarks>
    /// <param name="session">The session performing the call.</param>
    /// <param name="part">Which object the parameter refers to.</param>
    /// <param name="paramName">The parameter-type argument the key was passed as, for the exception.</param>
    /// <exception cref="ObjectDisposedException">The key has been disposed, or its session closed.</exception>
    /// <exception cref="ArgumentException">The key is on another token or module, or has no object of the requested
    /// kind.</exception>
    internal ObjectHandle ResolveParameterHandle(Pkcs11SessionCore session, KeyHandlePart part, string paramName)
    {
        ThrowIfNotUsableThrough(session, paramName);
        return SelectParameterHandle(part, paramName);
    }

    /// <summary>
    /// The guard on a key whose handles another session sends (a wrap target, a mechanism parameter, an ECDH key):
    /// <see cref="ThrowIfUnusable"/>, then that the handles mean the same object there. They do in every session of the
    /// same token, opened through the same module since its last <c>C_Initialize</c> (v3.2 section 4.4), which is when
    /// two sessions share a <see cref="TokenLoginRecord"/>. Elsewhere the number may name another object: some modules
    /// (softhsm/SoftHSMv2#1005) even let another token's session use it. A session object dies with the session that
    /// made it, and its number may be given to another object, so a key whose session is closed or lost is refused
    /// too, unless it is that very session.
    /// </summary>
    /// <param name="caller">The session the handles are to be sent through.</param>
    /// <param name="paramName">The argument the key was passed as, for the exception.</param>
    /// <exception cref="ObjectDisposedException">The key is disposed or destroyed, or the session it was opened through
    /// is closed or lost.</exception>
    /// <exception cref="ArgumentException">The key is on another token, or was opened through another module (or before
    /// the module was last finalized).</exception>
    internal void ThrowIfNotUsableThrough(Pkcs11SessionCore caller, string paramName)
    {
        ThrowIfUnusable();
        Pkcs11SessionCore own = _session.Core;
        if (!ReferenceEquals(own, caller) && (!ReferenceEquals(own.LoginRecord, caller.LoginRecord) || own.IsClosedOrLost))
            throw NotUsableThrough(own.IsClosedOrLost, paramName);
    }

    private static Exception NotUsableThrough(bool sessionClosed, string paramName) => sessionClosed
        ? new ObjectDisposedException(nameof(Pkcs11Session),
            $"The session the key '{paramName}' was opened through is closed, which destroyed it if it was a session " +
            "object: its handle may now name another object. Open the key again.")
        : new ArgumentException(
            "The key is on another token, or was opened through another module, than the session it is used through: " +
            "its object handles mean nothing there, or name other objects.", paramName);

    private ObjectHandle SelectParameterHandle(KeyHandlePart part, string paramName)
    {
        switch (part)
        {
            case KeyHandlePart.Private:
                if (PrivateHandle.IsInvalid)
                    throw new ArgumentException(
                        "The key has no private-key or secret-key object on the token; this parameter needs one.",
                        paramName);
                return PrivateHandle;

            case KeyHandlePart.Public:
                if (PublicHandle.IsInvalid)
                    throw new ArgumentException(
                        "The key has no public-key object on the token (a secret key never has one); this " +
                        "parameter needs one.",
                        paramName);
                return PublicHandle;

            default:
                throw new ArgumentOutOfRangeException(nameof(part), part, "Not a defined KeyHandlePart member.");
        }
    }

    /// <summary>
    /// Returns the synthesized RSA public parameters for this key when its public side
    /// is reachable via attributes on the private-key object. Returns <see langword="null"/> if
    /// the key already has a real <see cref="PublicHandle"/> (caller should use that
    /// path instead), or when synthesis is unavailable (non-RSA key type, or
    /// CKA_MODULUS/CKA_PUBLIC_EXPONENT marked sensitive).
    /// </summary>
    internal System.Security.Cryptography.RSAParameters? GetSynthesizedRsaParameters()
    {
        if (_keyType != CKK.CKK_RSA) return null;
        using var lease = _session.Core.AcquireExclusive();
        if (!PublicHandle.IsInvalid) return null;
        if (PrivateHandle.IsInvalid) return null;

        return PublicKeySynthesis.TrySynthesizeRsa(_session.Core, PrivateHandle);
    }

    /// <summary>
    /// Returns the synthesized EC public parameters when this key is an EC private-only
    /// key with readable CKA_EC_POINT + CKA_EC_PARAMS. Returns <see langword="null"/> when the
    /// key is non-EC, a real public handle exists (caller should use that path), or
    /// CKA_EC_POINT is sensitive/missing on the private object.
    /// </summary>
    internal System.Security.Cryptography.ECParameters? GetSynthesizedEcParameters()
    {
        if (_keyType != CKK.CKK_EC) return null;
        using var lease = _session.Core.AcquireExclusive();
        if (!PublicHandle.IsInvalid) return null;
        if (PrivateHandle.IsInvalid) return null;
        return PublicKeySynthesis.TrySynthesizeEc(_session.Core, PrivateHandle);
    }

    /// <summary>
    /// Permanently removes the underlying object(s) from the token via <c>C_DestroyObject</c>.
    /// For a key pair this destroys both the private and public objects.
    /// </summary>
    /// <remarks>
    /// This is distinct from <see cref="Dispose"/>: <c>Dispose</c> only releases this wrapper
    /// and leaves the token object intact, whereas
    /// <c>Destroy</c> erases the key material from the token. The token enforces its own
    /// permissions — destroying a read-only object, or one created with
    /// <c>CKA_DESTROYABLE = false</c>, fails with a <see cref="Exceptions.Pkcs11Exception"/>
    /// (typically <c>CKR_ACTION_PROHIBITED</c>).
    /// <para>
    /// Once both objects are gone, every member that would reach the token, <c>Destroy</c> included,
    /// throws <see cref="ObjectDisposedException"/>: the module may hand a destroyed object's handle to a
    /// new object, so the wrapper must not send it again. Still <see cref="Dispose"/> the key.
    /// </para>
    /// <para>
    /// The private half is destroyed first. If that succeeds and the public half is refused, the exception
    /// propagates and the key carries only its public half: verification still works, and calling
    /// <c>Destroy</c> again retries the public half alone.
    /// </para>
    /// <para>
    /// Only this wrapper learns of the destroy. Another <see cref="Pkcs11Key"/> over the same object (from a
    /// second lookup, say), or a destroy by another session or process, cannot be detected: a PKCS#11 handle
    /// carries no generation.
    /// </para>
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The key has been disposed, or already destroyed.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_DestroyObject</c> call — for example <see cref="CKR.CKR_ACTION_PROHIBITED"/> when the object is not destroyable.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public void Destroy()
    {
        using var use = Use();
        // Reading both accessors resolves a pending companion first, so the pair is complete before
        // anything is destroyed, and _companionPending is false by the time a half is cleared below: a
        // cleared half is never looked up again (a fresh lookup by CKA_ID could find an unrelated object).
        ObjectHandle privateHandle = PrivateHandle;
        ObjectHandle publicHandle = PublicHandle;
        if (!privateHandle.IsInvalid)
        {
            _session.Core.DestroyObject(privateHandle);
            _knownPrivateHandle = ObjectHandle.Invalid;
        }
        if (!publicHandle.IsInvalid)
        {
            _session.Core.DestroyObject(publicHandle);
            _knownPublicHandle = ObjectHandle.Invalid;
        }
        _destroyed = true;
    }

    /// <summary>
    /// The guard on every member that reaches the token: refuses a disposed key, and a key whose own
    /// <see cref="Destroy"/> completed, whose handles may since name other objects. A private half whose login has
    /// ended is refused where it is selected (<see cref="PrivateHandle"/>, <see cref="PublicHandle"/>).
    /// </summary>
    private void ThrowIfUnusable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_destroyed)
            throw DestroyedObject.Exception(nameof(Pkcs11Key));
    }

    // Refuses a half that is a private object whose login has ended: PKCS#11 v3.2 C_Logout invalidates every handle
    // to a private object for good, even after a new login, and the module may give the number to another object.
    private void ThrowIfLoginEnded(HalfLogin? half)
        => PrivateObjectLogin.ThrowIfEnded(half is not null, half?.Stamp ?? default, _session.Core.LoginRecord, nameof(Pkcs11Key));

    /// <summary>
    /// The guard on every member that sends this key's handles: <see cref="ThrowIfUnusable"/>, then the session's
    /// lease, which the caller holds until it is done. The lease holds the token's login gate, so a half's login check
    /// (made when the member selects it) and the native calls that follow see the same login; the session's own calls
    /// re-enter it.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The key is disposed or destroyed, or the session is disposed.</exception>
    /// <exception cref="InvalidOperationException">Another thread is using the session.</exception>
    private Pkcs11SessionCore.ExclusiveLease Use([System.Runtime.CompilerServices.CallerMemberName] string? caller = null)
    {
        ThrowIfUnusable();
        return _session.Core.AcquireExclusive(caller);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Signs <paramref name="data"/> using the given mechanism. Requires the key to
    /// carry a private handle (symmetric keys are sign-capable too).
    /// </summary>
    /// <param name="mechanism">The signing mechanism.</param>
    /// <param name="data">The data to sign.</param>
    /// <returns>The signature bytes.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11ContextAuthenticationException">The key has <c>CKA_ALWAYS_AUTHENTICATE</c> (<see cref="AlwaysAuthenticate"/>)
    /// and its session has no <see cref="Pkcs11Session.ContextAuthentication"/>, or has the pinpad on a token without
    /// a protected authentication path, or its PIN callback returned no PIN or a disposed one: refused before
    /// <c>C_SignInit</c>.</exception>
    /// <exception cref="Pkcs11AuthenticationException">For a key with <c>CKA_ALWAYS_AUTHENTICATE</c>: the token refused the
    /// context login's PIN, or refused it before for a context login, for this key or all the token's keys
    /// (<c>CKR_PIN_INCORRECT</c>, not sent again; see
    /// <see cref="Pkcs11Slot.ForgetRefusedPins"/>).</exception>
    /// <exception cref="Pkcs11LoginEndedException">The login this key's private half was found under has ended.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_Sign</c> call.</exception>
    public byte[] Sign(Mechanism mechanism, ReadOnlySpan<byte> data)
    {
        // Checked before the PIN callback, so a caller's mistake never costs the user a PIN prompt.
        ArgumentNullException.ThrowIfNull(mechanism);
        using ContextLogin? context = PrepareContextLogin();
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.Sign (no private handle)");

        return _session.Core.Sign(mechanism, PrivateHandle, data, context);
    }

    /// <summary>
    /// Signs <paramref name="data"/> into <paramref name="destination"/> using the given mechanism, as
    /// <see cref="Sign"/> does, without allocating the result.
    /// </summary>
    /// <param name="mechanism">The signing mechanism.</param>
    /// <param name="data">The data to sign.</param>
    /// <param name="destination">Where the signature is written. It must not overlap <paramref name="data"/>.</param>
    /// <param name="bytesWritten">The length of the signature in <paramref name="destination"/>; 0 when this returns <see langword="false"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the signature was written; <see langword="false"/> when it is longer than
    /// <paramref name="destination"/>. The operation is finished either way, and <paramref name="destination"/> is
    /// cleared after <see langword="false"/> or an exception.
    /// </returns>
    /// <remarks>
    /// <para>
    /// The signature goes straight into <paramref name="destination"/> in one <c>C_Sign</c> call when it fits: no
    /// length query and no array. Size it for the key and mechanism (the modulus length for RSA, twice the field
    /// size for raw ECDSA, the MAC length for an HMAC) to make that one call.
    /// </para>
    /// <para>
    /// A <see langword="false"/> has still signed <paramref name="data"/> once: the module's <c>CKR_BUFFER_TOO_SMALL</c>
    /// leaves the operation active, so it is finished in a buffer of the size the module asks for, which is zeroized
    /// and discarded. For a key with <c>CKA_ALWAYS_AUTHENTICATE</c> that is a use of the key, with its context login.
    /// </para>
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> overlaps <paramref name="data"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11ContextAuthenticationException">The key has <c>CKA_ALWAYS_AUTHENTICATE</c> (<see cref="AlwaysAuthenticate"/>)
    /// and its session has no <see cref="Pkcs11Session.ContextAuthentication"/>, or has the pinpad on a token without
    /// a protected authentication path, or its PIN callback returned no PIN or a disposed one: refused before
    /// <c>C_SignInit</c>.</exception>
    /// <exception cref="Pkcs11AuthenticationException">For a key with <c>CKA_ALWAYS_AUTHENTICATE</c>: the token refused the
    /// context login's PIN, or refused it before for a context login, for this key or all the token's keys
    /// (<c>CKR_PIN_INCORRECT</c>, not sent again; see
    /// <see cref="Pkcs11Slot.ForgetRefusedPins"/>).</exception>
    /// <exception cref="Pkcs11LoginEndedException">The login this key's private half was found under has ended.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_Sign</c> call.</exception>
    public bool TrySign(Mechanism mechanism, ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        // Checked before the PIN callback, so a caller's mistake never costs the user a PIN prompt.
        ArgumentNullException.ThrowIfNull(mechanism);
        ThrowIfOverlapping(data, destination, nameof(destination));
        using ContextLogin? context = PrepareContextLogin();
        using var use = Use();

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.TrySign (no private handle)");

        bool written = _session.Core.TrySign(mechanism, PrivateHandle, data, destination, context, out bytesWritten);
        if (!written)
            bytesWritten = 0;
        return written;
    }

    /// <summary>
    /// Verifies <paramref name="signature"/> over <paramref name="data"/> using the
    /// given mechanism. A secret key verifies with its own handle. An asymmetric key uses the real
    /// public handle when present, and falls back to managed verification via the synthesized
    /// RSA/EC public parameters when no real handle exists.
    /// </summary>
    /// <remarks>
    /// The managed fallback verifies only what the BCL's <see cref="System.Security.Cryptography.RSA"/> and
    /// <see cref="System.Security.Cryptography.ECDsa"/> support. For a <c>CKM_SHA*_RSA_PKCS_PSS</c> mechanism
    /// that is one profile: <see cref="CkmRsaPkcsPssParams"/> naming the mechanism's own hash, MGF1 with that
    /// hash, and a salt of the hash's output length (what <c>Pkcs11MechanismMap.RsaPssSign(hash, -1)</c>
    /// builds). Any other parameters, or none, are refused with <see cref="CKR.CKR_MECHANISM_PARAM_INVALID"/>
    /// rather than verified under parameters the caller did not ask for. SHA-224 and SHA3-224 mechanisms,
    /// and raw <c>CKM_RSA_PKCS</c> / <c>CKM_RSA_PKCS_PSS</c>, have no managed mapping. To verify those, keep a
    /// <c>CKO_PUBLIC_KEY</c> companion on the token so the native path is taken.
    /// </remarks>
    /// <returns><see langword="true"/> if the signature is valid, <see langword="false"/> if not.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="NotSupportedException">Thrown when the managed verification fallback is taken (no public handle on the token) and <paramref name="mechanism"/> has no managed RSA/ECDSA equivalent (for example SHA-224, SHA3-224, or raw <c>CKM_RSA_PKCS</c>).</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when no public handle exists and managed synthesis is unavailable; <see cref="CKR.CKR_MECHANISM_PARAM_INVALID"/> when the managed fallback is taken for a <c>CKM_SHA*_RSA_PKCS_PSS</c> mechanism whose parameters are not the profile the BCL verifies (see remarks); <see cref="CKR.CKR_ATTRIBUTE_VALUE_INVALID"/> when the token's RSA modulus or public exponent, read for managed verification, is empty or zero; otherwise propagated from the underlying <c>C_Verify</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public bool Verify(Mechanism mechanism, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);

        // A secret key (HMAC, CMAC) verifies with the same object it signs with: it has no public half.
        if (!IsAsymmetricKeyType(_keyType) && !PrivateHandle.IsInvalid)
            return _session.Core.Verify(mechanism, PrivateHandle, data, signature);

        // Prefer the real public handle.
        if (!PublicHandle.IsInvalid)
            return _session.Core.Verify(mechanism, PublicHandle, data, signature);

        // Fall back to managed verify via synthesized public parameters. No session call happens on this
        // path, so the session policy is consulted here — the same verdict the token path gets from
        // the session's own check.
        _session.EnforcePolicy(new MechanismUseRequest(mechanism, CryptoOperation.Verify));
        _session.Core.EnforceKeyStrength(PrivateHandle, KeyStrengthSource.ExistingKey, CryptoOperation.Verify);

        if (_keyType == CKK.CKK_RSA)
        {
            var rsaParams = GetSynthesizedRsaParameters();
            if (rsaParams is not null)
                return VerifyRsaInManaged(mechanism, rsaParams.Value, data, signature);
        }
        else if (_keyType == CKK.CKK_EC)
        {
            var ecParams = GetSynthesizedEcParameters();
            if (ecParams is not null)
                return VerifyEcInManaged(mechanism, ecParams.Value, data, signature);
        }

        throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
            "Pkcs11Key.Verify (no public handle and synthesis unavailable)");
    }

    /// <summary>
    /// Signs a digest the caller computed with RSASSA-PKCS1-v1_5 (RFC 8017 §8.2): raw <c>CKM_RSA_PKCS</c> over
    /// the DigestInfo for <paramref name="hash"/>, judged by the session's policy as the combined mechanism
    /// (<c>CKM_SHA256_RSA_PKCS</c> for SHA-256, and so on).
    /// </summary>
    /// <remarks>
    /// Raw <c>CKM_RSA_PKCS</c> signs any input, so <see cref="Sign"/> leaves it to the policy alone. Here the
    /// input is always a DigestInfo of the named hash, so the operation is the PKCS#1 v1.5 signature scheme and
    /// is judged as such. Prefer RSA-PSS (<c>CKM_RSA_PKCS_PSS</c> through <see cref="Sign"/>) for new signatures.
    /// </remarks>
    /// <param name="hash">The hash that produced <paramref name="digest"/>: SHA-1, SHA-224, SHA-256, SHA-384,
    /// SHA-512, SHA3-256, SHA3-384 or SHA3-512.</param>
    /// <param name="digest">The digest to sign.</param>
    /// <returns>The signature.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="NotSupportedException"><paramref name="hash"/> is none of the hashes above.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException"><paramref name="digest"/> is not the length of a <paramref name="hash"/> digest.</exception>
    /// <exception cref="CryptoPolicyViolationException">The session's <see cref="Pkcs11Session.Policy"/> refuses the combined mechanism.</exception>
    /// <exception cref="Pkcs11ContextAuthenticationException">As for <see cref="Sign"/>: a <c>CKA_ALWAYS_AUTHENTICATE</c> key whose
    /// context login cannot be made.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_Sign</c> call.</exception>
    public byte[] SignPkcs1Digest(System.Security.Cryptography.HashAlgorithmName hash, ReadOnlySpan<byte> digest)
    {
        using ContextLogin? context = PrepareContextLogin();
        using var use = Use();

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.SignPkcs1Digest (no private handle)");

        return _session.Core.SignPkcs1Digest(hash, PrivateHandle, digest, context);
    }

    /// <summary>
    /// Verifies an RSASSA-PKCS1-v1_5 signature over a digest the caller computed, under the policy's verdict
    /// on the combined mechanism for <paramref name="hash"/>. Uses the public handle when present, otherwise
    /// the synthesized public parameters, as <see cref="Verify"/> does.
    /// </summary>
    /// <param name="hash">The hash that produced <paramref name="digest"/>, as for <see cref="SignPkcs1Digest"/>.</param>
    /// <param name="digest">The digest the signature covers.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <returns><see langword="true"/> if the signature is valid, <see langword="false"/> if not.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="NotSupportedException"><paramref name="hash"/> is not one <see cref="SignPkcs1Digest"/> accepts.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException"><paramref name="digest"/> is not the length of a <paramref name="hash"/> digest.</exception>
    /// <exception cref="CryptoPolicyViolationException">The session's <see cref="Pkcs11Session.Policy"/> refuses the combined mechanism.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when no public handle exists and managed synthesis is unavailable; otherwise propagated from the underlying <c>C_Verify</c> call.</exception>
    public bool VerifyPkcs1Digest(System.Security.Cryptography.HashAlgorithmName hash, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        using var use = Use();

        if (!PublicHandle.IsInvalid)
            return _session.Core.VerifyPkcs1Digest(hash, PublicHandle, digest, signature);

        // No session call happens on this path, so the policy is asked here, as Verify asks it.
        (CKM scheme, _) = Pkcs1DigestInfo.Encode(hash, digest);
        _session.EnforcePolicy(new MechanismUseRequest(new Mechanism(scheme), CryptoOperation.Verify));
        _session.Core.EnforceKeyStrength(PrivateHandle, KeyStrengthSource.ExistingKey, CryptoOperation.Verify);

        if (_keyType == CKK.CKK_RSA && GetSynthesizedRsaParameters() is { } rsaParams)
        {
            using var rsa = System.Security.Cryptography.RSA.Create();
            rsa.ImportParameters(rsaParams);
            return rsa.VerifyHash(digest, signature, hash, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        }

        throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
            "Pkcs11Key.VerifyPkcs1Digest (no public handle and synthesis unavailable)");
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> using this key. Symmetric keys use the
    /// single handle; asymmetric public-side encryption (RSA-OAEP / RSA-PKCS) uses the
    /// public handle.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the required public or symmetric handle is unavailable; otherwise propagated from the underlying <c>C_Encrypt</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public byte[] Encrypt(Mechanism mechanism, ReadOnlySpan<byte> plaintext)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);

        return _session.Core.Encrypt(mechanism, EncryptingHandle("Pkcs11Key.Encrypt"), plaintext);
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into <paramref name="destination"/> using this key, as
    /// <see cref="Encrypt"/> does, without allocating the result.
    /// </summary>
    /// <param name="mechanism">The encryption mechanism.</param>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <param name="destination">Where the ciphertext is written. It must not overlap <paramref name="plaintext"/>.</param>
    /// <param name="bytesWritten">The length of the ciphertext in <paramref name="destination"/>; 0 when this returns <see langword="false"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the ciphertext was written; <see langword="false"/> when it is longer than
    /// <paramref name="destination"/>. The operation is finished either way, and <paramref name="destination"/> is cleared
    /// after <see langword="false"/> or an exception.
    /// </returns>
    /// <remarks>
    /// <para>
    /// <see langword="false"/> means the ciphertext itself does not fit. A module that asks for a larger
    /// buffer than the ciphertext needs gets one from a pool, zeroized after use, and the ciphertext is
    /// copied into <paramref name="destination"/>. Buffers up to 1 MiB come from the shared pool; a larger
    /// one is allocated for the call.
    /// </para>
    /// <para>
    /// To finish the operation, a <see langword="false"/> has still encrypted <paramref name="plaintext"/> once,
    /// into that pooled buffer, under <paramref name="mechanism"/>'s parameters. With an AEAD mechanism whose IV or
    /// nonce the caller supplies (AES-GCM, AES-CCM, ChaCha20-Poly1305), that IV is now used: retry with a larger
    /// destination and a fresh IV, never the same one. A module that tracks IVs refuses the reuse, and one that does
    /// not would produce a second ciphertext under the same key and IV.
    /// </para>
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> overlaps <paramref name="plaintext"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the required public or symmetric handle is unavailable; otherwise propagated from the underlying <c>C_Encrypt</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public bool TryEncrypt(Mechanism mechanism, ReadOnlySpan<byte> plaintext, Span<byte> destination, out int bytesWritten)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ThrowIfOverlapping(plaintext, destination, nameof(destination));

        bool written = _session.Core.TryEncrypt(mechanism, EncryptingHandle("Pkcs11Key.TryEncrypt"), plaintext, destination, out bytesWritten);
        if (!written)
            bytesWritten = 0;
        return written;
    }

    /// <summary>
    /// Decrypts <paramref name="ciphertext"/> using this key. Symmetric uses the single
    /// handle; asymmetric uses the private handle.
    /// </summary>
    /// <remarks>
    /// With <see cref="CKM.CKM_RSA_PKCS"/> or <see cref="CKM.CKM_RSA_PKCS_OAEP"/>, a ciphertext this RSA key cannot
    /// have produced never reaches the token, which might otherwise answer it with a plaintext: as for the BCL's
    /// own RSA, it must be the modulus's length and its big-endian value less than the modulus.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Thrown, with an RSA PKCS#1 v1.5 or OAEP mechanism, if <paramref name="ciphertext"/> is not the length of the key's modulus, or its value is not less than the modulus.</exception>
    /// <exception cref="Pkcs11ContextAuthenticationException">The key has <c>CKA_ALWAYS_AUTHENTICATE</c> (<see cref="AlwaysAuthenticate"/>)
    /// and its session has no <see cref="Pkcs11Session.ContextAuthentication"/>, or has the pinpad on a token without
    /// a protected authentication path, or its PIN callback returned no PIN or a disposed one: refused before
    /// <c>C_DecryptInit</c>.</exception>
    /// <exception cref="Pkcs11AuthenticationException">For a key with <c>CKA_ALWAYS_AUTHENTICATE</c>: the token refused the
    /// context login's PIN, or refused it before for a context login, for this key or all the token's keys
    /// (<c>CKR_PIN_INCORRECT</c>, not sent again; see
    /// <see cref="Pkcs11Slot.ForgetRefusedPins"/>).</exception>
    /// <exception cref="Pkcs11LoginEndedException">The login this key's private half was found under has ended.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_Decrypt</c> call.</exception>
    public byte[] Decrypt(Mechanism mechanism, ReadOnlySpan<byte> ciphertext)
    {
        // Checked before the PIN callback, so a caller's mistake never costs the user a PIN prompt.
        ArgumentNullException.ThrowIfNull(mechanism);
        using ContextLogin? context = PrepareContextLogin();
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);

        return _session.Core.Decrypt(mechanism, DecryptingHandle("Pkcs11Key.Decrypt"), ciphertext, RsaCiphertextCheckFor(mechanism), context);
    }

    /// <summary>
    /// Decrypts <paramref name="ciphertext"/> into <paramref name="destination"/> using this key, as
    /// <see cref="Decrypt"/> does, without allocating the result.
    /// </summary>
    /// <param name="mechanism">The decryption mechanism.</param>
    /// <param name="ciphertext">The data to decrypt.</param>
    /// <param name="destination">Where the plaintext is written. It must not overlap <paramref name="ciphertext"/>.</param>
    /// <param name="bytesWritten">The length of the plaintext in <paramref name="destination"/>; 0 when this returns <see langword="false"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the plaintext was written; <see langword="false"/> when it is longer than
    /// <paramref name="destination"/>. The operation is finished either way, and <paramref name="destination"/> is cleared
    /// after <see langword="false"/> or an exception.
    /// </returns>
    /// <remarks>
    /// <see langword="false"/> means the plaintext itself does not fit. Some modules refuse an AEAD
    /// decrypt into a buffer shorter than the ciphertext (SoftHSM 2.7 does), even when the plaintext would
    /// fit: the plaintext then goes through a pooled buffer of the ciphertext's length, zeroized after
    /// use, and is copied into <paramref name="destination"/>. This is remembered for the slot and
    /// mechanism, so later calls take one round trip. Buffers up to 1 MiB come from the shared pool; a
    /// larger one is allocated for the call. An RSA ciphertext is checked as <see cref="Decrypt"/> checks it,
    /// and a key with <c>CKA_ALWAYS_AUTHENTICATE</c> gets its context login as for <see cref="Decrypt"/>.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> overlaps <paramref name="ciphertext"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Thrown, with an RSA PKCS#1 v1.5 or OAEP mechanism, if <paramref name="ciphertext"/> is not the length of the key's modulus, or its value is not less than the modulus.</exception>
    /// <exception cref="Pkcs11ContextAuthenticationException">The key has <c>CKA_ALWAYS_AUTHENTICATE</c> (<see cref="AlwaysAuthenticate"/>)
    /// and its session has no <see cref="Pkcs11Session.ContextAuthentication"/>, or has the pinpad on a token without
    /// a protected authentication path, or its PIN callback returned no PIN or a disposed one: refused before
    /// <c>C_DecryptInit</c>.</exception>
    /// <exception cref="Pkcs11AuthenticationException">For a key with <c>CKA_ALWAYS_AUTHENTICATE</c>: the token refused the
    /// context login's PIN, or refused it before for a context login, for this key or all the token's keys
    /// (<c>CKR_PIN_INCORRECT</c>, not sent again; see
    /// <see cref="Pkcs11Slot.ForgetRefusedPins"/>).</exception>
    /// <exception cref="Pkcs11LoginEndedException">The login this key's private half was found under has ended.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_Decrypt</c> call.</exception>
    public bool TryDecrypt(Mechanism mechanism, ReadOnlySpan<byte> ciphertext, Span<byte> destination, out int bytesWritten)
    {
        // Checked before the PIN callback, so a caller's mistake never costs the user a PIN prompt.
        ArgumentNullException.ThrowIfNull(mechanism);
        ThrowIfOverlapping(ciphertext, destination, nameof(destination));
        using ContextLogin? context = PrepareContextLogin();
        using var use = Use();

        bool written = _session.Core.TryDecrypt(mechanism, DecryptingHandle("Pkcs11Key.TryDecrypt"), ciphertext, destination,
            RsaCiphertextCheckFor(mechanism), context, out bytesWritten);
        if (!written)
            bytesWritten = 0;
        return written;
    }

    // The handle an encryption uses: the public half of an asymmetric pair, the key itself otherwise.
    private ObjectHandle EncryptingHandle(string operation)
    {
        ObjectHandle handle = IsAsymmetricKeyType(_keyType) ? PublicHandle : PrivateHandle;
        if (handle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID, $"{operation} (handle unavailable)");
        return handle;
    }

    // The handle a decryption uses: the private half of an asymmetric pair, the key itself otherwise.
    private ObjectHandle DecryptingHandle(string operation)
    {
        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID, $"{operation} (no private handle)");
        return PrivateHandle;
    }

    // The token reads the input while it writes the output, and a failed call clears the output before
    // the input is used again, so the two must be separate memory.
    private static void ThrowIfOverlapping(ReadOnlySpan<byte> input, Span<byte> destination, string paramName)
    {
        if (input.Overlaps(destination))
            throw new ArgumentException("The destination must not overlap the input.", paramName);
    }

    /// <summary>
    /// True when the loaded PKCS#11 library exposes the v3.0 message-based AEAD API.
    /// When false, callers should use <see cref="Encrypt"/> / <see cref="Decrypt"/>
    /// with the legacy CK_GCM_PARAMS / CK_CCM_PARAMS / CK_SALSA20_CHACHA20_POLY1305_PARAMS.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    public bool SupportsMessageApi
    {
        get
        {
            ThrowIfUnusable();
            return _session.Core.SupportsMessageApi;
        }
    }

    /// <summary>
    /// One-shot AEAD encrypt using the v3.0 message-based API. The per-message tag
    /// is filled into <paramref name="messageParams"/>; read it back via the wrapper's
    /// <c>CopyTagTo</c> / <c>CopyMacTo</c> after this call.
    /// </summary>
    /// <param name="mechanism">AEAD mechanism. Without a parameter of its own, <c>C_MessageEncryptInit</c> receives <paramref name="messageParams"/> as its parameter.</param>
    /// <param name="messageParams">Per-message parameters (nonce + tag buffer).</param>
    /// <param name="associatedData">Optional AAD.</param>
    /// <param name="plaintext">Bytes to encrypt.</param>
    /// <returns>Ciphertext (tag is in <paramref name="messageParams"/>).</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="messageParams"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the required public or symmetric handle is unavailable; otherwise propagated from the underlying <c>C_EncryptMessage</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public byte[] MessageEncrypt(
        Mechanism mechanism,
        MechanismParameters messageParams,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(messageParams);

        ObjectHandle handle = IsAsymmetricKeyType(_keyType) ? PublicHandle : PrivateHandle;
        if (handle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.MessageEncrypt (handle unavailable)");

        return _session.Core.MessageEncrypt(mechanism, handle, messageParams, associatedData, plaintext);
    }

    /// <summary>
    /// One-shot AEAD decrypt using the v3.0 message-based API. Supply the tag through
    /// <paramref name="messageParams"/> constructed via its <c>ForDecrypt</c> factory.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="messageParams"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11ContextAuthenticationException">The key has <c>CKA_ALWAYS_AUTHENTICATE</c> (<see cref="AlwaysAuthenticate"/>)
    /// and its session has no <see cref="Pkcs11Session.ContextAuthentication"/>, or has the pinpad on a token without
    /// a protected authentication path, or its PIN callback returned no PIN or a disposed one: refused before
    /// <c>C_MessageDecryptInit</c>.</exception>
    /// <exception cref="Pkcs11AuthenticationException">For a key with <c>CKA_ALWAYS_AUTHENTICATE</c>: the token refused the
    /// context login's PIN, or refused it before for a context login, for this key or all the token's keys
    /// (<c>CKR_PIN_INCORRECT</c>, not sent again; see
    /// <see cref="Pkcs11Slot.ForgetRefusedPins"/>).</exception>
    /// <exception cref="Pkcs11LoginEndedException">The login this key's private half was found under has ended.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_DecryptMessage</c> call — notably <see cref="CKR.CKR_AEAD_DECRYPT_FAILED"/> when authentication fails.</exception>
    public byte[] MessageDecrypt(
        Mechanism mechanism,
        MechanismParameters messageParams,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext)
    {
        // Checked before the PIN callback, so a caller's mistake never costs the user a PIN prompt.
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(messageParams);
        using ContextLogin? context = PrepareContextLogin();
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(messageParams);

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.MessageDecrypt (no private handle)");

        return _session.Core.MessageDecrypt(mechanism, PrivateHandle, messageParams, associatedData, ciphertext, context);
    }

    /// <summary>
    /// Wraps <paramref name="targetKey"/> with this key. This key is the wrapper; the
    /// target's private (or symmetric) handle is consumed by the wrap operation.
    /// </summary>
    /// <param name="mechanism">The wrap mechanism (e.g. <see cref="CKM.CKM_AES_KEY_WRAP"/>).</param>
    /// <param name="targetKey">The key being wrapped. Must carry a private/symmetric handle.</param>
    /// <returns>The wrapped key bytes — opaque blob to be transported / stored.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this key or <paramref name="targetKey"/> has been disposed or destroyed (<see cref="Destroy"/>), or the session <paramref name="targetKey"/> was opened through is closed, before the token is reached.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="targetKey"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="targetKey"/> is on another token than this key, or was opened through another module (another <see cref="Pkcs11Library"/> over a different file, or one before the module was finalized), before the token is reached. A key from another session of the same token is wrapped (v3.2 section 4.4).</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default and the session's <see cref="Pkcs11Session.Policy"/> refuses it.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when this key's wrapping handle or <paramref name="targetKey"/>'s handle is unavailable; otherwise propagated from the underlying <c>C_WrapKey</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public byte[] Wrap(Mechanism mechanism, Pkcs11Key targetKey)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(targetKey);

        // The target's handle is sent too, through this key's session: once its own Destroy succeeded, its session
        // closed, or if it is another token's or module's, it may name another key there, and wrapping that would export
        // a key the caller never chose. Refused before the token, as for this key.
        targetKey.ThrowIfNotUsableThrough(_session.Core, nameof(targetKey));

        ObjectHandle wrapHandle = IsAsymmetricKeyType(_keyType) ? PublicHandle : PrivateHandle;
        if (wrapHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.Wrap (wrapping-key handle unavailable)");

        // The target's half goes in this call too: its accessor refuses it once its login has ended.
        ObjectHandle targetHandle = targetKey.PrivateHandle.IsInvalid
            ? targetKey.PublicHandle
            : targetKey.PrivateHandle;
        if (targetHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.Wrap (target-key handle unavailable)");

        return _session.Core.WrapKey(mechanism, wrapHandle, targetHandle);
    }

    /// <summary>
    /// Unwraps the byte blob <paramref name="wrappedBytes"/> using this key as the
    /// unwrapping key, into a new on-token object described by
    /// <paramref name="template"/>. Symmetric uses the single handle; asymmetric
    /// uses the private handle (unwrapping is a decrypt-shaped operation).
    /// </summary>
    /// <remarks>
    /// As for <see cref="Decrypt"/>, with <see cref="CKM.CKM_RSA_PKCS"/> or <see cref="CKM.CKM_RSA_PKCS_OAEP"/> a
    /// wrapped key this RSA key cannot have produced never reaches the token.
    /// </remarks>
    /// <returns>A new <see cref="Pkcs11Key"/> wrapping the unwrapped object.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="template"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default, or <paramref name="template"/> requests an extractable or non-sensitive key, unless the session's <see cref="Pkcs11Session.Policy"/> permits it.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Thrown, with an RSA PKCS#1 v1.5 or OAEP mechanism, if <paramref name="wrappedBytes"/> is not the length of the key's modulus, or its value is not less than the modulus.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_UnwrapKey</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public Pkcs11Key Unwrap(Mechanism mechanism, ReadOnlySpan<byte> wrappedBytes, ObjectTemplate template)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(template);

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.Unwrap (no private handle)");

        ObjectHandle resulting = _session.Core.UnwrapKey(
            mechanism, PrivateHandle, wrappedBytes, [.. template.Attributes], RsaCiphertextCheckFor(mechanism));

        return _session.HydrateExistingHandleAsKey(resulting);
    }

    // What an RSA ciphertext is held to. Null until first needed; read and written with Volatile, so a thread
    // racing the first write sees null or the whole value. A key object's CKA_MODULUS cannot be modified.
    private RsaModulus? _rsaModulus;

    // Value is the modulus, big-endian without leading zero bytes, or null when only its byte Length is known.
    // A Length of zero knows nothing.
    private sealed record RsaModulus(byte[]? Value, int Length)
    {
        public static readonly RsaModulus Unknown = new(null, 0);
    }

    // The check that refuses, as the BCL's own RSA does, a ciphertext an RSA key cannot have produced under
    // CKM_RSA_PKCS or CKM_RSA_PKCS_OAEP: one that is not the modulus's length, or whose big-endian value is not
    // less than the modulus. Some tokens answer one with a plaintext (Wycheproof rsa_pkcs1_2048_test.json tcIds
    // 30, 32 and 35). Null for any other key type or mechanism. The core calls it once the policy has allowed
    // the mechanism, so a refused PKCS#1 v1.5 is refused as such, and the token is not read for it.
    private Pkcs11SessionCore.InputCheck? RsaCiphertextCheckFor(Mechanism mechanism) =>
        _keyType == CKK.CKK_RSA && mechanism.Type is CKM.CKM_RSA_PKCS or CKM.CKM_RSA_PKCS_OAEP
            ? ThrowIfNotRsaCiphertext
            : null;

    // Equal-length big-endian values compare as their bytes do. Neither is secret, so the comparison need not
    // run in constant time.
    private void ThrowIfNotRsaCiphertext(ReadOnlySpan<byte> data)
    {
        RsaModulus modulus = Volatile.Read(ref _rsaModulus) ?? ReadRsaModulus();
        if (modulus.Length == 0)
            return;
        if (data.Length != modulus.Length)
            throw new System.Security.Cryptography.CryptographicException(
                "The length of the data to decrypt is not valid for the size of this key.");
        if (modulus.Value is not null && data.SequenceCompareTo(modulus.Value) >= 0)
            throw new System.Security.Cryptography.CryptographicException(
                "The data to decrypt is not less than the key's modulus.");
    }

    // The private half's CKA_MODULUS: that half is the one that decrypts, and a public half found by CKA_ID
    // could be another key's. A private key need not expose it; then KeySize, best-effort, still fixes the
    // length, and with neither the ciphertext goes to the token unchecked, as it did before. A modulus of
    // zero throws CKR_ATTRIBUTE_VALUE_INVALID rather than refusing every ciphertext.
    private RsaModulus ReadRsaModulus()
    {
        using (var attrs = _session.Core.GetAttributeValue(PrivateHandle, [CKA.CKA_MODULUS]))
        {
            if (!attrs[0].CannotBeRead)
                return KeepRsaModulus(attrs[0].GetValueAsByteArray())
                    ?? throw Pkcs11Exception.FromLibrary(CKR.CKR_ATTRIBUTE_VALUE_INVALID, "Pkcs11Key.Decrypt (RSA modulus is zero)");
        }

        RsaModulus fromSize = KeySize is int bits ? new(null, (bits + 7) / 8) : RsaModulus.Unknown;
        Volatile.Write(ref _rsaModulus, fromSize);
        return fromSize;
    }

    // Keeps a non-zero modulus; null for zero.
    private RsaModulus? KeepRsaModulus(ReadOnlySpan<byte> value)
    {
        value = TrimLeadingZeros(value);
        if (value.IsEmpty)
            return null;
        var modulus = new RsaModulus(value.ToArray(), value.Length);
        Volatile.Write(ref _rsaModulus, modulus);
        return modulus;
    }

    /// <summary>
    /// Encapsulates a fresh shared-secret key against this key's public handle
    /// (PKCS#11 v3.2 §5.18.10). Typically used with <see cref="CKM.CKM_ML_KEM"/>.
    /// </summary>
    /// <param name="mechanism">Encapsulation mechanism.</param>
    /// <param name="sharedSecretTemplate">Template applied to the freshly-derived shared-secret key.</param>
    /// <param name="expectedCiphertextLen">
    /// When &gt; 0, the exact ciphertext length is already known (e.g. fixed by the ML-KEM parameter
    /// set), letting the token fill a pre-sized buffer in a single call instead of a NULL-buffer length
    /// probe — required for tokens (SoftHSM) that do not honour the probe for <c>C_EncapsulateKey</c>.
    /// </param>
    /// <returns>
    /// An <see cref="EncapsulationResult"/> pairing the ciphertext to send to the decapsulator with
    /// the on-token <see cref="Pkcs11Key"/> wrapping the shared secret. The caller owns the result's
    /// <see cref="EncapsulationResult.SharedSecret"/> — dispose the result (or the key) when done.
    /// </returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="sharedSecretTemplate"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default, or <paramref name="sharedSecretTemplate"/> requests an extractable or non-sensitive key, unless the session's <see cref="Pkcs11Session.Policy"/> permits it.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when no public handle is reachable, or <see cref="CKR.CKR_FUNCTION_NOT_SUPPORTED"/> from the underlying <c>C_EncapsulateKey</c> call on pre-v3.2 libraries.</exception>
    public EncapsulationResult EncapsulateKey(
        Mechanism mechanism,
        ObjectTemplate sharedSecretTemplate,
        int expectedCiphertextLen = 0)
        => EncapsulateKey(mechanism, sharedSecretTemplate, expectedCiphertextLen, readBack: null);

    /// <summary><see cref="EncapsulateKey(Mechanism, ObjectTemplate, int)"/> for the ephemeral key of an open secret read-back.</summary>
    internal EncapsulationResult EncapsulateKey(
        Mechanism mechanism,
        ObjectTemplate sharedSecretTemplate,
        int expectedCiphertextLen,
        KeyMaterial.IReadBackGrant? readBack)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(sharedSecretTemplate);

        if (PublicHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.EncapsulateKey (no public handle)");

        var (ct, sharedHandle) = _session.Core.EncapsulateKey(
            mechanism, PublicHandle, [.. sharedSecretTemplate.Attributes], expectedCiphertextLen, readBack);
        return new EncapsulationResult(ct, _session.HydrateExistingHandleAsKey(sharedHandle));
    }

    /// <summary>
    /// Decapsulates the shared-secret key from <paramref name="ciphertext"/> using this
    /// key's private handle (PKCS#11 v3.2 §5.18.11).
    /// </summary>
    /// <returns>An on-token <see cref="Pkcs11Key"/> wrapping the recovered shared secret.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="sharedSecretTemplate"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if <paramref name="mechanism"/> is insecure-by-default, or <paramref name="sharedSecretTemplate"/> requests an extractable or non-sensitive key, unless the session's <see cref="Pkcs11Session.Policy"/> permits it.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when no private handle is reachable, or <see cref="CKR.CKR_FUNCTION_NOT_SUPPORTED"/> from the underlying <c>C_DecapsulateKey</c> call on pre-v3.2 libraries.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public Pkcs11Key DecapsulateKey(
        Mechanism mechanism,
        ReadOnlySpan<byte> ciphertext,
        ObjectTemplate sharedSecretTemplate)
        => DecapsulateKey(mechanism, ciphertext, sharedSecretTemplate, readBack: null);

    /// <summary><see cref="DecapsulateKey(Mechanism, ReadOnlySpan{byte}, ObjectTemplate)"/> for the ephemeral key of an open secret read-back.</summary>
    internal Pkcs11Key DecapsulateKey(
        Mechanism mechanism,
        ReadOnlySpan<byte> ciphertext,
        ObjectTemplate sharedSecretTemplate,
        KeyMaterial.IReadBackGrant? readBack)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(sharedSecretTemplate);

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.DecapsulateKey (no private handle)");

        ObjectHandle sharedHandle = _session.Core.DecapsulateKey(
            mechanism, PrivateHandle, ciphertext, [.. sharedSecretTemplate.Attributes], readBack);
        return _session.HydrateExistingHandleAsKey(sharedHandle);
    }

    /// <summary>
    /// Derives a new key from this key. Secure defaults (<c>CKA_SENSITIVE=true</c> /
    /// <c>CKA_EXTRACTABLE=false</c>) are applied to the result template, and to the template of every
    /// additional key an SP 800-108 mechanism requests (<see cref="Sp800108KdfBuilder.AddDerivedKey"/>);
    /// deriving an extractable or non-sensitive key requires a policy that permits it: a scoped <c>Pkcs11Session.UsePolicy(CryptoPolicy.AllowInsecure)</c>
    /// lease (which lifts every other rule and is refused on <c>NistApproved</c> sessions). Reading derived bytes back is a separate
    /// opt-in: see <see cref="DeriveBytes"/> and <see cref="Policy.KeyMaterialExportKind.KdfOutput"/>. Symmetric
    /// uses the single handle; asymmetric uses the private handle (e.g. ECDH derives from the
    /// local private key — the peer's public point travels as a mechanism parameter, not a handle).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> or <paramref name="template"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown if the result <paramref name="template"/> or an SP 800-108 additional derived key's template requests an extractable or non-sensitive key, or <paramref name="mechanism"/> is insecure-by-default, unless the session's <see cref="Pkcs11Session.Policy"/> permits it. Nothing is created on the token.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key carries no private handle; otherwise propagated from the underlying <c>C_DeriveKey</c> call.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public Pkcs11Key Derive(Mechanism mechanism, ObjectTemplate template)
        => DeriveCore(mechanism, template);

    /// <summary>
    /// Runs an on-token KDF with this key as its input and returns <paramref name="length"/> bytes of its
    /// output: the PKCS#11 counterpart of <see cref="System.Security.Cryptography.HKDF"/> and
    /// <see cref="System.Security.Cryptography.SP800108HmacCounterKdf"/> for any HKDF or SP 800-108 layout
    /// the token supports. Reading the output off the token is an export of
    /// <see cref="Policy.KeyMaterialExportKind.KdfOutput"/>, so the session's policy must allow it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Prefer <see cref="Derive(Mechanism, ObjectTemplate)"/> where the output is a key: it stays on the
    /// token, sensitive and non-extractable. Use this where the output must leave the token, e.g. a
    /// value a protocol sends or compares.
    /// </para>
    /// <para>
    /// Only KDF mechanisms with their own parameters are accepted: <c>CKM_HKDF_DERIVE</c> with
    /// <see cref="CkmHkdfParams"/>, and <c>CKM_SP800_108_COUNTER_KDF</c>,
    /// <c>CKM_SP800_108_FEEDBACK_KDF</c> and <c>CKM_SP800_108_DOUBLE_PIPELINE_KDF</c> with
    /// <see cref="CkmSp800108KdfParams"/> of the same mode and no additional derived keys. Anything else,
    /// a key-agreement mechanism above all, is refused before the policy or the token is consulted: the
    /// <see cref="Policy.KeyMaterialExportKind.KdfOutput"/> opt-in never returns the raw shared secret of an
    /// ECDH derivation (use <see cref="DeriveRawSecret"/>, which the
    /// <see cref="Policy.KeyMaterialExportKind.EcdhSharedSecret"/> opt-in governs).
    /// </para>
    /// <para>
    /// It returns the KDF's output over <em>this</em> key, and those bytes are the value of any key the token derives
    /// from this key with the same mechanism, sensitive or not: <c>DeriveBytes(hkdf, 32)</c> on the agreed secret of
    /// <see cref="DeriveSecretAgreement"/> is the AES key <c>Derive(hkdf, aes256Template)</c> makes from it. The
    /// policy therefore judges this key too (<see cref="Policy.KeyMaterialExportRequest.KdfBaseKey"/>): by default a
    /// <see cref="Policy.KeyMaterialExportKind.KdfOutput"/> opt-in covers only base keys the token has not always
    /// protected (<see cref="Policy.KdfBaseKeyScope.NeverProtected"/>), so a <c>CKA_ALWAYS_SENSITIVE</c> agreed
    /// secret or master key is refused unless the policy names a wider <see cref="Policy.KdfBaseKeyScope"/>.
    /// </para>
    /// <para>
    /// <c>CKM_HKDF_DATA</c> is refused: PKCS#11 has it make a data object, which the secret-key read-back
    /// cannot ask for. <c>CKM_HKDF_DERIVE</c> with the same parameters gives the same bytes.
    /// </para>
    /// <para>
    /// The output is derived into an extractable, non-sensitive session generic secret, read and
    /// destroyed. The caller owns the returned array and should zero it
    /// (<see cref="System.Security.Cryptography.CryptographicOperations.ZeroMemory(Span{byte})"/>) once done.
    /// </para>
    /// </remarks>
    /// <param name="mechanism">The KDF and its parameters.</param>
    /// <param name="length">The number of bytes to derive.</param>
    /// <returns>The KDF output.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if the key has been disposed.</exception>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="mechanism"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="mechanism"/> is not one of the KDFs above with its own parameters, or requests additional derived keys.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="length"/> is zero or negative.</exception>
    /// <exception cref="CryptoPolicyViolationException">
    /// Thrown unless the session's <see cref="Pkcs11Session.Policy"/> permits reading KDF output off the
    /// token (<see cref="Policy.KeyMaterialExportKind.KdfOutput"/>) and the mechanism and its PRF.
    /// </exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key has no private or secret handle; otherwise propagated from <c>C_DeriveKey</c>, <c>C_GetAttributeValue</c> or <c>C_DestroyObject</c>.</exception>
    /// <exception cref="InvalidOperationException">Thrown if the token does not expose the derived value.</exception>
    /// <exception cref="Exceptions.Pkcs11LoginEndedException">The half this uses is a private object (a private or secret key, as a rule) and the login it was found or made under has ended.</exception>
    public byte[] DeriveBytes(Mechanism mechanism, int length)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        RequireKdfOutputMechanism(mechanism);

        // The export check comes first: it is what a policy that allows extractable templates but not
        // plaintext KDF output (a FIPS-style policy) relies on.
        // The base key is judged too: KDF output over a key the token has always protected would reproduce every
        // key derived from it (KdfBaseKeyScope).
        using SecretReadBack readBack = _session.BeginReadBack(KeyMaterialExportKind.KdfOutput, this);
        using var template = SecretReadBack.ExtractableSecretTemplate(length);
        return readBack.Read(grant => DeriveCore(mechanism, template, grant), length, ReadBackFailures.KdfOutput);
    }

    // DeriveBytes' allow-list. The parameters must be the KDF's own descriptor, not a raw or vendor block the
    // policy cannot read; that the descriptor fits the KDF, and SP 800-108's mode, the Mechanism constructor has
    // already checked (MechanismDescriptors). SP 800-108 siblings would be keys this method neither returns nor
    // destroys, created from a template the read-back tag does not cover.
    private static void RequireKdfOutputMechanism(Mechanism mechanism)
    {
        bool fits = mechanism.Type switch
        {
            CKM.CKM_HKDF_DERIVE => mechanism.Parameters is CkmHkdfParams,
            CKM.CKM_SP800_108_COUNTER_KDF or CKM.CKM_SP800_108_FEEDBACK_KDF or CKM.CKM_SP800_108_DOUBLE_PIPELINE_KDF =>
                mechanism.Parameters is CkmSp800108KdfParams,
            _ => false,
        };
        if (!fits)
            throw new ArgumentException(
                $"Pkcs11Key.DeriveBytes takes CKM_HKDF_DERIVE with CkmHkdfParams, or a CKM_SP800_108_*_KDF with CkmSp800108KdfParams of the same mode; got {mechanism.Type}.",
                nameof(mechanism));
        if (mechanism.Parameters is CkmSp800108KdfParams { RequestsAdditionalDerivedKeys: true })
            throw new ArgumentException(
                "Pkcs11Key.DeriveBytes returns one output; SP 800-108 additional derived keys are not supported. Use Derive for them.",
                nameof(mechanism));
    }

    /// <summary><see cref="Derive(Mechanism, ObjectTemplate)"/> for the ephemeral key of an open secret read-back.</summary>
    internal Pkcs11Key Derive(Mechanism mechanism, ObjectTemplate template, KeyMaterial.IReadBackGrant readBack)
        => DeriveCore(mechanism, template, readBack);

    private Pkcs11Key DeriveCore(Mechanism mechanism, ObjectTemplate template, KeyMaterial.IReadBackGrant? readBack = null)
    {
        using var use = Use();
        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(template);

        if (PrivateHandle.IsInvalid)
            throw Pkcs11Exception.FromLibrary(CKR.CKR_OBJECT_HANDLE_INVALID,
                "Pkcs11Key.Derive (no private handle)");

        ObjectHandle resulting = _session.Core.DeriveKey(
            mechanism, PrivateHandle, [.. template.Attributes], readBack);

        // SP800-108 sibling keys: the params object absorbed their raw handles during the call
        // above; turn them into usable Pkcs11Key instances now, while the session is at hand.
        if (mechanism.Parameters is CkmSp800108KdfParams sp800108)
            sp800108.HydrateDerivedKeys(_session);

        return _session.HydrateExistingHandleAsKey(resulting);
    }

    // The key types that come as a public/private pair. The key-agreement types (DH, X9.42 DH, X25519/X448)
    // are pairs too: their public value (CKA_VALUE, CKA_EC_POINT) is on the public-key object only.
    private static bool IsAsymmetricKeyType(CKK keyType) => keyType switch
    {
        CKK.CKK_RSA or CKK.CKK_DSA or CKK.CKK_DH or CKK.CKK_X9_42_DH
            or CKK.CKK_EC or CKK.CKK_EC_EDWARDS or CKK.CKK_EC_MONTGOMERY
            or CKK.CKK_ML_KEM or CKK.CKK_ML_DSA or CKK.CKK_SLH_DSA
            or CKK.CKK_HSS or CKK.CKK_XMSS or CKK.CKK_XMSSMT => true,
        _ => false,
    };

    private static bool VerifyRsaInManaged(
        Mechanism mechanism,
        System.Security.Cryptography.RSAParameters rsaParams,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature)
    {
        // Map (and check the PSS parameters) before any RSA work.
        var (hashName, padding) = MapRsaSignMechanism(mechanism);

        using var rsa = System.Security.Cryptography.RSA.Create();
        rsa.ImportParameters(rsaParams);
        return rsa.VerifyData(data, signature, hashName, padding);
    }

    private static bool VerifyEcInManaged(
        Mechanism mechanism,
        System.Security.Cryptography.ECParameters ecParams,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature)
    {
        using var ec = System.Security.Cryptography.ECDsa.Create();
        ec.ImportParameters(ecParams);

        // Raw CKM_ECDSA signs a pre-computed digest, so the input IS the hash — verify it directly.
        // The token emits an IEEE P1363 (r‖s) signature, which is ECDsa.VerifyHash's default format.
        if (mechanism.Type == CKM.CKM_ECDSA)
            return ec.VerifyHash(data, signature);

        var hashName = MapEcdsaMechanism(mechanism);
        return ec.VerifyData(data, signature, hashName);
    }

    private static (System.Security.Cryptography.HashAlgorithmName, System.Security.Cryptography.RSASignaturePadding)
        MapRsaSignMechanism(Mechanism mechanism)
    {
        if (BclPssProfile(mechanism.Type) is { } pss)
        {
            RequireBclPssParameters(mechanism, pss.HashAlg, pss.Mgf, pss.SaltLength);
            return (pss.Hash, System.Security.Cryptography.RSASignaturePadding.Pss);
        }

        return mechanism.Type switch
        {
            CKM.CKM_SHA1_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA1, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            CKM.CKM_SHA256_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            CKM.CKM_SHA384_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA384, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            CKM.CKM_SHA512_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA512, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            CKM.CKM_SHA3_256_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA3_256, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            CKM.CKM_SHA3_384_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA3_384, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            CKM.CKM_SHA3_512_RSA_PKCS => (System.Security.Cryptography.HashAlgorithmName.SHA3_512, System.Security.Cryptography.RSASignaturePadding.Pkcs1),
            // Raw CKM_RSA_PKCS / CKM_RSA_X_509 / CKM_RSA_PKCS_PSS carry no mechanism-level message hash to
            // map to a managed VerifyData call, and the BCL has no SHA-224 / SHA3-224.
            _ => throw new NotSupportedException(
                $"Managed RSA verify is not implemented for mechanism {mechanism.Type}: it has no managed RSA equivalent. " +
                "Provide a CKO_PUBLIC_KEY companion on the token to use the native verify path."),
        };
    }

    // The one PSS profile the BCL's RSASignaturePadding.Pss verifies, per hash-bound PSS mechanism:
    // MGF1 with the message hash and a salt of the hash's output length.
    private static (System.Security.Cryptography.HashAlgorithmName Hash, CKM HashAlg, CKG Mgf, int SaltLength)?
        BclPssProfile(CKM type) => type switch
        {
            CKM.CKM_SHA1_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA1, CKM.CKM_SHA_1, CKG.CKG_MGF1_SHA1, 20),
            CKM.CKM_SHA256_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA256, CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256, 32),
            CKM.CKM_SHA384_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA384, CKM.CKM_SHA384, CKG.CKG_MGF1_SHA384, 48),
            CKM.CKM_SHA512_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA512, CKM.CKM_SHA512, CKG.CKG_MGF1_SHA512, 64),
            CKM.CKM_SHA3_256_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA3_256, CKM.CKM_SHA3_256, CKG.CKG_MGF1_SHA3_256, 32),
            CKM.CKM_SHA3_384_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA3_384, CKM.CKM_SHA3_384, CKG.CKG_MGF1_SHA3_384, 48),
            CKM.CKM_SHA3_512_RSA_PKCS_PSS => (System.Security.Cryptography.HashAlgorithmName.SHA3_512, CKM.CKM_SHA3_512, CKG.CKG_MGF1_SHA3_512, 64),
            _ => null,
        };

    // A CKM_SHAx_RSA_PKCS_PSS mechanism requires CK_RSA_PKCS_PSS_PARAMS, and the token verifies under
    // exactly the parameters given. The BCL verifies only its own profile, so any other parameters (none,
    // an unreadable raw block, another parameter type, or other values) are refused as the token refuses
    // parameters it cannot use: answering under the BCL's profile instead would report a valid signature
    // as invalid, or accept one made under parameters the caller did not ask for.
    private static void RequireBclPssParameters(Mechanism mechanism, CKM hashAlg, CKG mgf, int saltLength)
    {
        if (mechanism.Parameters is CkmRsaPkcsPssParams p
            && p.HashAlg == hashAlg && p.Mgf == mgf && p.SaltLength == saltLength)
            return;

        throw Pkcs11Exception.FromLibrary(CKR.CKR_MECHANISM_PARAM_INVALID,
            $"Pkcs11Key.Verify (managed verify of {mechanism.Type} requires CkmRsaPkcsPssParams({hashAlg}, {mgf}, {saltLength}); " +
            "provide a CKO_PUBLIC_KEY companion on the token to verify under other parameters)");
    }

    private static System.Security.Cryptography.HashAlgorithmName MapEcdsaMechanism(Mechanism mechanism)
        => mechanism.Type switch
        {
            CKM.CKM_ECDSA_SHA1 => System.Security.Cryptography.HashAlgorithmName.SHA1,
            CKM.CKM_ECDSA_SHA256 => System.Security.Cryptography.HashAlgorithmName.SHA256,
            CKM.CKM_ECDSA_SHA384 => System.Security.Cryptography.HashAlgorithmName.SHA384,
            CKM.CKM_ECDSA_SHA512 => System.Security.Cryptography.HashAlgorithmName.SHA512,
            CKM.CKM_ECDSA_SHA3_256 => System.Security.Cryptography.HashAlgorithmName.SHA3_256,
            CKM.CKM_ECDSA_SHA3_384 => System.Security.Cryptography.HashAlgorithmName.SHA3_384,
            CKM.CKM_ECDSA_SHA3_512 => System.Security.Cryptography.HashAlgorithmName.SHA3_512,
            _ => throw new NotSupportedException(
                $"Managed ECDSA verify is not implemented for mechanism {mechanism.Type}. " +
                "Provide a CKO_PUBLIC_KEY companion on the token to use the native verify path."),
        };
}
