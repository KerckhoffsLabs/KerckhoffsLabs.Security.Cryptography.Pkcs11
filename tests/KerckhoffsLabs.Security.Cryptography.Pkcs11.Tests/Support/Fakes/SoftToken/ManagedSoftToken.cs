using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

/// <summary>
/// An in-process PKCS#11 token implemented in managed code, backed by the BCL
/// <c>System.Security.Cryptography</c> primitives. It exercises the <c>Algorithms</c> adapters
/// end-to-end without SoftHSM via an in-memory object store and per-family mechanism dispatchers.
/// This core file holds the object/session model plus symmetric AES; sibling partials add the
/// other families (<c>ManagedSoftToken.Digest.cs</c>, <c>ManagedSoftToken.Hmac.cs</c>, …).
/// It is a <see cref="FakeModule"/>, so every call crosses the real loader and wrappers; a test reaches
/// it through <see cref="FakeModule.Load(Pkcs11LibraryOptions?)"/>, and disposing that library finalizes and releases it.
/// </summary>
internal sealed partial class ManagedSoftToken : FakeModule
{
    public const string TokenLabel = "managed-soft-token";

    /// <inheritdoc/>
    /// <remarks>It does: it keeps every key's attributes, as a token does.</remarks>
    protected internal override bool ModelsKeys => true;
    private const ulong SlotId = 0;

    private ulong _nextHandle = 100;
    private readonly Dictionary<ulong, Dictionary<ulong, byte[]>> _objects = [];
    private readonly HashSet<ulong> _sessions = [];
    private readonly HashSet<ulong> _readWriteSessions = [];

    // The user logged in (login state is per application, PKCS#11 v3.2 section 5.6), reported by C_GetSessionInfo.
    private CKU? _loggedIn;
    private readonly Dictionary<ulong, Queue<ulong>> _finds = [];

    // PKCS#11 "attribute unavailable" sentinel: (CK_ULONG)-1, all-ones at the platform's CK_ULONG
    // width (4 bytes on Windows, 8 on Linux-LP64). NativeCULong.MaxValue is exactly that on both —
    // building it from nuint.MaxValue overflows the checked narrowing on Windows.
    private static readonly NativeCULong AttrUnavailable = NativeCULong.MaxValue;

    // === Lifecycle / discovery ===========================================

    protected override bool ReleasedByFinalize => true;

    protected override CKR C_GetSlotList(bool tokenPresent, NativeBuffer<NativeCULong> slotList, ref NativeCULong count)
    {
        if (slotList.IsNull) { count = (NativeCULong)1; return CKR.CKR_OK; }
        if (slotList.Span.Length < 1) { count = (NativeCULong)1; return CKR.CKR_BUFFER_TOO_SMALL; }
        slotList.Span[0] = (NativeCULong)SlotId;
        count = (NativeCULong)1;
        return CKR.CKR_OK;
    }

    protected override CKR C_GetSlotInfo(NativeCULong slotId, ref CK_SLOT_INFO info) => CKR.CKR_OK;

    protected override CKR C_GetTokenInfo(NativeCULong slotId, ref CK_TOKEN_INFO info)
    {
        NativeTestStructs.FillPadded(info.Label, TokenLabel);
        return CKR.CKR_OK;
    }

    /// <summary>Whether <c>C_GetMechanismList</c> lists <c>CKM_AES_KEY_WRAP_KWP</c>, which the token
    /// implements either way — lets tests exercise an adapter's path for a token that lacks it.</summary>
    public bool AdvertisesAesKeyWrapKwp { get; set; } = true;

    /// <summary>Whether <c>C_GetMechanismList</c> lists the combined hash-and-sign <c>CKM_ECDSA_SHA256/384/512</c>
    /// and <c>CKM_DSA_SHA256/384/512</c>, which the token implements either way. Off by default, so an adapter
    /// takes its hash-then-raw-mechanism path; tests turn it on to see the adapter choose the combined one.</summary>
    public bool AdvertisesCombinedSignatureMechanisms { get; set; }

    /// <summary>The <c>CKF_*</c> flags <c>C_GetMechanismInfo</c> reports for <c>CKM_AES_KEY_WRAP_KWP</c>.
    /// Encryption, decryption, wrap and unwrap by default; a token can list the mechanism for
    /// <c>C_WrapKey</c>/<c>C_UnwrapKey</c> only (Craton HSM does), which tests set here.</summary>
    public ulong AesKeyWrapKwpFlags { get; set; } = CKF.CKF_ENCRYPT | CKF.CKF_DECRYPT | CKF.CKF_WRAP | CKF.CKF_UNWRAP;

    // Answers for CKM_AES_KEY_WRAP_KWP only; every other mechanism keeps the not-supported answer the
    // token gave before it implemented this function.
    protected override CKR C_GetMechanismInfo(NativeCULong slotId, NativeCULong type, ref CK_MECHANISM_INFO info)
    {
        if ((CKM)(ulong)type != CKM.CKM_AES_KEY_WRAP_KWP)
            return CKR.CKR_FUNCTION_NOT_SUPPORTED;
        if (!AdvertisesAesKeyWrapKwp)
            return CKR.CKR_MECHANISM_INVALID;
        info.MinKeySize = (NativeCULong)16;
        info.MaxKeySize = (NativeCULong)32;
        info.Flags = (NativeCULong)AesKeyWrapKwpFlags;
        return CKR.CKR_OK;
    }

    protected override CKR C_GetMechanismList(NativeCULong slotId, NativeBuffer<NativeCULong> mechanismList, ref NativeCULong count)
    {
        CKM[] mechs =
        [
            CKM.CKM_AES_KEY_GEN, CKM.CKM_AES_CBC, CKM.CKM_AES_CBC_PAD, CKM.CKM_AES_ECB,
            CKM.CKM_GENERIC_SECRET_KEY_GEN,
            CKM.CKM_SHA256, CKM.CKM_SHA384, CKM.CKM_SHA512,
            CKM.CKM_SHA3_256, CKM.CKM_SHA3_384, CKM.CKM_SHA3_512,
            CKM.CKM_SHA256_HMAC, CKM.CKM_SHA384_HMAC, CKM.CKM_SHA512_HMAC,
            .. (CKM[])(AdvertisesAesKeyWrapKwp ? [CKM.CKM_AES_KEY_WRAP_KWP] : []),
            .. (CKM[])(Sha224Digest is not null ? [CKM.CKM_SHA224] : []),
            .. (CKM[])(AdvertisesCombinedSignatureMechanisms
                ? [CKM.CKM_ECDSA_SHA256, CKM.CKM_ECDSA_SHA384, CKM.CKM_ECDSA_SHA512, CKM.CKM_DSA_SHA256, CKM.CKM_DSA_SHA384, CKM.CKM_DSA_SHA512]
                : []),
        ];
        if (mechanismList.IsNull) { count = (NativeCULong)mechs.Length; return CKR.CKR_OK; }
        if (mechanismList.Span.Length < mechs.Length) { count = (NativeCULong)mechs.Length; return CKR.CKR_BUFFER_TOO_SMALL; }
        for (int i = 0; i < mechs.Length; i++)
            mechanismList.Span[i] = (NativeCULong)(ulong)mechs[i];
        count = (NativeCULong)mechs.Length;
        return CKR.CKR_OK;
    }

    protected override CKR C_OpenSession(NativeCULong slotId, NativeCULong flags, IntPtr application, IntPtr notify, ref NativeCULong session)
    {
        ulong id = (ulong)NewSessionHandle();
        _sessions.Add(id);
        if (((ulong)flags & CKF.CKF_RW_SESSION) != 0)
            _readWriteSessions.Add(id);
        session = (NativeCULong)id;
        return CKR.CKR_OK;
    }

    protected override CKR C_CloseSession(NativeCULong session)
    {
        ulong s = (ulong)session;
        _sessions.Remove(s);
        _readWriteSessions.Remove(s);
        _ops.Remove(s);
        _finds.Remove(s);
        return CKR.CKR_OK;
    }

    protected override CKR C_GetSessionInfo(NativeCULong session, ref CK_SESSION_INFO info)
    {
        ulong s = (ulong)session;
        bool readWrite = _readWriteSessions.Contains(s);
        info.SlotId = (NativeCULong)SlotId;
        info.Flags = (NativeCULong)(CKF.CKF_SERIAL_SESSION | (readWrite ? CKF.CKF_RW_SESSION : 0));
        info.State = (NativeCULong)(ulong)(_loggedIn switch
        {
            CKU.CKU_SO => CKS.CKS_RW_SO_FUNCTIONS,
            CKU.CKU_USER => readWrite ? CKS.CKS_RW_USER_FUNCTIONS : CKS.CKS_RO_USER_FUNCTIONS,
            _ => readWrite ? CKS.CKS_RW_PUBLIC_SESSION : CKS.CKS_RO_PUBLIC_SESSION,
        });
        return CKR.CKR_OK;
    }

    protected override CKR C_Login(NativeCULong session, NativeCULong userType, ReadOnlySpan<byte> pin)
    {
        var user = (CKU)(ulong)userType;
        if (user != CKU.CKU_CONTEXT_SPECIFIC)
            _loggedIn = user;
        return CKR.CKR_OK;
    }

    /// <summary>Number of times <c>C_Logout</c> has been invoked. Used to assert logout-on-dispose.</summary>
    public int LogoutCallCount { get; private set; }

    /// <summary>Return value the next <c>C_Logout</c> should report. Lets tests exercise the
    /// best-effort swallow path (e.g. <see cref="CKR.CKR_USER_NOT_LOGGED_IN"/>).</summary>
    public CKR LogoutResult { get; set; } = CKR.CKR_OK;

    protected override CKR C_Logout(NativeCULong session)
    {
        LogoutCallCount++;
        if (LogoutResult == CKR.CKR_OK)
            _loggedIn = null;
        return LogoutResult;
    }

    // === Objects =========================================================

    protected override CKR C_GenerateKey(NativeCULong session, CK_MECHANISM mechanism, CK_ATTRIBUTE[] template, ref NativeCULong key)
    {
        if (!_sessions.Contains((ulong)session)) return CKR.CKR_SESSION_HANDLE_INVALID;
        var keyGen = (CKM)(ulong)mechanism.Mechanism;
        if (keyGen is not (CKM.CKM_AES_KEY_GEN or CKM.CKM_GENERIC_SECRET_KEY_GEN))
            return CKR.CKR_MECHANISM_INVALID;

        var attrs = ReadTemplate(template);
        if (!attrs.TryGetValue((ulong)CKA.CKA_VALUE_LEN, out var vl)) return CKR.CKR_TEMPLATE_INCOMPLETE;
        int len = (int)ToUlong(vl);
        if (len <= 0 || (keyGen == CKM.CKM_AES_KEY_GEN && len is not (16 or 24 or 32)))
            return CKR.CKR_ATTRIBUTE_VALUE_INVALID;

        attrs[(ulong)CKA.CKA_VALUE] = RandomNumberGenerator.GetBytes(len);
        attrs.TryAdd((ulong)CKA.CKA_CLASS, UlongAttr((ulong)CKO.CKO_SECRET_KEY));
        RecordProtectionHistory(attrs, generated: true);
        key = (NativeCULong)Store(attrs);
        return CKR.CKR_OK;
    }

    protected override CKR C_CreateObject(NativeCULong session, CK_ATTRIBUTE[] template, ref NativeCULong objectId)
    {
        var attrs = ReadTemplate(template);
        // A token reports CKA_VALUE_LEN for a secret key it was handed the value of, as it does for one it
        // generated; adapters read the key size from it. DES-family keys have a fixed length and no
        // CKA_VALUE_LEN at all.
        if (attrs.TryGetValue((ulong)CKA.CKA_CLASS, out var cls) && ToUlong(cls) == (ulong)CKO.CKO_SECRET_KEY
            && !(attrs.TryGetValue((ulong)CKA.CKA_KEY_TYPE, out var type) && (CKK)ToUlong(type) is CKK.CKK_DES or CKK.CKK_DES2 or CKK.CKK_DES3)
            && attrs.TryGetValue((ulong)CKA.CKA_VALUE, out var value) && !attrs.ContainsKey((ulong)CKA.CKA_VALUE_LEN))
            attrs[(ulong)CKA.CKA_VALUE_LEN] = UlongAttr((ulong)value.Length);
        RecordProtectionHistory(attrs, generated: false);
        ulong handle = Store(attrs);
        RegisterImportedAsymKey(handle, attrs); // reconstructs a live BCL DSA for CKK_DSA imports
        objectId = (NativeCULong)handle;
        return CKR.CKR_OK;
    }

    /// <summary>When set, the next <c>C_DestroyObject</c> reports this code and leaves the object
    /// in place — lets tests exercise the path where a token rejects the destroy.</summary>
    public CKR? DestroyObjectResultOverride { get; set; }

    protected override CKR C_DestroyObject(NativeCULong session, NativeCULong objectId)
    {
        if (DestroyObjectResultOverride is { } forced)
            return forced;
        return _objects.Remove((ulong)objectId) ? CKR.CKR_OK : CKR.CKR_OBJECT_HANDLE_INVALID;
    }

    /// <summary>When non-zero, <c>C_GetAttributeValue</c> reports every <c>CKA_VALUE</c> this many bytes
    /// longer (zero-padded) or shorter (truncated) than stored, as a token that ignores
    /// <c>CKA_VALUE_LEN</c> would. Lets tests exercise the library's read-back length checks.</summary>
    public int ValueLengthSkew { get; set; }

    protected override CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectId, Span<CK_ATTRIBUTE> template)
    {
        if (!_objects.TryGetValue((ulong)objectId, out var obj)) return CKR.CKR_OBJECT_HANDLE_INVALID;

        CKR rv = CKR.CKR_OK;
        int n = template.Length;
        for (int i = 0; i < n; i++)
        {
            ulong type = (ulong)template[i].type;
            if (!obj.TryGetValue(type, out var val))
            {
                // PKCS#11 sentinel: ulValueLen = (CK_ULONG)-1 marks an unavailable attribute.
                template[i].valueLen = AttrUnavailable;
                rv = CKR.CKR_ATTRIBUTE_TYPE_INVALID; // non-fatal in the caller's two-pass read
                continue;
            }

            if (ValueLengthSkew != 0 && type == (ulong)CKA.CKA_VALUE)
            {
                byte[] skewed = new byte[Math.Max(0, val.Length + ValueLengthSkew)];
                val.AsSpan(0, Math.Min(val.Length, skewed.Length)).CopyTo(skewed);
                val = skewed;
            }

            // Pass 1 (value == NULL): report the size. Pass 2: copy into the caller's buffer.
            if (template[i].value != IntPtr.Zero)
                UnmanagedMemory.Write(template[i].value, val);
            template[i].valueLen = (NativeCULong)(ulong)val.Length;
        }
        return rv;
    }

    // === Find ============================================================

    protected override CKR C_FindObjectsInit(NativeCULong session, CK_ATTRIBUTE[] template)
    {
        var filter = ReadTemplate(template);
        var matches = _objects
            .Where(kv => filter.All(f => kv.Value.TryGetValue(f.Key, out var v) && v.AsSpan().SequenceEqual(f.Value)))
            .Select(kv => kv.Key);
        _finds[(ulong)session] = new Queue<ulong>(matches);
        return CKR.CKR_OK;
    }

    protected override CKR C_FindObjects(NativeCULong session, Span<NativeCULong> objects, ref NativeCULong objectCount)
    {
        if (!_finds.TryGetValue((ulong)session, out var q)) { objectCount = (NativeCULong)0; return CKR.CKR_OK; }
        int i = 0;
        while (i < objects.Length && q.Count > 0) objects[i++] = (NativeCULong)q.Dequeue();
        objectCount = (NativeCULong)(ulong)i;
        return CKR.CKR_OK;
    }

    protected override CKR C_FindObjectsFinal(NativeCULong session)
    {
        _finds.Remove((ulong)session);
        return CKR.CKR_OK;
    }

    // === Random ==========================================================

    protected override CKR C_GenerateRandom(NativeCULong session, Span<byte> randomData)
    {
        RandomNumberGenerator.Fill(randomData);
        return CKR.CKR_OK;
    }

    // (Symmetric encrypt/decrypt — block ciphers + AEAD — lives in ManagedSoftToken.Symmetric.cs.)

    // === Helpers =========================================================

    // CKA_ALWAYS_SENSITIVE / CKA_NEVER_EXTRACTABLE as PKCS#11 has the token keep them on a secret or private
    // key: false for a key it was handed the value of (C_CreateObject); from the key's own CKA_SENSITIVE /
    // CKA_EXTRACTABLE when it generated it; and, when it derived it, only while the base key's are still true.
    private static void RecordProtectionHistory(Dictionary<ulong, byte[]> attrs, bool generated, Dictionary<ulong, byte[]>? baseKey = null)
    {
        if (!(attrs.TryGetValue((ulong)CKA.CKA_CLASS, out var cls) && (CKO)ToUlong(cls) is CKO.CKO_SECRET_KEY or CKO.CKO_PRIVATE_KEY))
            return;
        static bool Bool(Dictionary<ulong, byte[]>? a, CKA type) => a is not null && a.TryGetValue((ulong)type, out var v) && v.Length > 0 && v[0] != 0;
        bool sensitive = Bool(attrs, CKA.CKA_SENSITIVE), extractable = Bool(attrs, CKA.CKA_EXTRACTABLE);
        bool alwaysSensitive = generated && sensitive && (baseKey is null || Bool(baseKey, CKA.CKA_ALWAYS_SENSITIVE));
        bool neverExtractable = generated && !extractable && (baseKey is null || Bool(baseKey, CKA.CKA_NEVER_EXTRACTABLE));
        attrs[(ulong)CKA.CKA_ALWAYS_SENSITIVE] = [alwaysSensitive ? (byte)1 : (byte)0];
        attrs[(ulong)CKA.CKA_NEVER_EXTRACTABLE] = [neverExtractable ? (byte)1 : (byte)0];
        // A token always reports CKA_TOKEN; a key created without it is a session object (PKCS#11 default).
        attrs.TryAdd((ulong)CKA.CKA_TOKEN, [0]);
    }

    /// <summary>
    /// Whether every object stored reports the common attributes a template may leave out, at the token's default, as
    /// a compliant token does: <c>CKA_PRIVATE</c> (true for private and secret keys, false for any other class),
    /// <c>CKA_LABEL</c> (empty) and, for keys and certificates, <c>CKA_ID</c> (empty). Off by default, where an object
    /// made without them lacks them, so the library's one-call identity read finds them unreadable and falls back to
    /// its generic reader. Call-count tests turn it on to measure what a compliant token costs.
    /// </summary>
    public bool ReportsDefaultAttributes { get; init; }

    private ulong Store(Dictionary<ulong, byte[]> attrs)
    {
        if (ReportsDefaultAttributes && attrs.TryGetValue((ulong)CKA.CKA_CLASS, out var classValue))
        {
            var objectClass = (CKO)ToUlong(classValue);
            attrs.TryAdd((ulong)CKA.CKA_PRIVATE, [objectClass is CKO.CKO_PRIVATE_KEY or CKO.CKO_SECRET_KEY ? (byte)1 : (byte)0]);
            attrs.TryAdd((ulong)CKA.CKA_LABEL, []);
            if (objectClass is CKO.CKO_PUBLIC_KEY or CKO.CKO_PRIVATE_KEY or CKO.CKO_SECRET_KEY or CKO.CKO_CERTIFICATE)
                attrs.TryAdd((ulong)CKA.CKA_ID, []);
        }
        ulong handle = _nextHandle++;
        _objects[handle] = attrs;
        return handle;
    }

    private static Dictionary<ulong, byte[]> ReadTemplate(ReadOnlySpan<CK_ATTRIBUTE> template)
    {
        var dict = new Dictionary<ulong, byte[]>();
        int n = template.Length;
        for (int i = 0; i < n; i++)
        {
            ulong type = (ulong)template[i].type;
            byte[] val = template[i].value != IntPtr.Zero && (int)template[i].valueLen > 0
                ? UnmanagedMemory.Read(template[i].value, (int)template[i].valueLen)
                : [];
            dict[type] = val;
        }
        return dict;
    }

    private static ulong ToUlong(byte[] b) => b.Length switch
    {
        8 => BitConverter.ToUInt64(b),
        4 => BitConverter.ToUInt32(b),
        1 => b[0],
        _ => 0,
    };
}
