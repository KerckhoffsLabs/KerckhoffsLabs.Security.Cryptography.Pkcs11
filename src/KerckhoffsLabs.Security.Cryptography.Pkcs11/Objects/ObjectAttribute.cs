using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

/// <summary>
/// Attribute of a cryptoki object — managed wrapper around CK_ATTRIBUTE.
/// Owns an unmanaged buffer for the value; callers MUST dispose to free it.
/// </summary>
/// <remarks>
/// The value buffer is reference counted (<see cref="SafeNativeBuffer"/>): every read, and every native call the
/// attribute is lent to through a template (<see cref="TemplateLease"/>), holds a use of it. A <see cref="Dispose"/>
/// that lands during one refuses every later read at once, and zeroes and frees the buffer when the last use ends,
/// never under it.
/// </remarks>
public sealed class ObjectAttribute : IDisposable
{
    private readonly NativeCULong _type;
    private readonly NativeCULong _valueLen;

    // The value's bytes, or null for an attribute with no value (pValue NULL_PTR). Owned outright: no other object
    // points into it, so its uses are the only thing that can hold off its release.
    private readonly SafeNativeBuffer? _value;
    private volatile bool _disposed;

    // --- Public read surface -------------------------------------------------

    /// <summary>
    /// Attribute type. A vendor-defined or newer-than-this-library type names no <see cref="CKA"/>
    /// member but is carried exactly.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    public CKA Type
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return (CKA)(ulong)_type;
        }
    }

    /// <summary>Length in bytes of the attribute's value, or 0 if no value.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    public int ValueLength
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (IsUnavailable) return 0;
            return (int)_valueLen;
        }
    }

    /// <summary>
    /// True when the underlying CK_ATTRIBUTE's valueLen is the sentinel -1, indicating
    /// the module refused to disclose the attribute (sensitive/unextractable).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    public bool CannotBeRead
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return IsUnavailable;
        }
    }

    // PKCS#11 sentinel: valueLen set to the all-bits-set value of CK_ULONG
    // (uint.MaxValue on Windows, ulong.MaxValue on Linux-LP64). The module
    // uses this to signal that the attribute is sensitive or unextractable.
    // NativeCULong.MaxValue is exactly that on both platforms.
    private bool IsUnavailable => _valueLen == NativeCULong.MaxValue;

    // --- Marshalling adapter (internal-only; not exposed publicly) ----------

    /// <summary>
    /// Lends this attribute to a native call: takes a use of its value buffer, returned in <paramref name="held"/>
    /// (<see langword="null"/> for an attribute with no value), and returns the <c>CK_ATTRIBUTE</c> that points at it.
    /// The caller releases <paramref name="held"/> once the call has returned; <see cref="TemplateLease"/> is the only
    /// caller.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    internal CK_ATTRIBUTE Lend(out SafeNativeBuffer? held)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _value?.AddRef(this);
        held = _value;
        return new CK_ATTRIBUTE { type = _type, value = _value?.DangerousPointer ?? IntPtr.Zero, valueLen = _valueLen };
    }

    /// <summary>
    /// A copy of the native struct, taken without a use: its <c>pValue</c> stays valid only while this attribute is
    /// neither disposed nor collected, which nothing enforces. For the tests, which inspect a value's layout and drive
    /// the low-level calls by hand over attributes they keep alive; the library itself reaches an attribute's buffer only
    /// through a use (<see cref="TemplateLease"/>, the readers), which <c>TemplateLeaseArchitectureTests</c> checks.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    internal CK_ATTRIBUTE DangerousCkAttribute
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new CK_ATTRIBUTE { type = _type, value = _value?.DangerousPointer ?? IntPtr.Zero, valueLen = _valueLen };
        }
    }

    // --- Constructors --------------------------------------------------------

    /// <summary>
    /// Wraps an existing low-level CK_ATTRIBUTE struct and takes ownership of the buffer it points at, which must be a
    /// block from <see cref="UnmanagedMemory.Allocate"/> that nothing else frees (a value <c>C_GetAttributeValue</c>
    /// filled). The instance frees it on <see cref="Dispose"/>.
    /// </summary>
    internal ObjectAttribute(CK_ATTRIBUTE attribute)
        : this(attribute.type, attribute.valueLen, attribute.value == IntPtr.Zero ? null : SafeNativeBuffer.Adopt(attribute.value))
    {
    }

    private ObjectAttribute(NativeCULong type, NativeCULong valueLen, SafeNativeBuffer? value)
    {
        _type = type;
        _valueLen = valueLen;
        _value = value;
    }

    // One constructor per value shape. A vendor-defined attribute is a CKA value too: CKA is ulong-backed
    // like CK_ATTRIBUTE_TYPE, so (CKA)0x80000123 names it without loss. Every constructor refuses, with
    // ArgumentOutOfRangeException, a type or CK_ULONG value wider than this platform's CK_ULONG (32 bits
    // on Windows) instead of truncating it.

    /// <summary>Creates an attribute of the given type with no value.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type) { (_type, _valueLen, _value) = CreateAttribute(type.ToCULong(), []); }

    /// <summary>Creates an attribute holding a <c>CK_ULONG</c> value.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> or <paramref name="value"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, ulong value)
    {
        Span<byte> buf = stackalloc byte[UnmanagedMemory.NativeULongSize];
        WriteCULong(buf, value, nameof(value));
        (_type, _valueLen, _value) = CreateAttribute(type.ToCULong(), buf);
    }
    /// <summary>Creates an attribute holding a <see cref="CKC"/> value.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> or <paramref name="value"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, CKC value) : this(type, (ulong)value) { }
    /// <summary>Creates an attribute holding a <see cref="CKK"/> value.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> or <paramref name="value"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, CKK value) : this(type, (ulong)value) { }
    /// <summary>Creates an attribute holding a <see cref="CKO"/> value.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> or <paramref name="value"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, CKO value) : this(type, (ulong)value) { }

    /// <summary>Creates an attribute holding a bool value (encoded as a single byte: 0x01 or 0x00).</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, bool value)
    {
        Span<byte> buf = [value ? (byte)0x01 : (byte)0x00];
        (_type, _valueLen, _value) = CreateAttribute(type.ToCULong(), buf);
    }

    /// <summary>Creates an attribute holding a UTF-8 string with no null terminator.</summary>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="value"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        ReadOnlySpan<byte> bytes = Encoding.UTF8.GetBytes(value); // no null terminator
        (_type, _valueLen, _value) = CreateAttribute(type.ToCULong(), bytes);
    }

    /// <summary>
    /// Creates an attribute holding the bytes of <paramref name="value"/>. A <c>byte[]</c> converts to the
    /// span implicitly; a <see langword="null"/> array is an empty value.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, ReadOnlySpan<byte> value)
    {
        (_type, _valueLen, _value) = CreateAttribute(type.ToCULong(), value);
    }

    /// <summary>Creates an attribute holding a date value (encoded as 8-byte ASCII "yyyyMMdd").</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, DateTime value)
    {
        // CK_DATE wire format: 8 ASCII bytes "YYYYMMDD"
        string formatted = value.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
        ReadOnlySpan<byte> bytes = Encoding.ASCII.GetBytes(formatted);
        (_type, _valueLen, _value) = CreateAttribute(type.ToCULong(), bytes);
    }

    /// <summary>Creates an attribute holding a list of nested attributes (encoded as a contiguous CK_ATTRIBUTE[] in unmanaged memory).</summary>
    /// <remarks>
    /// The children's values are copied in: this attribute owns its whole array, so the children may
    /// be disposed, or collected, as soon as the constructor returns.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="value"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    /// <exception cref="ObjectDisposedException">Thrown if one of the children has been disposed.</exception>
    public ObjectAttribute(CKA type, IReadOnlyList<ObjectAttribute> value)
    {
        ArgumentNullException.ThrowIfNull(value);
        NativeCULong nativeType = type.ToCULong();
        if (value.Count == 0)
        {
            (_type, _valueLen, _value) = CreateAttribute(nativeType, []);
            return;
        }

        // Each child is lent under a use, so one disposed is refused (ObjectDisposedException) rather than copied as
        // {type, NULL, 0}, an attribute that is present but empty, which in a CKA_WRAP_TEMPLATE is a different filter
        // than the caller wrote; and one disposed on another thread meanwhile is copied whole, not freed under the copy.
        IntPtr block;
        NativeCULong arrayLength;
        using (TemplateLease children = TemplateLease.Of(value))
            block = AttributeArrayBlock.Create(children.Template, out arrayLength);
        _type = nativeType;
        _valueLen = arrayLength;
        _value = SafeNativeBuffer.Adopt(block);
    }

    /// <summary>Creates an attribute holding a list of <c>CK_ULONG</c> values (encoded as a contiguous CK_ULONG[] in unmanaged memory).</summary>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="value"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> or an element of <paramref name="value"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, IReadOnlyList<ulong> value)
    {
        ArgumentNullException.ThrowIfNull(value);
        NativeCULong nativeType = type.ToCULong();
        int stride = UnmanagedMemory.NativeULongSize;
        byte[] flat = new byte[stride * value.Count];
        for (int i = 0; i < value.Count; i++)
            WriteCULong(flat.AsSpan(i * stride, stride), value[i], nameof(value));
        (_type, _valueLen, _value) = CreateAttribute(nativeType, flat);
    }

    /// <summary>Creates an attribute holding a list of <see cref="CKM"/> values (encoded as a contiguous CK_ULONG[] in unmanaged memory).</summary>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="value"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="type"/> or an element of <paramref name="value"/> is wider than this platform's <c>CK_ULONG</c>.</exception>
    public ObjectAttribute(CKA type, IReadOnlyList<CKM> value)
    {
        ArgumentNullException.ThrowIfNull(value);
        NativeCULong nativeType = type.ToCULong();
        int stride = UnmanagedMemory.NativeULongSize;
        byte[] flat = new byte[stride * value.Count];
        for (int i = 0; i < value.Count; i++)
            WriteCULong(flat.AsSpan(i * stride, stride), (ulong)value[i], nameof(value));
        (_type, _valueLen, _value) = CreateAttribute(nativeType, flat);
    }

    // Writes one CK_ULONG at the platform's width (4 bytes on Windows, 8 on 64-bit Unix), little-endian,
    // after CkULong.From has refused a value that does not fit.
    private static void WriteCULong(Span<byte> destination, ulong value, string paramName)
    {
        _ = CkULong.From(value, paramName);
        if (destination.Length == sizeof(uint))
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(destination, (uint)value);
        else
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(destination, value);
    }

    // --- Read-back -----------------------------------------------------------

    /// <summary>
    /// Starts a use of the value buffer for one read and hands back the value's bytes: exactly the value's length of
    /// them, valid until the returned use is disposed. Every reader goes through here, so none reads the buffer outside
    /// a use, and a <see cref="Dispose"/> on another thread meanwhile frees it only once the read is done.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable), or has a length and no buffer.</exception>
    private SafeNativeBuffer.Use UseValue(out ReadOnlySpan<byte> value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsUnavailable) throw new Pkcs11AttributeException((CKA)(ulong)_type);
        int length = (int)_valueLen;
        if (_value is null)
        {
            if (length != 0) throw new Pkcs11AttributeException((CKA)(ulong)_type);
            value = default;
            return default;
        }

        SafeNativeBuffer.Use use = _value.Acquire(this);
        ReadOnlySpan<byte> bytes = use.Bytes;
        if ((uint)length > (uint)bytes.Length)
        {
            // Not reached for the library's own attributes: a read-back value's length is checked against its buffer
            // (GuardReportedLength) before the buffer is adopted, and every other buffer is sized to its value.
            use.Dispose();
            throw new Pkcs11AttributeException((CKA)(ulong)_type);
        }
        value = bytes[..length];
        return use;
    }

    /// <summary>Reads the value as a PKCS#11 <c>CK_BBOOL</c> (single byte; non-zero is <see langword="true"/>).</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable) or is not exactly one byte.</exception>
    public bool GetValueAsBool()
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        if (value.Length != 1)
            throw new Pkcs11AttributeException((CKA)(ulong)_type);
        return value[0] != 0;
    }

    /// <summary>Reads the value as a platform-width PKCS#11 <c>CK_ULONG</c>.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable) or its length is not that of a platform-width <c>CK_ULONG</c>.</exception>
    public ulong GetValueAsUlong()
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        if (value.Length != UnmanagedMemory.NativeULongSize)
            throw new Pkcs11AttributeException((CKA)(ulong)_type);
        return value.Length == 4
            ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(value)
            : System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(value);
    }

    /// <summary>Reads the value as a UTF-8 string (trailing NUL padding trimmed).</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable).</exception>
    public string GetValueAsString()
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        if (value.IsEmpty) return string.Empty;
        return Encoding.UTF8.GetString(value).TrimEnd('\0');
    }

    /// <summary>Returns a copy of the raw value bytes.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable).</exception>
    public byte[] GetValueAsByteArray()
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        return value.ToArray();
    }

    /// <summary>
    /// Copies the attribute's raw value bytes into <paramref name="destination"/>. Returns the
    /// number of bytes written. Allocates nothing. Use <see cref="ValueLength"/> to size the
    /// destination buffer.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable).</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="destination"/> is too small.</exception>
    public int CopyValueTo(Span<byte> destination)
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        if (destination.Length < value.Length)
            throw new ArgumentException($"Destination too small: needs {value.Length} bytes, got {destination.Length}.", nameof(destination));
        value.CopyTo(destination);
        return value.Length;
    }

    /// <summary>Reads the value as a PKCS#11 <c>CK_DATE</c> (UTC); returns <see langword="null"/> when empty or unparseable.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable) or its length is neither 0 nor 8 bytes.</exception>
    public DateTime? GetValueAsDateTime()
    {
        string s;
        using (SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value))
        {
            if (value.IsEmpty) return null;
            if (value.Length != 8) throw new Pkcs11AttributeException((CKA)(ulong)_type);
            s = Encoding.ASCII.GetString(value);
        }
        if (!DateTime.TryParseExact(s, "yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture,
                                    System.Globalization.DateTimeStyles.None, out DateTime dt))
        {
            return null;
        }
        return DateTime.SpecifyKind(dt, DateTimeKind.Utc);
    }

    /// <summary>Reads the value as a PKCS#11 attribute array (a contiguous <c>CK_ATTRIBUTE[]</c>).</summary>
    /// <remarks>
    /// Each member is a copy that owns its own value, as any other attribute does: it stays readable after this
    /// attribute is disposed or collected, and should be disposed in turn (a member that is not is zeroed and freed
    /// once collected). A copy rather than a view into this attribute's block, which a view could outlive: there is
    /// nothing a member could hold that would keep the block alive without making every member that is never disposed
    /// keep it forever.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable) or its length is not a whole multiple of the <c>CK_ATTRIBUTE</c> size.</exception>
    public ObjectAttribute[] GetValueAsAttributeArray()
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        int stride = UnmanagedMemory.SizeOf<CK_ATTRIBUTE>();
        if (value.Length % stride != 0)
            throw new Pkcs11AttributeException((CKA)(ulong)_type);
        if (value.IsEmpty)
            return [];

        // The members' values lie inside this attribute's block (AttributeArrayBlock), read here under the use.
        CK_ATTRIBUTE[] members = AttributeArrayBlock.ReadMembers(_type, use.Pointer, _valueLen);
        var result = new ObjectAttribute[members.Length];
        int created = 0;
        try
        {
            for (; created < members.Length; created++)
                result[created] = CopyOfMember(members[created]);
        }
        catch
        {
            for (int i = 0; i < created; i++)
                result[i].Dispose();
            throw;
        }
        return result;
    }

    // A member of an attribute array, with a value of its own: its bytes copied, or for an array member its own
    // block laid out afresh. A member with no value keeps its length and no buffer, as AttributeArrayBlock stored it.
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "S6640:Using unsafe code blocks is security-sensitive",
        Justification = "The member's value lives in its parent's native block, which only a pointer reaches. It is read "
        + "once, for the valueLen the parent's block records for it, and copied into a buffer of its own while the "
        + "caller holds a use of the parent's block, so that block cannot be freed under the read.")]
    private static ObjectAttribute CopyOfMember(in CK_ATTRIBUTE member)
    {
        if (!AttributeArrayBlock.HasValue(member))
            return new ObjectAttribute(member.type, member.valueLen, value: null);

        if (AttributeArrayBlock.IsAttributeArray(member.type))
        {
            CK_ATTRIBUTE[] inner = AttributeArrayBlock.ReadMembers(member.type, member.value, member.valueLen);
            IntPtr block = AttributeArrayBlock.Create(inner, out NativeCULong arrayLength);
            return new ObjectAttribute(member.type, arrayLength, SafeNativeBuffer.Adopt(block));
        }

        unsafe
        {
            var bytes = new ReadOnlySpan<byte>((void*)member.value, checked((int)(ulong)member.valueLen));
            return new ObjectAttribute(member.type, member.valueLen, SafeNativeBuffer.CopyOf(bytes));
        }
    }

    /// <summary>Reads the value as a contiguous array of platform-width <c>CK_ULONG</c> values.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable) or its length is not a whole multiple of the <c>CK_ULONG</c> size.</exception>
    public ulong[] GetValueAsUlongArray()
    {
        using SafeNativeBuffer.Use use = UseValue(out ReadOnlySpan<byte> value);
        int stride = UnmanagedMemory.NativeULongSize;
        if (value.Length % stride != 0)
            throw new Pkcs11AttributeException((CKA)(ulong)_type);
        ulong[] result = new ulong[value.Length / stride];
        for (int i = 0; i < result.Length; i++)
        {
            ReadOnlySpan<byte> slice = value.Slice(i * stride, stride);
            result[i] = stride == 4
                ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(slice)
                : System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(slice);
        }
        return result;
    }

    /// <summary>Reads the value as an array of <see cref="CKM"/> mechanism types (unvalidated cast from <c>CK_ULONG[]</c>).</summary>
    /// <remarks>
    /// Vendor-defined and not-yet-named mechanisms come back as unnamed <see cref="CKM"/> values.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the attribute has been disposed.</exception>
    /// <exception cref="Pkcs11AttributeException">Thrown if the value is unreadable (sensitive or unextractable) or its length is not a whole multiple of the <c>CK_ULONG</c> size.</exception>
    public CKM[] GetValueAsCkmArray()
    {
        ulong[] raw = GetValueAsUlongArray();
        CKM[] result = new CKM[raw.Length];
        for (int i = 0; i < raw.Length; i++)
            result[i] = (CKM)raw[i];
        return result;
    }

    // --- Diagnostics -------------------------------------------------------

    // CK_BBOOL attributes: a flag is never secret, so its value is safe to print.
    private static readonly HashSet<CKA> FlagAttributes =
    [
        CKA.CKA_TOKEN, CKA.CKA_PRIVATE, CKA.CKA_MODIFIABLE, CKA.CKA_COPYABLE, CKA.CKA_DESTROYABLE,
        CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE, CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE,
        CKA.CKA_LOCAL, CKA.CKA_ENCRYPT, CKA.CKA_DECRYPT, CKA.CKA_WRAP, CKA.CKA_UNWRAP, CKA.CKA_SIGN,
        CKA.CKA_SIGN_RECOVER, CKA.CKA_VERIFY, CKA.CKA_VERIFY_RECOVER, CKA.CKA_DERIVE,
        CKA.CKA_ENCAPSULATE, CKA.CKA_DECAPSULATE, CKA.CKA_WRAP_WITH_TRUSTED, CKA.CKA_TRUSTED,
        CKA.CKA_ALWAYS_AUTHENTICATE,
    ];

    /// <summary>
    /// Returns a description that is safe to log: the attribute's name, and its value only when the
    /// value can never be secret — a flag, an object class, a key or certificate type, a mechanism, or
    /// a size. Every other value is reported by its length alone.
    /// </summary>
    /// <remarks>
    /// <para>
    /// For example <c>CKA_SENSITIVE = true</c>, <c>CKA_KEY_TYPE = CKK_AES</c>, <c>CKA_VALUE_LEN = 32</c>,
    /// <c>CKA_VALUE (32 bytes)</c>, <c>CKA_LABEL (9 bytes)</c>, <c>CKA_PRIVATE_EXPONENT (unavailable)</c>.
    /// Byte-array and string values — key material, labels, identifiers — are never printed, so a
    /// template or attribute list can be logged or shown in a test failure without leaking a key.
    /// </para>
    /// <para>The format is for diagnostics only and may change; do not parse it.</para>
    /// </remarks>
    /// <returns>A description of the attribute that never contains a byte or string value.</returns>
    public override string ToString()
    {
        if (_disposed) return Disposed;

        var type = (CKA)(ulong)_type;
        string name = Pkcs11AttributeException.Describe(type);

        if (IsUnavailable) return $"{name} (unavailable)";

        int length = (int)_valueLen;
        string? value;
        try
        {
            value = DescribeNonSecretValue(type, length);
        }
        catch (ObjectDisposedException)
        {
            // Disposed on another thread between the check above and the read: the read was refused, not torn.
            return Disposed;
        }
        return value is null ? $"{name} ({length} bytes)" : $"{name} = {value}";
    }

    private const string Disposed = "ObjectAttribute (disposed)";

    // The printable value for an allow-listed attribute of the expected width; null for anything else.
    private string? DescribeNonSecretValue(CKA type, int length)
    {
        if (FlagAttributes.Contains(type))
        {
            if (length != 1) return null;
            return GetValueAsBool() ? "true" : "false";
        }

        if (length != UnmanagedMemory.NativeULongSize) return null;
        return type switch
        {
            CKA.CKA_CLASS => NameOrHex<CKO>(GetValueAsUlong()),
            CKA.CKA_KEY_TYPE => NameOrHex<CKK>(GetValueAsUlong()),
            CKA.CKA_CERTIFICATE_TYPE => NameOrHex<CKC>(GetValueAsUlong()),
            CKA.CKA_KEY_GEN_MECHANISM => NameOrHex<CKM>(GetValueAsUlong()),
            CKA.CKA_VALUE_LEN or CKA.CKA_MODULUS_BITS or CKA.CKA_PRIME_BITS or CKA.CKA_SUBPRIME_BITS
                or CKA.CKA_VALUE_BITS or CKA.CKA_CERTIFICATE_CATEGORY or CKA.CKA_PARAMETER_SET
                => GetValueAsUlong().ToString(System.Globalization.CultureInfo.InvariantCulture),
            _ => null,
        };
    }

    private static string NameOrHex<TEnum>(ulong value) where TEnum : struct, Enum
    {
        var named = (TEnum)Enum.ToObject(typeof(TEnum), value);
        return Enum.IsDefined(named) ? named.ToString() : $"0x{value:X}";
    }

    // --- IDisposable ---------------------------------------------------------

    /// <summary>
    /// Frees the unmanaged buffer backing this attribute's value, zeroing it first. Every later read is refused at once;
    /// a read or a native call still using the buffer finishes on intact bytes, and the buffer is freed when it ends.
    /// </summary>
    /// <remarks>
    /// An attribute nobody disposes has its buffer zeroed and freed by the buffer's own critical finalizer once it is
    /// collected, so key material — a <c>CKA_VALUE</c> holding imported key bytes, say — does not outlive it in
    /// unmanaged memory. The attribute itself has no finalizer.
    /// </remarks>
    public void Dispose()
    {
        _disposed = true;
        _value?.Dispose();
    }

    // --- Private marshalling kernel ------------------------------------------

    private static (NativeCULong Type, NativeCULong ValueLen, SafeNativeBuffer? Value) CreateAttribute(NativeCULong type, ReadOnlySpan<byte> value)
        => value.IsEmpty
            ? (type, (NativeCULong)0, null)
            : (type, (NativeCULong)value.Length, SafeNativeBuffer.CopyOf(value));
}
