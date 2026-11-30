using System.Collections.Concurrent;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

/// <summary>
/// Owns every unmanaged byte a single PKCS#11 call needs for its mechanism parameters: the
/// <c>CK_MECHANISM</c> block and any buffers its pointer fields address.
/// </summary>
/// <remarks>
/// The lifetime is the call, not the parameter object. That is what lets <c>Ckm*Params</c> hold
/// managed data only — nothing survives the operation, so nothing needs an owner, a disposal order,
/// or a rule against sharing one instance across two mechanisms.
/// The bytes come from one <see cref="ChunkSize"/>-byte <see cref="UnmanagedMemory"/> block per call, carved
/// by bump allocation, so a GCM call with AAD makes one tracked allocation rather than three. A request
/// larger than a chunk gets a block of its own, and a request that does not fit in what is left of the
/// chunk starts another. Every block is tracked by the leak harness and zeroized whole as it is freed:
/// padding and the unused tail included, since parameters such as PBKDF2 passwords and HKDF salts carry
/// secrets. A carved pointer belongs to the scope and is never freed on its own;
/// <see cref="UnmanagedMemory.Free"/> refuses one, as it refuses any address it did not hand out.
/// Key-valued parameters need the session performing the call; a call made on one uses the
/// <c>SessionParameterScope</c> above this layer, which adds that.
/// </remarks>
internal class MechanismParameterScope : IDisposable
{
    /// <summary>The bytes one chunk holds: enough for the parameters of every common mechanism.</summary>
    internal const int ChunkSize = 256;

    /// <summary>
    /// Every byte carved from a chunk is aligned to this: CK_ULONG and pointer alignment, which every
    /// <c>CK_*</c> parameter struct needs on LP64 and LLP64.
    /// </summary>
    internal const int Alignment = 8;

    /// <summary>
    /// Where each live carve starts and how many bytes it was asked for, or <see langword="null"/>, which
    /// is the default: the library never records them. The tests turn it on, by reflection, so that their
    /// bounds checks see each carve as a block of its own: without it, a pointer that overran its carve
    /// into the next one would still lie inside the chunk, and pass.
    /// </summary>
    // Written only by the tests' reflection, so the compiler sees it never assigned and never changed.
#pragma warning disable CS0649, IDE0044
    private static ConcurrentDictionary<IntPtr, int>? s_carves;
#pragma warning restore CS0649, IDE0044

    private IntPtr _chunk;
    private int _used;
    private List<IntPtr>? _more;
    private bool _disposed;

    /// <summary>Throws if this scope has been disposed.</summary>
    /// <exception cref="ObjectDisposedException">The scope has been disposed.</exception>
    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Allocates <paramref name="size"/> zeroed bytes owned by this scope.</summary>
    /// <remarks>The pointer belongs to the scope: never free it on its own.</remarks>
    public IntPtr Allocate(int size)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (size <= 0) return IntPtr.Zero;
        if (size > ChunkSize) return Keep(UnmanagedMemory.Allocate(size));

        int aligned = (size + Alignment - 1) & ~(Alignment - 1);
        if (_chunk == IntPtr.Zero || _used + aligned > ChunkSize)
        {
            if (_chunk != IntPtr.Zero) Keep(_chunk);
            _chunk = UnmanagedMemory.Allocate(ChunkSize);
            _used = 0;
        }

        IntPtr p = _chunk + _used;
        _used += aligned;
        s_carves?.TryAdd(p, size);
        return p;
    }

    private IntPtr Keep(IntPtr block)
    {
        (_more ??= []).Add(block);
        return block;
    }

    /// <summary>Copies <paramref name="bytes"/> into a new block owned by this scope.</summary>
    /// <returns><see cref="IntPtr.Zero"/> for an empty span, which is what PKCS#11 expects for an absent buffer.</returns>
    public IntPtr Write(ReadOnlySpan<byte> bytes)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (bytes.IsEmpty) return IntPtr.Zero;

        IntPtr p = Allocate(bytes.Length);
        UnmanagedMemory.Write(p, bytes);
        return p;
    }

    /// <summary>Marshals a single struct into a new block owned by this scope.</summary>
    public IntPtr WriteStruct<T>(in T value) where T : unmanaged
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        IntPtr p = Allocate(UnmanagedMemory.SizeOf<T>());
        UnmanagedMemory.Write(p, in value);
        return p;
    }

    /// <summary>
    /// Writes a mechanism's parameter struct into a new block owned by this scope, in the platform's
    /// layout, and returns it with its length.
    /// </summary>
    public Pkcs11ParameterBlock WriteParameter<T>(in T value) where T : unmanaged
        => new(WriteStruct(in value), UnmanagedMemory.SizeOf<T>());

    /// <summary>Marshals a contiguous array of structs into a new block owned by this scope.</summary>
    public IntPtr WriteStructArray<T>(ReadOnlySpan<T> values) where T : unmanaged
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (values.IsEmpty) return IntPtr.Zero;

        int size = UnmanagedMemory.SizeOf<T>();
        IntPtr p = Allocate(size * values.Length);
        for (int i = 0; i < values.Length; i++)
            UnmanagedMemory.Write(IntPtr.Add(p, i * size), in values[i]);
        return p;
    }

    /// <summary>Releases every block, newest first. <see cref="UnmanagedMemory.Free"/> zeroizes each one whole.</summary>
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    /// <summary>Releases every block, newest first.</summary>
    /// <param name="disposing">Always <see langword="true"/>: the scope has no finalizer.</param>
    protected virtual void Dispose(bool disposing)
    {
        if (_disposed) return;
        _disposed = true;
        Release(ref _chunk);
        if (_more is null) return;
        for (int i = _more.Count - 1; i >= 0; i--)
        {
            IntPtr block = _more[i];
            Release(ref block);
        }
        _more = null;
    }

    private static void Release(ref IntPtr block)
    {
        if (block == IntPtr.Zero) return;
        if (s_carves is { } carves)
        {
            nuint start = (nuint)block;
            foreach (IntPtr carve in carves.Keys)
            {
                if ((nuint)carve >= start && (nuint)carve - start < ChunkSize)
                    carves.TryRemove(carve, out _);
            }
        }
        UnmanagedMemory.Free(ref block);
    }
}
