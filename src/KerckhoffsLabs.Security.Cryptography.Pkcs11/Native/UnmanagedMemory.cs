using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

/// <summary>
/// Utility class that helps to manage unmanaged memory. Internal to the assembly —
/// callers needing this surface should expose the relevant lifecycle through a
/// high-level type (see <c>Mechanism</c>, <c>ObjectAttribute</c>).
/// Visible to the test assembly via <c>InternalsVisibleTo</c> for the leak-detection
/// harness (<see cref="OutstandingAllocationCount"/>).
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "S6640:Using unsafe code blocks is security-sensitive",
    Justification = "This type exists to read and write raw unmanaged addresses: allocate a block, zero it, "
    + "copy bytes in or out, free it. Dereferencing an IntPtr is only expressible in unsafe code, "
    + "and .NET offers no safe API that reinterprets an arbitrary address as a managed reference — "
    + "by design. Suppressed at the type so the rule keeps its value elsewhere. The safety argument "
    + "is the unmanaged generic constraint, which makes every struct copy blittable by construction, "
    + "plus a null check on every entry point and NativeStructLayoutTests asserting managed and "
    + "marshalled layouts agree for every native struct.")]
internal static class UnmanagedMemory
{
    /// <summary>
    /// Size in bytes of one CK_ULONG (<see cref="NativeCULong"/>) for the current build: 4 on Windows
    /// and 32-bit Unix, 8 on 64-bit Unix. The runtime guard in
    /// <see cref="LowLevelPkcs11Library"/> ensures this matches the host's native CK_ULONG width.
    /// </summary>
    /// <remarks>
    /// Measured with <see cref="Unsafe.SizeOf{T}"/>, not <c>Marshal.SizeOf</c>: CK_ULONG crosses the
    /// boundary by value through the <c>delegate* unmanaged[Cdecl]</c> signatures, which under
    /// <c>[assembly: DisableRuntimeMarshalling]</c> use the blittable layout. <see cref="NativeCULong"/>
    /// wraps a single primitive, so both agree — but the blittable size is the one that governs here.
    /// </remarks>
    public static int NativeULongSize { get; } = Unsafe.SizeOf<NativeCULong>();

    /// <summary>
    /// Bytes in front of every block: its size, then a canary over the size and the block's address.
    /// Sixteen, a multiple of every alignment the allocator guarantees (8 on 32-bit Windows, 16 on 64-bit
    /// platforms), so the block keeps the alignment a block straight from the allocator had.
    /// </summary>
    private const int HeaderSize = 16;

    /// <summary>Written over a block's canary as it is freed, before it is zeroed and given back.</summary>
    private const long FreedTag = unchecked((long)0xF4EE_D0F4_EED0_F4EE);

    /// <summary>
    /// A per-process secret folded into every canary, so a value a module writes into a header by underrunning
    /// a block it was lent cannot be one that passes the check by chance or by design.
    /// </summary>
    private static readonly long s_canarySecret = NewCanarySecret();

    /// <summary>
    /// Every live block, by address and size — kept only while <see cref="IsTracking"/>, which a Debug build and
    /// the test assembly turn on. A Release build sizes each block from its header instead.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Not on the production path because it was its cost: every allocation and free in the process went
    /// through this one dictionary, a node allocation and a shared write each, and under contention the
    /// threads queued on its buckets (CP-015: GCM encrypt −12% on one thread, −15% at four).
    /// </para>
    /// <para>
    /// Concurrent rather than a dictionary behind a lock, and the distinction is not about throughput.
    /// <see cref="Free"/> runs on the finalizer thread — <see cref="SafeNativeBuffer"/> has a critical finalizer — so a
    /// process-global lock here would let one application thread holding it stall finalization for the entire
    /// process, not just for this library.
    /// </para>
    /// <para>
    /// The test assembly reads it by reflection (<c>LiveAllocations</c>, by this name and type) to check that
    /// every pointer the library lends a module lies inside a live block.
    /// </para>
    /// </remarks>
    private static readonly ConcurrentDictionary<IntPtr, int> _allocations = new();

    private static volatile bool s_tracking =
#if DEBUG
        true;
#else
        false;
#endif

    /// <summary>Whether blocks are kept in the registry: on in a Debug build and once <see cref="Track"/> has run.</summary>
    internal static bool IsTracking => s_tracking;

    /// <summary>
    /// Keeps every block from now on in the registry, so that <see cref="OutstandingAllocationCount"/> counts
    /// them and a double or foreign free throws instead of failing fast. For the test assembly, which calls it
    /// as it loads: a block allocated before it is not in the registry, and freeing it afterwards throws.
    /// </summary>
    internal static void Track() => s_tracking = true;

    /// <summary>
    /// Number of unmanaged allocations currently outstanding (allocated but not yet freed), while
    /// <see cref="IsTracking"/>; always 0 otherwise.
    /// </summary>
    /// <remarks>
    /// Intended for diagnostic and leak-detection tests. To measure leaks across a workload,
    /// snapshot this value before and after; do not assume it is zero between tests, since
    /// other in-process allocations may be outstanding.
    /// </remarks>
    public static int OutstandingAllocationCount => _allocations.Count;

    [ThreadStatic]
    private static int t_allocationCount;

    /// <summary>
    /// How many blocks <see cref="Allocate"/> has handed out on the calling thread, ever. Tests compare it
    /// before and after a call to prove the call allocated nothing, unaffected by other threads.
    /// </summary>
    internal static int ThreadAllocationCount => t_allocationCount;

    /// <summary>
    /// Allocates unmanaged zero-filled memory
    /// </summary>
    /// <param name="size">Number of bytes required</param>
    /// <returns>Pointer to newly allocated unmanaged zero-filled memory</returns>
    /// <remarks>
    /// The block is preceded by a header holding its size and a canary (see <see cref="Free"/>). Allocated and
    /// then cleared over the requested size only, as before: asking the allocator for zeroed memory cost 20% on
    /// a single-thread GCM encrypt.
    /// </remarks>
    public static unsafe IntPtr Allocate(int size)
    {
        if (size < 0)
            throw new ArgumentException("Value has to be positive number", nameof(size));

        long* header = (long*)NativeMemory.Alloc((nuint)size + HeaderSize);
        IntPtr memory = (IntPtr)((byte*)header + HeaderSize);
        NativeMemory.Clear((void*)memory, (nuint)size);
        header[0] = size;
        header[1] = Canary(memory, size);
        t_allocationCount++;

        if (s_tracking && !_allocations.TryAdd(memory, size))
        {
            // The allocator handed out an address the tracker thinks is already live — would mean a block given
            // back to it some other way than Free.
            throw new InvalidOperationException(
                $"Allocation tracker corrupted: {_allocations[memory]} bytes already tracked at {memory}.");
        }

        return memory;
    }

    /// <summary>
    /// Frees previously allocated unmanaged memory. Zeroes the buffer before releasing
    /// it so that IVs, nonces, AAD, context bytes, attribute values, and CKA_VALUE reads
    /// (including the ML-KEM extract-and-destroy path) do not linger in the unmanaged
    /// heap after the allocator reuses the block. Mirrors the
    /// <see cref="SecurePin"/> / <see cref="SecurePassword"/> zeroize pattern.
    /// </summary>
    /// <param name="memory">Pointer to the previously allocated unmanaged memory</param>
    /// <remarks>
    /// <para>
    /// The claim is the exchange of <paramref name="memory"/> with zero: of a <c>Dispose</c> and a finalizer
    /// racing on the same owner field, one takes the block and the other finds zero and returns. That is the
    /// double free this code has actually had (a copied owner, see <c>FreeAllocatedBlocks</c>), and it no longer
    /// needs a process-wide registry to be caught. Each owner must hand over the field itself, not a copy.
    /// </para>
    /// <para>
    /// The size to zeroize is read from the block's header, so the header is checked before anything is written:
    /// a canary over the size, the address and a per-process secret. A double free that gets past the owner
    /// claim, a pointer that is not a block (a carve of a <see cref="MechanismParameterScope"/> chunk, say) or a
    /// header a module overwrote by underrunning a block it was lent all fail that check, and the process stops
    /// (<see cref="Environment.FailFast(string)"/>): zeroizing or freeing by a corrupted size would turn the bug
    /// into heap corruption. While <see cref="IsTracking"/>, the registry is consulted first and refuses such a
    /// pointer with an exception instead, without reading the header.
    /// </para>
    /// </remarks>
    public static unsafe void Free(ref IntPtr memory)
    {
        IntPtr block = Interlocked.Exchange(ref memory, IntPtr.Zero);
        if (block == IntPtr.Zero)
            return;

        if (s_tracking && !_allocations.TryRemove(block, out _))
        {
            memory = block;
            throw new InvalidOperationException(
                $"Cannot free untracked memory at {block} — not allocated through {nameof(UnmanagedMemory)} or already freed.");
        }

        if (!TryReadHeader(block, out int size))
            Environment.FailFast($"{nameof(UnmanagedMemory)}: a block's header failed its check as the block was freed — a double or foreign free, or a buffer underrun.");

        long* header = (long*)((byte*)block - HeaderSize);
        header[1] = FreedTag;
        CryptographicOperations.ZeroMemory(new Span<byte>((void*)block, size));
        NativeMemory.Free(header);
    }

    /// <summary>
    /// Reads the size from the header in front of <paramref name="block"/>, if its canary holds. Reads only:
    /// <see cref="Free"/> writes nothing into a block whose header fails.
    /// </summary>
    /// <remarks>Internal for the tests of the check itself, which cannot reach it through a free that fails fast.</remarks>
    internal static unsafe bool TryReadHeader(IntPtr block, out int size)
    {
        long* header = (long*)((byte*)block - HeaderSize);
        long word = header[0];
        if (header[1] != Canary(block, word) || word is < 0 or > int.MaxValue)
        {
            size = 0;
            return false;
        }

        size = (int)word;
        return true;
    }

    private static long Canary(IntPtr block, long size) => unchecked(s_canarySecret ^ (long)block ^ (size * (long)0x9E37_79B9_7F4A_7C15));

    private static long NewCanarySecret()
    {
        Span<byte> bytes = stackalloc byte[sizeof(long)];
        RandomNumberGenerator.Fill(bytes);
        return BitConverter.ToInt64(bytes);
    }

    /// <summary>
    /// Zeroes <paramref name="size"/> bytes of unmanaged memory at <paramref name="memory"/>
    /// using <see cref="CryptographicOperations.ZeroMemory(Span{byte})"/> — guaranteed not to
    /// be elided by the JIT.
    /// </summary>
    /// <remarks>
    /// Internal seam exposed for the zero-on-free regression test; production code should go
    /// through <see cref="Free"/>.
    /// </remarks>
    internal static void Zeroize(IntPtr memory, int size)
    {
        if (memory == IntPtr.Zero || size <= 0) return;
        unsafe { CryptographicOperations.ZeroMemory(new Span<byte>((void*)memory, size)); }
    }

    /// <summary>
    /// Returns the unmanaged size of the <typeparamref name="T"/> struct in bytes.
    /// For <c>[PackedForPkcs11]</c>-marked types, returns the Windows-packed sibling size on
    /// Windows and the natural size on Linux/macOS; otherwise the blittable size.
    /// </summary>
    /// <remarks>
    /// Measures the blittable layout, which is the one that governs under
    /// <c>[assembly: DisableRuntimeMarshalling]</c>. Every native struct is verified to have an
    /// identical managed and marshalled layout by
    /// <c>NativeStructLayoutTests.EveryCkStruct_ManagedSizeMatchesMarshalledSize</c>, so this agrees
    /// with the blittable copy that fills the buffer.
    /// </remarks>
    public static int SizeOf<T>() where T : unmanaged => Pkcs11Marshal.SizeOf<T>();

    /// <summary>
    /// Copies content of byte array to unmanaged memory
    /// </summary>
    /// <param name="memory">Previously allocated unmanaged memory to copy to</param>
    /// <param name="content">Byte array to copy from</param>
    public static void Write(IntPtr memory, byte[] content)
    {
        if (memory == IntPtr.Zero)
            throw new ArgumentNullException(nameof(memory));

        ArgumentNullException.ThrowIfNull(content);

        Marshal.Copy(content, 0, memory, content.Length);
    }

    /// <summary>
    /// Copies content of a read-only byte span to unmanaged memory
    /// </summary>
    /// <param name="memory">Previously allocated unmanaged memory to copy to</param>
    /// <param name="data">Data to copy from</param>
    public static void Write(IntPtr memory, ReadOnlySpan<byte> data)
    {
        if (memory == IntPtr.Zero)
            throw new ArgumentNullException(nameof(memory));

        unsafe { fixed (byte* src = data) Buffer.MemoryCopy(src, (void*)memory, data.Length, data.Length); }
    }

    /// <summary>
    /// Marshals a <c>[PackedForPkcs11]</c>-marked struct to unmanaged memory using the
    /// correct on-wire layout for the current platform (Windows-packed sibling on Windows,
    /// natural layout on Linux/macOS).
    /// </summary>
    /// <param name="memory">Previously allocated unmanaged memory to write to</param>
    /// <param name="structure">Struct to marshal</param>
    public static void Write<T>(IntPtr memory, in T structure) where T : unmanaged
    {
        if (memory == IntPtr.Zero) throw new ArgumentNullException(nameof(memory));
        Pkcs11Marshal.WriteStructure(memory, in structure);
    }

    /// <summary>
    /// Creates copy of unmanaged memory contet
    /// </summary>
    /// <param name="memory">Memory that should be copied</param>
    /// <param name="size">Number of bytes that should be copied</param>
    /// <returns>Copy of unmanaged memory contet</returns>
    public static byte[] Read(IntPtr memory, int size)
    {
        if (memory == IntPtr.Zero)
            throw new ArgumentNullException(nameof(memory));

        if (size < 0)
            throw new ArgumentException("Value has to be positive number", nameof(size));

        byte[] output = new byte[size];
        Marshal.Copy(memory, output, 0, size);
        return output;
    }

    /// <summary>
    /// Copies content of unmanaged memory into the provided byte array
    /// </summary>
    /// <param name="memory">Memory that should be copied</param>
    /// <param name="destination">Byte array to copy into; length determines number of bytes copied</param>
    public static void Read(IntPtr memory, byte[] destination)
    {
        if (memory == IntPtr.Zero)
            throw new ArgumentNullException(nameof(memory));

        ArgumentNullException.ThrowIfNull(destination);

        Marshal.Copy(memory, destination, 0, destination.Length);
    }

    /// <summary>
    /// Copies content of unmanaged memory into the provided byte span
    /// </summary>
    /// <param name="memory">Memory that should be copied</param>
    /// <param name="destination">Span to copy into; length determines number of bytes copied</param>
    public static void Read(IntPtr memory, Span<byte> destination)
    {
        if (memory == IntPtr.Zero)
            throw new ArgumentNullException(nameof(memory));

        unsafe { fixed (byte* dst = destination) Buffer.MemoryCopy((void*)memory, dst, destination.Length, destination.Length); }
    }

    /// <summary>
    /// Reads a struct from unmanaged memory using the correct on-wire layout for the
    /// current platform. For <c>[PackedForPkcs11]</c>-marked types, uses the Windows-packed
    /// sibling on Windows and the natural layout on Linux/macOS; for all other types,
    /// performs a blittable read of the unified layout.
    /// </summary>
    /// <typeparam name="T">The unified struct type to read</typeparam>
    /// <param name="memory">Pointer to unmanaged memory</param>
    /// <returns>The struct read from unmanaged memory</returns>
    /// <remarks>
    /// The layout choice belongs to <see cref="Pkcs11Marshal.ReadStructure{T}(IntPtr)"/>, which this
    /// forwards to once the null check has run — repeating the packed-type test here would only
    /// pay for the same lookup twice and reach the same branch.
    /// </remarks>
    public static T Read<T>(IntPtr memory) where T : unmanaged
    {
        if (memory == IntPtr.Zero) throw new ArgumentNullException(nameof(memory));
        return Pkcs11Marshal.ReadStructure<T>(memory);
    }

}
