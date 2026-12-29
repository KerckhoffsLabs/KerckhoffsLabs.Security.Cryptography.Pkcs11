using System.Runtime.InteropServices;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

/// <summary>
/// One <see cref="UnmanagedMemory"/> block owned through a <see cref="SafeHandle"/>: the counted-use primitive behind
/// <c>ObjectAttribute</c> values, <see cref="SecurePin"/> and <see cref="SecurePassword"/>. Its bytes are reachable only
/// inside a use (<see cref="Acquire"/>, <see cref="AddRef"/>), and a <see cref="SafeHandle.Dispose()"/> that lands
/// during a use frees nothing until the last use ends.
/// </summary>
/// <remarks>
/// <para>
/// Modelled on the runtime's <c>FixedMemoryKeyBox</c>: every reader takes <c>DangerousAddRef</c> before it touches the
/// block and <c>DangerousRelease</c> after, and <see cref="ReleaseHandle"/> runs only once the count reaches zero. So a
/// disposal racing a read, or a native call that was lent the block, defers the free instead of freeing under it. A
/// disposed-then-read check cannot give that: the dispose can land between the check and the read.
/// </para>
/// <para>
/// The block comes from <see cref="UnmanagedMemory.Allocate"/> and goes back through <see cref="UnmanagedMemory.Free"/>,
/// so it keeps the header canary, the allocation tracking the tests read, and the zeroing on free. A critical finalizer
/// frees a buffer nobody disposed, zeroing it all the same.
/// </para>
/// <para>
/// <see cref="SafeHandle"/> marks itself closed only once the last reference goes, so while a use is in progress
/// <c>DangerousAddRef</c> keeps succeeding after a disposal. <see cref="AddRef"/> refuses a new use once disposal was
/// asked for, so a disposed buffer reads as disposed at once, whatever is still in flight; the uses that began before
/// the disposal finish on intact bytes.
/// </para>
/// </remarks>
internal sealed class SafeNativeBuffer : SafeHandle
{
    private readonly int _length;

    // Set by Dispose before it drops the handle's own reference; see AddRef.
    private volatile bool _disposeRequested;

    private SafeNativeBuffer(int length) : base(IntPtr.Zero, ownsHandle: true) => _length = length;

    /// <summary>The size of the block in bytes, fixed at creation.</summary>
    internal int Length => _length;

    /// <summary>Whether <see cref="SafeHandle.Dispose()"/> was called, whether or not a use still holds the block.</summary>
    internal bool IsDisposeRequested => _disposeRequested;

    /// <inheritdoc />
    public override bool IsInvalid => handle == IntPtr.Zero;

    /// <summary>Allocates a zero-filled block of <paramref name="length"/> bytes.</summary>
    /// <remarks>The handle is created before the block, so a failure to create it cannot leak one.</remarks>
    internal static SafeNativeBuffer Allocate(int length)
    {
        var buffer = new SafeNativeBuffer(length);
        buffer.SetHandle(UnmanagedMemory.Allocate(length));
        return buffer;
    }

    /// <summary>Allocates a block and copies <paramref name="bytes"/> into it.</summary>
    internal static SafeNativeBuffer CopyOf(ReadOnlySpan<byte> bytes)
    {
        SafeNativeBuffer buffer = Allocate(bytes.Length);
        if (!bytes.IsEmpty)
            UnmanagedMemory.Write(buffer.handle, bytes);
        return buffer;
    }

    /// <summary>
    /// Takes ownership of <paramref name="block"/>, which <see cref="UnmanagedMemory.Allocate"/> returned and nothing
    /// else frees: from here this buffer frees it.
    /// </summary>
    /// <param name="block">The block. Must not be <see cref="IntPtr.Zero"/>.</param>
    /// <remarks>The size is the one the block's header records, so a reader is bounded by the allocation itself.</remarks>
    /// <exception cref="InvalidOperationException">Thrown if <paramref name="block"/> has no valid header: it was not allocated by <see cref="UnmanagedMemory"/>.</exception>
    internal static SafeNativeBuffer Adopt(IntPtr block)
    {
        if (block == IntPtr.Zero)
            throw new ArgumentNullException(nameof(block));
        if (!UnmanagedMemory.TryReadHeader(block, out int length))
            throw new InvalidOperationException($"Cannot adopt memory at {block}: not a block allocated through {nameof(UnmanagedMemory)}.");
        var buffer = new SafeNativeBuffer(length);
        buffer.SetHandle(block);
        return buffer;
    }

    /// <summary>
    /// Starts a use: takes a reference that holds off the free until <see cref="Release"/>. Pair every successful call
    /// with exactly one <see cref="Release"/>, in a <see langword="finally"/>.
    /// </summary>
    /// <param name="owner">The public object the buffer belongs to, named by the <see cref="ObjectDisposedException"/>.</param>
    /// <exception cref="ObjectDisposedException">Thrown if the buffer was disposed, even while an earlier use holds it.</exception>
    internal void AddRef(object owner)
    {
        bool added = false;
        try
        {
            DangerousAddRef(ref added);
        }
        catch (ObjectDisposedException)
        {
            // Closed: the last reference is gone and the block freed.
            ObjectDisposedException.ThrowIf(true, owner);
        }

        // DangerousAddRef is an interlocked exchange, so this read comes after it: a Dispose that set the flag before
        // the reference was taken is seen here, and the reference given back.
        if (_disposeRequested)
        {
            DangerousRelease();
            ObjectDisposedException.ThrowIf(true, owner);
        }
    }

    /// <summary>Ends a use <see cref="AddRef"/> started; frees the block if it was disposed meanwhile and this was its last use.</summary>
    internal void Release() => DangerousRelease();

    /// <summary>The block's address. Only valid between <see cref="AddRef"/> and <see cref="Release"/>.</summary>
    internal IntPtr DangerousPointer => handle;

    /// <summary>The block's bytes. Only valid between <see cref="AddRef"/> and <see cref="Release"/>.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "S6640:Using unsafe code blocks is security-sensitive",
        Justification = "The block is native memory, which a span reaches only through its pointer. The span covers exactly "
        + "the length the block was allocated with, and callers take it only inside a counted use, so the block cannot be "
        + "freed under it.")]
    internal unsafe Span<byte> DangerousSpan => new((void*)handle, _length);

    /// <summary>Starts a scoped use, ended by disposing the returned <see cref="Use"/>.</summary>
    /// <param name="owner">The public object the buffer belongs to, named by the <see cref="ObjectDisposedException"/>.</param>
    /// <exception cref="ObjectDisposedException">Thrown if the buffer was disposed.</exception>
    internal Use Acquire(object owner)
    {
        AddRef(owner);
        return new Use(this);
    }

    /// <summary>
    /// A scoped use of the block, for a read that ends in the method that started it: <c>using var use = buffer.Acquire(owner);</c>.
    /// </summary>
    /// <remarks>
    /// A <see langword="ref"/> struct, so it cannot be captured or stored past the scope, and costs no allocation. Its
    /// disposal is idempotent on the instance; never copy one, as each copy would release the reference again. A use
    /// that has to outlive its method or reach a lambda takes <see cref="AddRef"/> instead, through an owner that
    /// releases it exactly once (<c>SecretLease</c>, <c>TemplateLease</c>).
    /// </remarks>
    internal ref struct Use
    {
        private SafeNativeBuffer? _buffer;

        internal Use(SafeNativeBuffer buffer) => _buffer = buffer;

        /// <summary>The block's address while the use lasts.</summary>
        public readonly IntPtr Pointer => (_buffer ?? throw new ObjectDisposedException(nameof(Use))).handle;

        /// <summary>The block's bytes while the use lasts.</summary>
        public readonly ReadOnlySpan<byte> Bytes => (_buffer ?? throw new ObjectDisposedException(nameof(Use))).DangerousSpan;

        /// <summary>Ends the use.</summary>
        public void Dispose()
        {
            SafeNativeBuffer? buffer = _buffer;
            _buffer = null;
            buffer?.Release();
        }
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        _disposeRequested = true;
        base.Dispose(disposing);
    }

    /// <summary>Zeroes and frees the block (<see cref="UnmanagedMemory.Free"/>), once the last use has ended.</summary>
    protected override bool ReleaseHandle()
    {
        IntPtr block = handle;
        UnmanagedMemory.Free(ref block);
        handle = IntPtr.Zero;
        return true;
    }
}
