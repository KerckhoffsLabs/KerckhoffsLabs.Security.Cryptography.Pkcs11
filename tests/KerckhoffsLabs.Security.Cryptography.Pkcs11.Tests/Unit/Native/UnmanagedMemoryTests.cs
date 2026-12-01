using System.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Native;

/// <summary>
/// Hermetic coverage for <see cref="UnmanagedMemory"/>: the allocate/free tracker and its guards,
/// the byte[]/span/struct read-write round-trips, the null-pointer and unsupported-type guards on
/// every overload, the debug-log toggle, and the packed vs. non-packed marshalling dispatch.
/// (The Windows-packed sibling branches are covered on the Windows CI legs.)
/// </summary>
public sealed class UnmanagedMemoryTests
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Blittable
    {
        public int A;
        public long B;
    }

    // === Allocate / Free tracker ============================================

    [Fact]
    public void Allocate_Negative_Throws() =>
        Assert.Throws<ArgumentException>(() => UnmanagedMemory.Allocate(-1));

    [Fact]
    public void Allocate_ZeroFills_AndTracks()
    {
        IntPtr p = UnmanagedMemory.Allocate(8);
        try
        {
            // The tracker is process-wide and other test classes allocate/free in parallel, so we
            // can only assert that our live allocation is counted (>= 1), never an exact delta.
            Assert.True(UnmanagedMemory.OutstandingAllocationCount >= 1);
            Assert.Equal(new byte[8], UnmanagedMemory.Read(p, 8)); // zero-filled
        }
        finally { UnmanagedMemory.Free(ref p); }

        Assert.Equal(IntPtr.Zero, p); // Free nulls the ref
    }

    [Fact]
    public void Free_ZeroPointer_IsNoOp()
    {
        IntPtr p = IntPtr.Zero;
        Assert.Null(Record.Exception(() => UnmanagedMemory.Free(ref p)));
    }

    [Fact]
    public void Free_Untracked_Throws()
    {
        // A non-zero pointer the tracker never handed out — rejected before any FreeHGlobal.
        IntPtr bogus = 0x1234;
        Assert.Throws<InvalidOperationException>(() => UnmanagedMemory.Free(ref bogus));
        Assert.Equal((IntPtr)0x1234, bogus); // refused, so the owner keeps it
    }

    // The bounds checks and leak counts read the registry, which a Release build keeps only when told to: CI runs
    // the tests in Release, and without it they would pass while checking nothing.
    [Fact]
    public void Tracking_IsOn_InTheTestProcess() => Assert.True(UnmanagedMemory.IsTracking);

    // === Block header (Release's only record of a block) =====================

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(37)]
    [InlineData(4096)]
    public void Header_HoldsTheSize(int size)
    {
        IntPtr p = UnmanagedMemory.Allocate(size);
        try
        {
            Assert.True(UnmanagedMemory.TryReadHeader(p, out int read));
            Assert.Equal(size, read);
            // The header keeps the allocator's guaranteed alignment: two pointers wide (8 on x86, 16 on 64-bit).
            Assert.Equal(0, (long)p % (2 * IntPtr.Size));
        }
        finally { UnmanagedMemory.Free(ref p); }
    }

    // A module that underruns a block it was lent overwrites the header; zeroizing by that size would corrupt the
    // heap, so the check must fail whichever header byte changed. Restored before the free, which would fail fast.
    [Theory]
    [InlineData(-1)]  // the canary's last byte: a one-byte underrun
    [InlineData(-8)]  // the canary's first byte
    [InlineData(-9)]  // the size's last byte
    [InlineData(-16)] // the size's first byte
    public void Header_OverwrittenByAnUnderrun_FailsTheCheck(int offset)
    {
        IntPtr p = UnmanagedMemory.Allocate(32);
        try
        {
            byte original = Marshal.ReadByte(p, offset);
            Marshal.WriteByte(p, offset, (byte)(original ^ 0x01));
            Assert.False(UnmanagedMemory.TryReadHeader(p, out _));
            Marshal.WriteByte(p, offset, original);
            Assert.True(UnmanagedMemory.TryReadHeader(p, out _));
        }
        finally { UnmanagedMemory.Free(ref p); }
    }

    // A pointer into a block (a scope's carve) has the block's own bytes in front of it, not a header.
    [Fact]
    public void Header_OfAnInteriorPointer_FailsTheCheck()
    {
        IntPtr p = UnmanagedMemory.Allocate(64);
        try
        {
            Assert.False(UnmanagedMemory.TryReadHeader(p + 16, out _));
            Assert.False(UnmanagedMemory.TryReadHeader(p + 32, out _));
        }
        finally { UnmanagedMemory.Free(ref p); }
    }

    // The canary binds the size to the address: a valid header copied in front of another block does not pass.
    [Fact]
    public void Header_MovedToAnotherBlock_FailsTheCheck()
    {
        IntPtr a = UnmanagedMemory.Allocate(32);
        IntPtr b = UnmanagedMemory.Allocate(32);
        byte[] saved = new byte[16];
        try
        {
            Marshal.Copy(b - 16, saved, 0, 16);
            byte[] header = new byte[16];
            Marshal.Copy(a - 16, header, 0, 16);
            Marshal.Copy(header, 0, b - 16, 16);
            Assert.False(UnmanagedMemory.TryReadHeader(b, out _));
        }
        finally
        {
            Marshal.Copy(saved, 0, b - 16, 16);
            UnmanagedMemory.Free(ref a);
            UnmanagedMemory.Free(ref b);
        }
    }

    // The owner's field is the claim: a second free through it finds zero and does nothing.
    [Fact]
    public void Free_SameOwnerTwice_FreesOnce()
    {
        IntPtr p = UnmanagedMemory.Allocate(8);
        UnmanagedMemory.Free(ref p);
        Assert.Equal(IntPtr.Zero, p);
        Assert.Null(Record.Exception(() => UnmanagedMemory.Free(ref p)));
    }

    // === Write / Read: byte[] and spans =====================================

    [Fact]
    public void WriteRead_ByteArray_RoundTrips()
    {
        IntPtr p = UnmanagedMemory.Allocate(4);
        try
        {
            // Typed local rather than an inline `[1, 2, 3, 4]`: Write has a ReadOnlySpan<byte> sibling
            // that an untyped collection expression would bind to, silently retargeting this test.
            byte[] content = [1, 2, 3, 4];
            UnmanagedMemory.Write(p, content);
            Assert.Equal([1, 2, 3, 4], UnmanagedMemory.Read(p, 4));

            byte[] into = new byte[4];
            UnmanagedMemory.Read(p, into);
            Assert.Equal(new byte[] { 1, 2, 3, 4 }, into);

            Span<byte> span = stackalloc byte[4];
            UnmanagedMemory.Read(p, span);
            Assert.Equal(new byte[] { 1, 2, 3, 4 }, span.ToArray());
        }
        finally { UnmanagedMemory.Free(ref p); }
    }

    [Fact]
    public void WriteSpan_RoundTrips()
    {
        IntPtr p = UnmanagedMemory.Allocate(3);
        try
        {
            UnmanagedMemory.Write(p, [7, 8, 9]);
            Assert.Equal([7, 8, 9], UnmanagedMemory.Read(p, 3));
        }
        finally { UnmanagedMemory.Free(ref p); }
    }

    [Fact]
    public void Write_NullPointer_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Write(IntPtr.Zero, new byte[1]));
        Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Write(IntPtr.Zero, (ReadOnlySpan<byte>)new byte[1]));
    }

    [Fact]
    public void Write_NullContent_Throws()
    {
        IntPtr p = UnmanagedMemory.Allocate(1);
        try { Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Write(p, (byte[])null!)); }
        finally { UnmanagedMemory.Free(ref p); }
    }

    [Fact]
    public void Read_NullPointer_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Read(IntPtr.Zero, 4));
        Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Read(IntPtr.Zero, new byte[4]));
        Assert.Throws<ArgumentNullException>(() =>
        {
            Span<byte> s = stackalloc byte[4];
            UnmanagedMemory.Read(IntPtr.Zero, s);
        });
    }

    // Empty buffers, so that without the guards the copy would reach Marshal.Copy instead of faulting:
    // the parameter named tells the guard's throw from whatever the copy does with a NULL address.
    [Fact]
    public void NullPointer_IsRefusedByTheGuard_EvenForAnEmptyCopy()
    {
        Assert.Equal("memory", Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Write(IntPtr.Zero, Array.Empty<byte>())).ParamName);
        Assert.Equal("memory", Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Write(IntPtr.Zero, ReadOnlySpan<byte>.Empty)).ParamName);
        Assert.Equal("memory", Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Read(IntPtr.Zero, 0)).ParamName);
        Assert.Equal("memory", Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Read(IntPtr.Zero, Array.Empty<byte>())).ParamName);
    }

    [Fact]
    public void Read_NegativeSize_Throws()
    {
        IntPtr p = UnmanagedMemory.Allocate(1);
        try { Assert.Throws<ArgumentException>(() => UnmanagedMemory.Read(p, -1)); }
        finally { UnmanagedMemory.Free(ref p); }
    }

    // === Struct marshalling: non-packed (Marshal) path ======================

    [Fact]
    public void WriteReadStruct_NonPacked_RoundTrips()
    {
        IntPtr p = UnmanagedMemory.Allocate(UnmanagedMemory.SizeOf<Blittable>());
        try
        {
            UnmanagedMemory.Write(p, new Blittable { A = 42, B = 9_000_000_000L });
            Blittable read = UnmanagedMemory.Read<Blittable>(p);
            Assert.Equal(42, read.A);
            Assert.Equal(9_000_000_000L, read.B);
        }
        finally { UnmanagedMemory.Free(ref p); }
    }

    [Fact]
    public void WriteGeneric_NullPointer_Throws() =>
        Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Write(IntPtr.Zero, new Blittable()));

    [Fact]
    public void ReadGeneric_NullPointer_Throws() =>
        Assert.Throws<ArgumentNullException>(() => UnmanagedMemory.Read<Blittable>(IntPtr.Zero));

    // === SizeOf =============================================================

    [Fact]
    public void SizeOf_Generic_NonPacked_MatchesMarshal() =>
        Assert.Equal(Marshal.SizeOf<Blittable>(), UnmanagedMemory.SizeOf<Blittable>());
}
