using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Native;

/// <summary>
/// The scope owns every unmanaged byte for a single native call. Disposal must release all of it,
/// whatever order it was allocated in, so that no parameter object needs a lifetime of its own.
/// </summary>
/// <remarks>
/// Joins the serialized MemoryLeaks collection: two of these tests assert an exact
/// <see cref="UnmanagedMemory.OutstandingAllocationCount"/>, which is process-wide, so any test
/// class allocating concurrently perturbs the count. Every other class that reads that counter is
/// in this collection for the same reason.
/// </remarks>
[Collection("MemoryLeaks")]
public sealed class MechanismParameterScopeTests
{
    [Fact]
    public void Dispose_ReleasesEverythingAllocatedInTheScope()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;

        using (var scope = new MechanismParameterScope())
        {
            scope.Write([1, 2, 3, 4]);
            scope.Write([5, 6]);
            scope.WriteStruct(new CK_VERSION { Major = 3, Minor = 2 });
            Assert.True(UnmanagedMemory.OutstandingAllocationCount > before);
        }

        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    [Fact]
    public void Write_CopiesTheBytesAndReturnsAReadablePointer()
    {
        using var scope = new MechanismParameterScope();

        IntPtr p = scope.Write([0xDE, 0xAD, 0xBE, 0xEF]);

        Span<byte> read = stackalloc byte[4];
        UnmanagedMemory.Read(p, read);
        Assert.Equal(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, read.ToArray());
    }

    [Fact]
    public void Write_EmptySpan_ReturnsZeroAndAllocatesNothing()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        using var scope = new MechanismParameterScope();

        Assert.Equal(IntPtr.Zero, scope.Write([]));
        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    [Fact]
    public void Allocate_ZeroBytes_ReturnsZeroAndAllocatesNothing()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        using var scope = new MechanismParameterScope();

        Assert.Equal(IntPtr.Zero, scope.Allocate(0));
        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    [Fact]
    public void WriteStructArray_Empty_ReturnsZeroAndAllocatesNothing()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        using var scope = new MechanismParameterScope();

        Assert.Equal(IntPtr.Zero, scope.WriteStructArray<CK_VERSION>([]));
        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    [Fact]
    public void WriteStructArray_LaysElementsOutContiguously()
    {
        using var scope = new MechanismParameterScope();
        CK_VERSION[] versions = [new() { Major = 1, Minor = 2 }, new() { Major = 3, Minor = 4 }];

        IntPtr p = scope.WriteStructArray<CK_VERSION>(versions);

        int size = UnmanagedMemory.SizeOf<CK_VERSION>();
        Assert.Equal(1, UnmanagedMemory.Read<CK_VERSION>(p).Major);
        Assert.Equal(3, UnmanagedMemory.Read<CK_VERSION>(IntPtr.Add(p, size)).Major);
    }

    // Sessions dispose the scope in a `finally` while some paths also dispose it on the way out, so a
    // second release has to be inert. It relied on not throwing, which asserted nothing explicitly:
    // the count assertions below are what distinguish "inert" from "freed the same block twice".
    [Fact]
    public void Dispose_IsIdempotent()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        var scope = new MechanismParameterScope();
        scope.Write([1]);
        Assert.True(UnmanagedMemory.OutstandingAllocationCount > before);

        scope.Dispose();
        int afterFirst = UnmanagedMemory.OutstandingAllocationCount;
        Assert.Equal(before, afterFirst);

        // UnmanagedMemory.Free throws on a pointer it no longer tracks, so a repeated release would
        // surface here rather than silently corrupting the heap.
        Assert.Null(Record.Exception(scope.Dispose));
        Assert.Equal(afterFirst, UnmanagedMemory.OutstandingAllocationCount);
    }

    // A block allocated after disposal would have no owner left to free it.
    [Fact]
    public void EveryAllocation_AfterDispose_Throws()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        var scope = new MechanismParameterScope();
        scope.Dispose();

        Assert.Throws<ObjectDisposedException>(() => scope.Allocate(1));
        Assert.Throws<ObjectDisposedException>(() => scope.Write([1]));
        Assert.Throws<ObjectDisposedException>(() => scope.WriteStruct(new CK_VERSION()));
        Assert.Throws<ObjectDisposedException>(() => scope.WriteStructArray<CK_VERSION>([new CK_VERSION()]));
        Assert.Throws<ObjectDisposedException>(scope.ThrowIfDisposed);
        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    // -----------------------------------------------------------------------
    // The chunk: one tracked block per call, carved by bump allocation
    // -----------------------------------------------------------------------

    // A GCM call with AAD writes its parameter struct, IV and AAD: three requests, one tracked block.
    [Fact]
    public void SmallRequests_ShareOneTrackedBlock()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        int allocatedBefore = UnmanagedMemory.ThreadAllocationCount;

        using (var scope = new MechanismParameterScope())
        {
            IntPtr parameters = scope.WriteStruct(new CK_VERSION { Major = 3, Minor = 2 });
            IntPtr iv = scope.Write(new byte[12]);
            IntPtr aad = scope.Write(new byte[13]);

            Assert.Equal(allocatedBefore + 1, UnmanagedMemory.ThreadAllocationCount);
            Assert.Equal(before + 1, UnmanagedMemory.OutstandingAllocationCount);
            Assert.True(LiveAllocations.TryFindAllocation(parameters, out IntPtr chunk, out _));
            Assert.All([iv, aad], p => Assert.True(LiveAllocations.TryFindAllocation(p, out IntPtr start, out _) && start == chunk));
        }

        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    // Every CK_* parameter struct needs CK_ULONG and pointer alignment; the pointers it holds lie after it.
    [Fact]
    public void Carves_AreAligned_AndDoNotOverlap()
    {
        using var scope = new MechanismParameterScope();
        int[] sizes = [1, 13, 8, 3, 24, 7];

        IntPtr[] carves = [.. sizes.Select(scope.Allocate)];

        Assert.All(carves, p => Assert.Equal(0, (long)p % MechanismParameterScope.Alignment));
        for (int i = 1; i < carves.Length; i++)
            Assert.True((long)carves[i] >= (long)carves[i - 1] + sizes[i - 1], $"carve {i} overlaps the one before it");
    }

    [Fact]
    public void Carves_AreZeroed()
    {
        using var scope = new MechanismParameterScope();
        scope.Write([0xFF, 0xFF, 0xFF]);

        IntPtr p = scope.Allocate(MechanismParameterScope.ChunkSize - MechanismParameterScope.Alignment);

        Assert.All(UnmanagedMemory.Read(p, MechanismParameterScope.ChunkSize - MechanismParameterScope.Alignment), b => Assert.Equal(0, b));
    }

    // A request larger than a chunk gets a block of exactly its size, and the chunk carries on.
    [Fact]
    public void LargeRequest_GetsABlockOfItsOwn()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;
        int size = MechanismParameterScope.ChunkSize + 1;

        using (var scope = new MechanismParameterScope())
        {
            IntPtr small = scope.Allocate(16);
            IntPtr large = scope.Allocate(size);
            IntPtr after = scope.Allocate(16);

            Assert.True(LiveAllocations.TryFindAllocation(large, out IntPtr start, out int length));
            Assert.Equal((large, size), (start, length));
            Assert.Equal(small + 16, after);
            Assert.Equal(before + 2, UnmanagedMemory.OutstandingAllocationCount);
        }

        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    // What does not fit in the rest of the chunk starts another; both are released.
    [Fact]
    public void FullChunk_StartsAnother()
    {
        int before = UnmanagedMemory.OutstandingAllocationCount;

        using (var scope = new MechanismParameterScope())
        {
            IntPtr first = scope.Allocate(MechanismParameterScope.ChunkSize - MechanismParameterScope.Alignment);
            IntPtr second = scope.Allocate(MechanismParameterScope.Alignment + 1);

            Assert.True(LiveAllocations.TryFindAllocation(first, out IntPtr firstChunk, out _));
            Assert.True(LiveAllocations.TryFindAllocation(second, out IntPtr secondChunk, out _));
            Assert.NotEqual(firstChunk, secondChunk);
            Assert.Equal(before + 2, UnmanagedMemory.OutstandingAllocationCount);
        }

        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }

    // UnmanagedMemory.Free zeroizes a block by its tracked size, so the chunk being tracked as a whole
    // chunk is what zeroizes the padding between carves and the unused tail, not just the bytes written.
    [Fact]
    public void Chunk_IsTrackedWhole_SoItIsZeroizedWhole()
    {
        using var scope = new MechanismParameterScope();

        IntPtr p = scope.Write([1, 2, 3]);

        Assert.True(LiveAllocations.TryFindAllocation(p, out IntPtr chunk, out int size));
        Assert.Equal((p, MechanismParameterScope.ChunkSize), (chunk, size));
    }

    // A carved pointer belongs to the scope: freeing it on its own is refused, and frees nothing.
    [Fact]
    public void CarvedPointer_FreedOnItsOwn_IsRefused()
    {
        using var scope = new MechanismParameterScope();
        scope.Write([1]);
        IntPtr carved = scope.Write([2]);

        Assert.Throws<InvalidOperationException>(() => UnmanagedMemory.Free(ref carved));
        Assert.Equal(2, UnmanagedMemory.Read(carved, 1)[0]);
    }

    // The bounds checks see each carve as a block of its stated size, so an overrun into the next carve,
    // inside the same chunk, is still caught; and a carve is forgotten when its scope is disposed.
    [Fact]
    public void Carves_AreSeenByTheBoundsChecks_AsBlocksOfTheirOwn()
    {
        IntPtr iv;
        using (var scope = new MechanismParameterScope())
        {
            iv = scope.Write(new byte[13]);
            IntPtr aad = scope.Write(new byte[5]);

            Assert.True(LiveAllocations.TryFind(iv, out IntPtr start, out int size));
            Assert.Equal((iv, 13), (start, size));
            Assert.True(LiveAllocations.TryFind(aad, out start, out size));
            Assert.Equal((aad, 5), (start, size));
        }

        Assert.False(LiveAllocations.TryFind(iv, out IntPtr freed, out _) && freed == iv);
    }
}
