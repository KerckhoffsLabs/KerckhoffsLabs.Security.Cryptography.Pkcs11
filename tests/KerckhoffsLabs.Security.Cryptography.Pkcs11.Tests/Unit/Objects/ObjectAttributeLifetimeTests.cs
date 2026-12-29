using System.Reflection;
using System.Runtime.CompilerServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Objects;

/// <summary>
/// The life of an <see cref="ObjectAttribute"/>'s value buffer against its readers: the members an attribute array hands
/// back, a read racing a disposal, and a template lent to a native call. Each used to read freed (zeroed, then reused)
/// memory: the members pointed into the parent's block and kept nothing alive, and a read checked the disposed flag,
/// then read, with nothing to stop a disposal in between.
/// </summary>
public sealed class ObjectAttributeLifetimeTests
{
    private static readonly byte[] Key = [0x5A, 0xA5, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E];

    // ---- Attribute-array members ------------------------------------------------------------------------------------

    // Read after the parent is disposed: the member's value is its own, so the read returns it, not freed memory.
    [Fact]
    public void ArrayMember_ReadAfterTheParentIsDisposed_ReturnsItsValue()
    {
        ObjectAttribute[] members;
        using (ObjectAttribute parent = WrapTemplate())
            members = parent.GetValueAsAttributeArray();

        Assert.Equal(Key, members[0].GetValueAsByteArray());
        Assert.Equal("member", members[1].GetValueAsString());
        Dispose(members);
    }

    // Read after the parent is dropped and collected (its block released by its finalizer): the same.
    [Fact]
    public void ArrayMember_ReadAfterTheParentIsCollected_ReturnsItsValue()
    {
        (ObjectAttribute[] members, WeakReference parent) = MembersOfAnAbandonedParent();

        for (int i = 0; i < 4 && parent.IsAlive; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        Assert.False(parent.IsAlive);
        Assert.Equal(Key, members[0].GetValueAsByteArray());
        Assert.Equal("member", members[1].GetValueAsString());
        Dispose(members);
    }

    // A nested array member is laid out afresh in a block of its own, so it too outlives the outer parent.
    [Fact]
    public void NestedArrayMember_ReadAfterTheOuterParentIsDisposed_ReturnsItsValue()
    {
        ObjectAttribute inner;
        using (ObjectAttribute middle = WrapTemplate())
        using (var outer = new ObjectAttribute(CKA.CKA_DERIVE_TEMPLATE, [middle]))
            inner = outer.GetValueAsAttributeArray().Single();

        ObjectAttribute[] members = inner.GetValueAsAttributeArray();
        inner.Dispose();

        Assert.Equal(Key, members[0].GetValueAsByteArray());
        Dispose(members);
    }

    // A member owns its own buffer, separate from the parent's block.
    [Fact]
    public void ArrayMember_OwnsABufferApartFromTheParent()
    {
        using ObjectAttribute parent = WrapTemplate();
        ObjectAttribute[] members = parent.GetValueAsAttributeArray();

        SafeNativeBuffer parentBlock = BufferOf(parent);
        SafeNativeBuffer memberBuffer = BufferOf(members[0]);
        Assert.NotSame(parentBlock, memberBuffer);

        members[0].Dispose();
        Assert.True(memberBuffer.IsClosed);
        Assert.False(parentBlock.IsClosed);
        Dispose(members);
    }

    // ---- A read racing a disposal ----------------------------------------------------------------------------------

    // A use in progress holds off the free: the attribute is refused at once, but the bytes the use reads stay whole until
    // it ends, and are freed then. Deterministic: the use is held by a template lease, as a native call holds it.
    [Fact]
    public unsafe void DisposedDuringAUse_RefusesNewReads_KeepsTheBytesForTheUse_FreesThemAfter()
    {
        var attribute = new ObjectAttribute(CKA.CKA_VALUE, Key);
        SafeNativeBuffer buffer = BufferOf(attribute);
        TemplateLease lease = TemplateLease.Of([attribute]);

        attribute.Dispose();

        Assert.Throws<ObjectDisposedException>(() => attribute.GetValueAsByteArray());
        Assert.Throws<ObjectDisposedException>(() => TemplateLease.Of([attribute]));
        Assert.False(buffer.IsClosed);
        CK_ATTRIBUTE lent = lease.Template[0];
        Assert.Equal(Key, new ReadOnlySpan<byte>((void*)lent.value, (int)(ulong)lent.valueLen).ToArray());

        lease.Dispose();

        Assert.True(buffer.IsClosed);
    }

    // Readers on several threads while another disposes: every read returns the whole value or is refused. Before the
    // counted use, a read that passed the disposed check could copy the zeroed buffer, or freed memory.
    [Fact]
    public void ReadsRacingDispose_ReturnTheValueOrThrowObjectDisposed_NeverOtherBytes()
    {
        for (int round = 0; round < 200; round++)
        {
            var attribute = new ObjectAttribute(CKA.CKA_VALUE, Key);
            using var start = new Barrier(4);
            int torn = 0;
            void Read()
            {
                start.SignalAndWait(TestContext.Current.CancellationToken);
                for (int i = 0; i < 50; i++)
                {
                    try
                    {
                        if (!attribute.GetValueAsByteArray().AsSpan().SequenceEqual(Key))
                            Interlocked.Increment(ref torn);
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                }
            }
            Thread[] readers = [new(Read), new(Read), new(Read)];
            foreach (Thread reader in readers)
                reader.Start();
            start.SignalAndWait(TestContext.Current.CancellationToken);
            attribute.Dispose();
            foreach (Thread reader in readers)
                Assert.True(reader.Join(TimeSpan.FromSeconds(30)));

            Assert.Equal(0, torn);
        }
    }

    // ToString on an attribute disposed under it says so rather than throwing or printing a torn value.
    [Fact]
    public void ToString_DisposedDuringAUse_SaysDisposed()
    {
        var attribute = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using TemplateLease lease = TemplateLease.Of([attribute]);

        attribute.Dispose();

        Assert.Equal("ObjectAttribute (disposed)", attribute.ToString());
    }

    // ---- Template leases ------------------------------------------------------------------------------------------

    // A lease that cannot take every use takes none: one disposed attribute refuses the template, and the uses taken on
    // the attributes before it are given back, so they free on disposal as before.
    [Fact]
    public void Lease_WithADisposedAttribute_Throws_AndHoldsNothing()
    {
        var first = new ObjectAttribute(CKA.CKA_VALUE, Key);
        var disposed = new ObjectAttribute(CKA.CKA_LABEL, "label");
        disposed.Dispose();

        Assert.Throws<ObjectDisposedException>(() => TemplateLease.Of([first], [disposed]));

        first.Dispose();
        Assert.True(BufferOf(first).IsClosed);
    }

    // A lease ends once: disposing it again must not release another lease's use.
    [Fact]
    public void Lease_DisposedTwice_ReleasesOnce()
    {
        var attribute = new ObjectAttribute(CKA.CKA_VALUE, Key);
        TemplateLease first = TemplateLease.Of([attribute]);
        TemplateLease second = TemplateLease.Of([attribute]);
        attribute.Dispose();

        first.Dispose();
        first.Dispose();

        Assert.False(BufferOf(attribute).IsClosed);
        second.Dispose();
        Assert.True(BufferOf(attribute).IsClosed);
    }

    // An attribute with no value lends a NULL pValue and holds nothing.
    [Fact]
    public void Lease_OfAnAttributeWithNoValue_LendsNull()
    {
        using var empty = new ObjectAttribute(CKA.CKA_LABEL);
        using TemplateLease lease = TemplateLease.Of([empty]);

        Assert.Equal(IntPtr.Zero, lease.Template[0].value);
        Assert.Equal(0UL, (ulong)lease.Template[0].valueLen);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    private static ObjectAttribute WrapTemplate()
    {
        using var value = new ObjectAttribute(CKA.CKA_VALUE, Key);
        using var label = new ObjectAttribute(CKA.CKA_LABEL, "member");
        return new ObjectAttribute(CKA.CKA_WRAP_TEMPLATE, [value, label]);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (ObjectAttribute[] Members, WeakReference Parent) MembersOfAnAbandonedParent()
    {
        ObjectAttribute parent = WrapTemplate();
        return (parent.GetValueAsAttributeArray(), new WeakReference(parent));
    }

    internal static SafeNativeBuffer BufferOf(ObjectAttribute attribute)
        => (SafeNativeBuffer)typeof(ObjectAttribute).GetField("_value", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(attribute)!;

    private static void Dispose(ObjectAttribute[] attributes)
    {
        foreach (ObjectAttribute attribute in attributes)
            attribute.Dispose();
    }
}
