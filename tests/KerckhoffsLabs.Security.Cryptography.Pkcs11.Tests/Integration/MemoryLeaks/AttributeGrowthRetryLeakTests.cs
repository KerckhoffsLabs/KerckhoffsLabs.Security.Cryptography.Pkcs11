using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.MemoryLeaks;

/// <summary>
/// The attribute read that starts again when a value grows between its two calls (<c>AttributeGrowthRetryTests</c>)
/// frees the buffers of each short try, and of the last one when it gives up. Serialized with the other leak tests,
/// since the count is process-wide.
/// </summary>
[Collection("MemoryLeaks")]
public sealed class AttributeGrowthRetryLeakTests
{
    // A CKA_LABEL one byte longer on every values call than on the lengths call before it: it never fits, so the read
    // gives up after its last try. With growOnce, it grows once and then holds still, so the second try reads it.
    private sealed class GrowingLabelFake(bool growOnce) : SessionTestModule
    {
        private int _length = 4;
        private int _grown;

        protected override unsafe CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
        {
            CKR rv = CKR.CKR_OK;
            for (int i = 0; i < template.Length; i++)
            {
                if (template[i].value == IntPtr.Zero)
                {
                    template[i].valueLen = (NativeCULong)(ulong)_length;
                    if (!growOnce || _grown++ == 0)
                        _length++;
                }
                else if ((ulong)template[i].valueLen < (ulong)_length)
                {
                    new Span<byte>((void*)template[i].value, (int)(ulong)template[i].valueLen).Fill((byte)'x');
                    template[i].valueLen = NativeCULong.MaxValue;
                    rv = CKR.CKR_BUFFER_TOO_SMALL;
                }
                else
                {
                    new Span<byte>((void*)template[i].value, _length).Fill((byte)'y');
                    template[i].valueLen = (NativeCULong)(ulong)_length;
                }
            }
            return rv;
        }
    }

    private static void Read(bool growOnce)
    {
        using var fake = new GrowingLabelFake(growOnce);
        using var session = fake.CreateSession(1);
        if (growOnce)
        {
            using var attributes = session.GetAttributeValue(new ObjectHandle(7), [CKA.CKA_LABEL]);
            Assert.Equal(5, attributes[0].ValueLength);
        }
        else
        {
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.GetAttributeValue(new ObjectHandle(7), [CKA.CKA_LABEL]));
            Assert.Equal(CKR.CKR_BUFFER_TOO_SMALL, ex.ReturnValue);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ReadingAValueThatGrows_FreesEveryTrysBuffers(bool growOnce)
    {
        // Warm up: the first pass through this path allocates one-time state that would read as a leak.
        Read(growOnce);

        int before = UnmanagedMemory.OutstandingAllocationCount;

        for (int i = 0; i < 8; i++)
            Read(growOnce);

        Assert.Equal(before, UnmanagedMemory.OutstandingAllocationCount);
    }
}
