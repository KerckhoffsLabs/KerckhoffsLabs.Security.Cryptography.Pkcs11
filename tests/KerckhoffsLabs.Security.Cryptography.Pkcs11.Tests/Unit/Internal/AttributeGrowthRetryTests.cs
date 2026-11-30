using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Internal;

/// <summary>
/// The generic attribute read takes two <c>C_GetAttributeValue</c> calls, one for the lengths and one for the values,
/// and the object can change in between: another session sets a longer value, or the object is destroyed and its handle
/// handed to a new one (PKCS#11 v3.2 §4.4), as a session that closes does to its session objects. The value call then
/// answers <c>CKR_BUFFER_TOO_SMALL</c>. The read asks for the lengths again and retries, three times in all, before
/// reporting it.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class AttributeGrowthRetryTests
{
    private const ulong ObjectId = 7;

    /// <summary>
    /// One CKA_LABEL whose value changes after the calls listed in <c>changes</c> (call number → new value), answering
    /// honestly each time: its length on a sizing call, CKR_BUFFER_TOO_SMALL with CK_UNAVAILABLE_INFORMATION for a
    /// buffer too short for the value it has now, the value otherwise.
    /// </summary>
    private sealed class ChangingLabelFake(byte[] initial, Dictionary<int, byte[]> changes) : SessionTestModule
    {
        private byte[] _label = initial;

        public int GetAttributeValueCalls { get; private set; }

        protected override unsafe CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
        {
            GetAttributeValueCalls++;
            CKR rv = CKR.CKR_OK;
            for (int i = 0; i < template.Length; i++)
            {
                if (template[i].value == IntPtr.Zero)
                {
                    template[i].valueLen = (NativeCULong)(ulong)_label.Length;
                }
                else if ((ulong)template[i].valueLen < (ulong)_label.Length)
                {
                    template[i].valueLen = NativeCULong.MaxValue;
                    rv = CKR.CKR_BUFFER_TOO_SMALL;
                }
                else
                {
                    _label.CopyTo(new Span<byte>((void*)template[i].value, _label.Length));
                    template[i].valueLen = (NativeCULong)(ulong)_label.Length;
                }
            }
            if (changes.TryGetValue(GetAttributeValueCalls, out byte[]? next))
                _label = next;
            return rv;
        }
    }

    private static string? ReadLabel(ChangingLabelFake fake)
    {
        using var session = fake.CreateSession(1);
        using var attributes = session.GetAttributeValue(new ObjectHandle(ObjectId), [CKA.CKA_LABEL]);
        return attributes[0].GetValueAsString();
    }

    [Fact]
    public void ValueGrowsBetweenTheLengthAndTheValueCall_ReadAgain_ReturnsTheNewValue()
    {
        using var fake = new ChangingLabelFake("close-3"u8.ToArray(), new() { [1] = "close-12"u8.ToArray() });

        Assert.Equal("close-12", ReadLabel(fake));
        Assert.Equal(4, fake.GetAttributeValueCalls); // lengths, too small, lengths, values
    }

    [Fact]
    public void ValueGrowsBeforeEveryValueCall_GivesUpAfterThreeTries()
    {
        using var fake = new ChangingLabelFake("a"u8.ToArray(), new()
        {
            [1] = "ab"u8.ToArray(),
            [3] = "abc"u8.ToArray(),
            [5] = "abcd"u8.ToArray(),
        });

        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => ReadLabel(fake));

        Assert.Equal(CKR.CKR_BUFFER_TOO_SMALL, ex.ReturnValue);
        Assert.Equal(6, fake.GetAttributeValueCalls);
    }

    [Fact]
    public void ValueShrinksBetweenTheCalls_ReadsItInOnePass()
    {
        using var fake = new ChangingLabelFake("close-12"u8.ToArray(), new() { [1] = "close-3"u8.ToArray() });

        Assert.Equal("close-3", ReadLabel(fake));
        Assert.Equal(2, fake.GetAttributeValueCalls);
    }
}
