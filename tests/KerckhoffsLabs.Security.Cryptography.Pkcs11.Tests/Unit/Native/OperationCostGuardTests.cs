using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Native;

/// <summary>
/// Pins what one single-part operation costs, in the two currencies that are deterministic: native
/// calls into the module, and managed bytes allocated per byte of input. Wall-clock time is not
/// measured; it is noise on shared runners and is dominated by the token anyway.
/// </summary>
/// <remarks>
/// <para>
/// A native call is a round trip on a network HSM, so a change that adds one is a regression even
/// when every functional test still passes, and a change that removes one should prove it here.
/// </para>
/// <para>
/// Allocation is measured as a slope: the bytes allocated for a 2 MiB input minus those for a 1 MiB
/// input, per input byte. The fixed per-call overhead cancels out, so the slope counts how many
/// input-sized buffers the operation creates, to within half a buffer. The bounds are today's numbers;
/// an extra copy of the input fails the test, and removing one should lower the bound in the same change.
/// </para>
/// </remarks>
[Collection(FakeModuleCollection.Name)]
public sealed class OperationCostGuardTests
{
    private const int SmallInput = 1 << 20;
    private const int LargeInput = 2 << 20;

    // An ECDSA signature's length depends on the key, which would cost an attribute read to learn.
    [Fact]
    public void Sign_MakesALengthProbeAndOneSignCall()
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        session.Sign(new Mechanism(CKM.CKM_ECDSA_SHA256), new ObjectHandle(1), "data"u8);

        Assert.Equal(1, module.CallCount("C_SignInit"));
        Assert.Equal(2, module.CallCount("C_Sign"));
    }

    // A digest's length is fixed by its mechanism, so the output is sized up front: no length query.
    [Fact]
    public void Digest_SizesTheOutputUpFront_AndMakesOneDigestCall()
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        session.Digest(new Mechanism(CKM.CKM_SHA256), "data"u8);

        Assert.Equal(1, module.CallCount("C_DigestInit"));
        Assert.Equal(1, module.CallCount("C_Digest"));
    }

    // As for a digest: an HMAC's length is the hash's.
    [Fact]
    public void Sign_WithAnHmac_SizesTheOutputUpFront_AndMakesOneSignCall()
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        session.Sign(new Mechanism(CKM.CKM_SHA512_HMAC), new ObjectHandle(1), "data"u8);

        Assert.Equal(1, module.CallCount("C_SignInit"));
        Assert.Equal(1, module.CallCount("C_Sign"));
    }

    [Fact]
    public void Encrypt_SizesTheOutputUpFront_AndMakesOneEncryptCall()
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        session.Encrypt(Gcm(), new ObjectHandle(1), "data"u8);

        Assert.Equal(1, module.CallCount("C_EncryptInit"));
        Assert.Equal(1, module.CallCount("C_Encrypt"));
    }

    // The caller's span is pinned and handed to the module as is: no copy of the input.
    [Fact]
    public void Sign_AllocatesNoInputSizedBuffer()
        => AssertAllocationSlope(maxBuffersPerInput: 0, (session, data) =>
            session.Sign(new Mechanism(CKM.CKM_ECDSA_SHA256), new ObjectHandle(1), data));

    // As for Sign.
    [Fact]
    public void Digest_AllocatesNoInputSizedBuffer()
        => AssertAllocationSlope(maxBuffersPerInput: 0, (session, data) =>
            session.Digest(new Mechanism(CKM.CKM_SHA256), data));

    // The ciphertext itself, and no copy of the input.
    [Fact]
    public void Encrypt_AllocatesOneInputSizedBuffer()
        => AssertAllocationSlope(maxBuffersPerInput: 1, (session, data) =>
            session.Encrypt(Gcm(), new ObjectHandle(1), data));

    // The module is still handed a buffer of the ciphertext's length, so a token that needs at least that much
    // (SoftHSM for AEAD) answers in one call, but up to the pool cap it comes from ScratchBuffer, zeroed on return:
    // the plaintext, at its length, is the one buffer allocated (it was two).
    [Fact]
    public void Decrypt_UnderThePoolCap_AllocatesOnlyThePlaintext()
        => AssertAllocationSlope(maxBuffersPerInput: 1, (session, data) =>
            session.Decrypt(Gcm(), new ObjectHandle(1), data, checkInput: null),
            smallInput: 256 << 10, largeInput: 512 << 10);

    // Above the cap (ScratchBuffer.MaxPooledLength) the module's buffer is allocated for the call and dropped, so
    // the pool never keeps an array that large: two buffers, as before the buffer was pooled.
    [Fact]
    public void Decrypt_AboveThePoolCap_AllocatesTheModuleBufferToo()
        => AssertAllocationSlope(maxBuffersPerInput: 2, (session, data) =>
            session.Decrypt(Gcm(), new ObjectHandle(1), data, checkInput: null),
            smallInput: LargeInput, largeInput: 3 << 20);

    // One call for the lengths and one for the values: a value that fits its buffer needs no third.
    [Fact]
    public void GetAttributeValue_MakesALengthCallAndAValueCall()
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        session.GetAttributeValue(new ObjectHandle(1), [CKA.CKA_VALUE_LEN]).Dispose();

        Assert.Equal(2, module.CallCount("C_GetAttributeValue"));
    }

    // The managed cost of reading one attribute: the result list, its one ObjectAttribute, the
    // SafeNativeBuffer that counts the uses of its value, and the block bookkeeping. 1,128 B before the
    // read took a span and stopped copying its template and result; 432 B on 64-bit now, 40 B of it the
    // buffer's handle, which is what keeps a disposal from freeing the value under a read. A ceiling, so a
    // smaller pointer size passes too.
    [Fact]
    public void GetAttributeValue_OfOneAttribute_StaysWithinItsAllocationBudget()
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        long allocated = Allocated(() => session.GetAttributeValue(new ObjectHandle(1), [CKA.CKA_VALUE_LEN]).Dispose());

        Assert.True(allocated <= 440, $"Reading one attribute allocated {allocated} B; the budget is 440 B.");
    }

    // The span-first workers write where the caller says: no buffer that scales with the input, on
    // either side.
    [Fact]
    public void TryEncrypt_AllocatesNoInputSizedBuffer()
        => AssertAllocationSlope(maxBuffersPerInput: 0, (session, data) =>
            session.TryEncrypt(Gcm(), new ObjectHandle(1), data, Destination.AsSpan(0, data.Length + 16), out _));

    [Fact]
    public void TryDecrypt_AllocatesNoInputSizedBuffer()
        => AssertAllocationSlope(maxBuffersPerInput: 0, (session, data) =>
            session.TryDecrypt(Gcm(), new ObjectHandle(1), data, Destination.AsSpan(0, data.Length - 16), out _));

    // Large enough for the 2 MiB input plus a tag; reused so the destination is not what is measured.
    private static readonly byte[] Destination = new byte[LargeInput + 16];

    private static Mechanism Gcm() => new(CKM.CKM_AES_GCM, new CkmAesGcmParams(new byte[12], [], tagBits: 128));

    private delegate void Operation(Pkcs11SessionCore session, ReadOnlySpan<byte> data);

    private static void AssertAllocationSlope(int maxBuffersPerInput, Operation operation,
        int smallInput = SmallInput, int largeInput = LargeInput)
    {
        using var module = new EchoModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);
        byte[] small = new byte[smallInput];
        byte[] large = new byte[largeInput];

        long smallBytes = Allocated(() => operation(session, small));
        long largeBytes = Allocated(() => operation(session, large));
        double buffersPerInput = (double)(largeBytes - smallBytes) / (largeInput - smallInput);

        // Half a buffer of slack: an extra copy adds a whole one, while the per-call overhead that does
        // not quite cancel out between the two runs (seen at 0.03 on win-x86) stays far below it.
        Assert.True(buffersPerInput < maxBuffersPerInput + 0.5,
            $"{buffersPerInput:F2} input-sized buffers per operation (allocated {smallBytes} B for {smallInput} B, {largeBytes} B for {largeInput} B); expected at most {maxBuffersPerInput}.");
    }

    // Bytes the current thread allocates for one call, after a warm-up call has paid the one-time
    // costs (JIT, statics, first-use caches).
    private static long Allocated(Action action)
    {
        action();
        long before = GC.GetAllocatedBytesForCurrentThread();
        action();
        return GC.GetAllocatedBytesForCurrentThread() - before;
    }

    /// <summary>
    /// A module whose operations need no keys: fixed-size signatures and digests, an encryption that
    /// returns the plaintext followed by a 16-byte tag, the shape of AES-GCM's output, and a decryption
    /// that drops it. Every attribute reads as eight zero bytes.
    /// </summary>
    private sealed class EchoModule : FakeModule
    {
        private const int SignatureLength = 64;
        private const int DigestLength = 32;
        private const int TagLength = 16;

        public NativeCULong OpenSessionCore() => NewSessionHandle();

        protected override CKR C_CloseSession(NativeCULong session) => CKR.CKR_OK;
        protected override CKR C_SignInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => CKR.CKR_OK;
        protected override CKR C_DigestInit(NativeCULong session, CK_MECHANISM mechanism) => CKR.CKR_OK;
        protected override CKR C_EncryptInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => CKR.CKR_OK;
        protected override CKR C_DecryptInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => CKR.CKR_OK;

        protected override CKR C_GetAttributeValue(NativeCULong session, NativeCULong objectHandle, Span<CK_ATTRIBUTE> template)
        {
            Span<byte> value = stackalloc byte[8];
            for (int i = 0; i < template.Length; i++)
                AnswerAttribute(ref template[i], value);
            return CKR.CKR_OK;
        }

        protected override CKR C_Sign(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> signature, ref NativeCULong signatureLen)
            => FixedLength(SignatureLength, signature, ref signatureLen);

        protected override CKR C_Digest(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> digest, ref NativeCULong digestLen)
            => FixedLength(DigestLength, digest, ref digestLen);

        protected override CKR C_Encrypt(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> encryptedData, ref NativeCULong encryptedDataLen)
        {
            int length = data.Length + TagLength;
            if (!encryptedData.IsNull)
            {
                if (encryptedData.Span.Length < length)
                {
                    encryptedDataLen = (NativeCULong)(ulong)length;
                    return CKR.CKR_BUFFER_TOO_SMALL;
                }
                data.CopyTo(encryptedData.Span);
            }
            encryptedDataLen = (NativeCULong)(ulong)length;
            return CKR.CKR_OK;
        }

        // The inverse of C_Encrypt: the ciphertext without its trailing tag.
        protected override CKR C_Decrypt(NativeCULong session, ReadOnlySpan<byte> encryptedData, NativeBuffer<byte> data, ref NativeCULong dataLen)
        {
            int length = Math.Max(0, encryptedData.Length - TagLength);
            if (!data.IsNull)
            {
                if (data.Span.Length < length)
                {
                    dataLen = (NativeCULong)(ulong)length;
                    return CKR.CKR_BUFFER_TOO_SMALL;
                }
                encryptedData[..length].CopyTo(data.Span);
            }
            dataLen = (NativeCULong)(ulong)length;
            return CKR.CKR_OK;
        }

        private static CKR FixedLength(int length, NativeBuffer<byte> output, ref NativeCULong outputLen)
        {
            if (!output.IsNull)
            {
                if (output.Span.Length < length)
                {
                    outputLen = (NativeCULong)(ulong)length;
                    return CKR.CKR_BUFFER_TOO_SMALL;
                }
                output.Span[..length].Fill(0xA5);
            }
            outputLen = (NativeCULong)(ulong)length;
            return CKR.CKR_OK;
        }
    }
}
