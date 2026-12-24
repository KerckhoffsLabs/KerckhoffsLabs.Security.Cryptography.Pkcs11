using System.Buffers.Binary;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.MechanismParams;

/// <summary>
/// Hermetic marshalling coverage for the general SP800-108 KDF surface: all three modes, every PRF
/// data-segment type (iteration/optional counters, byte arrays, DKM-length, key-handle), the format
/// sub-structs (endianness/width/method), builder validation, and multi-key derivation with handle
/// read-back. Neither SoftHSM nor opencryptoki implements these mechanisms, so this is the primary
/// correctness check on the unmanaged construction.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class Sp800108KdfTests
{
    private const ulong IterationVariable = 1, OptionalCounter = 2, DkmLengthTag = 3, ByteArrayTag = 4, KeyHandleTag = 5;

    private static int Elem => UnmanagedMemory.SizeOf<CK_PRF_DATA_PARAM>();
    private static CK_PRF_DATA_PARAM Param(IntPtr array, int i) => UnmanagedMemory.Read<CK_PRF_DATA_PARAM>(IntPtr.Add(array, i * Elem));

    private static ulong ReadHandle(IntPtr slot)
    {
        byte[] b = UnmanagedMemory.Read(slot, UnmanagedMemory.NativeULongSize);
        return UnmanagedMemory.NativeULongSize == 4 ? BinaryPrimitives.ReadUInt32LittleEndian(b) : BinaryPrimitives.ReadUInt64LittleEndian(b);
    }

    private static void WriteHandle(IntPtr slot, ulong handle)
    {
        Span<byte> t = stackalloc byte[8];
        if (UnmanagedMemory.NativeULongSize == 4) BinaryPrimitives.WriteUInt32LittleEndian(t, (uint)handle);
        else BinaryPrimitives.WriteUInt64LittleEndian(t, handle);
        UnmanagedMemory.Write(slot, t[..UnmanagedMemory.NativeULongSize]);
    }

    [Fact]
    public void Counter_AllSegmentTypes_MarshalWithFormatsAndKeyHandle()
    {
        const ulong spliceKey = 0xABCD;
        byte[] label = [0x6C, 0x62, 0x6C];
        using var keys = new ParameterKeys();

        var p = CkmSp800108KdfParams.Counter(CKM.CKM_AES_CMAC)
            .IterationCounter(widthInBits: 16, littleEndian: true)
            .OptionalCounter(widthInBits: 8, littleEndian: false)
            .ByteArray(label)
            .DkmLength(Sp800108DkmLengthMethod.SumOfSegments, widthInBits: 64, littleEndian: true)
            .Key(keys.Secret(spliceKey))
            .Build();

        using var scope = keys.NewScope();
        Pkcs11ParameterBlock block = p.BuildMarshalable(scope);
        var s = block.Read<CK_SP800_108_KDF_PARAMS>();
        Assert.Equal((ulong)CKM.CKM_AES_CMAC, (ulong)s.PrfType);
        Assert.Equal(5UL, (ulong)s.NumberOfDataParams);
        Assert.NotEqual(IntPtr.Zero, s.DataParams);

        // [0] iteration counter — 16-bit little-endian
        var iter = Param(s.DataParams, 0);
        Assert.Equal(IterationVariable, (ulong)iter.Type);
        var icf = UnmanagedMemory.Read<CK_SP800_108_COUNTER_FORMAT>(iter.Value);
        Assert.Equal(CkBbool.True, icf.LittleEndian);
        Assert.Equal(16UL, (ulong)icf.WidthInBits);

        // [1] optional counter — 8-bit big-endian
        var opt = Param(s.DataParams, 1);
        Assert.Equal(OptionalCounter, (ulong)opt.Type);
        var ocf = UnmanagedMemory.Read<CK_SP800_108_COUNTER_FORMAT>(opt.Value);
        Assert.Equal(CkBbool.False, ocf.LittleEndian);
        Assert.Equal(8UL, (ulong)ocf.WidthInBits);

        // [2] byte array
        var ba = Param(s.DataParams, 2);
        Assert.Equal(ByteArrayTag, (ulong)ba.Type);
        Assert.Equal(label, UnmanagedMemory.Read(ba.Value, label.Length));

        // [3] DKM length — sum-of-segments, 64-bit little-endian
        var dkm = Param(s.DataParams, 3);
        Assert.Equal(DkmLengthTag, (ulong)dkm.Type);
        var df = UnmanagedMemory.Read<CK_SP800_108_DKM_LENGTH_FORMAT>(dkm.Value);
        Assert.Equal((ulong)Sp800108DkmLengthMethod.SumOfSegments, (ulong)df.DkmLengthMethod);
        Assert.Equal(CkBbool.True, df.LittleEndian);
        Assert.Equal(64UL, (ulong)df.WidthInBits);

        // [4] key handle — value is a CK_OBJECT_HANDLE holding the spliced key's handle
        var kh = Param(s.DataParams, 4);
        Assert.Equal(KeyHandleTag, (ulong)kh.Type);
        Assert.Equal((ulong)UnmanagedMemory.NativeULongSize, (ulong)kh.ValueLen);
        Assert.Equal(spliceKey, ReadHandle(kh.Value));
    }

    [Fact]
    public void DoublePipeline_MarshalsCounterParamsStruct()
    {
        var p = CkmSp800108KdfParams.DoublePipeline(CKM.CKM_SHA256_HMAC)
            .IterationCounter().ByteArray([1, 2]).DkmLength(Sp800108DkmLengthMethod.SumOfKeys).Build();

        using var scope = new MechanismParameterScope();
        Pkcs11ParameterBlock block = p.BuildMarshalable(scope);
        var s = block.Read<CK_SP800_108_KDF_PARAMS>();
        Assert.Equal((ulong)CKM.CKM_SHA256_HMAC, (ulong)s.PrfType);
        Assert.Equal(3UL, (ulong)s.NumberOfDataParams);
    }

    [Fact]
    public void Build_WithNoSegments_Throws() =>
        Assert.Throws<InvalidOperationException>(() => CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC).Build());

    [Fact]
    public void WithIV_OnNonFeedbackMode_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC).WithIV([1, 2, 3]));
        Assert.Throws<InvalidOperationException>(() => CkmSp800108KdfParams.DoublePipeline(CKM.CKM_SHA256_HMAC).WithIV([1, 2, 3]));
    }

    [Fact]
    public void CounterModeHmac_Preset_HasNoAdditionalDerivedKeys()
    {
        var p = CkmSp800108KdfParams.CounterModeHmac(CKM.CKM_SHA256_HMAC, [1], [2]);
        Assert.Empty(p.GetRawAdditionalDerivedKeyHandles());
        using var scope = new MechanismParameterScope();
        Pkcs11ParameterBlock block = p.BuildMarshalable(scope);
        var s = block.Read<CK_SP800_108_KDF_PARAMS>();
        Assert.Equal(0UL, (ulong)s.AdditionalDerivedKeys);
        Assert.Equal(IntPtr.Zero, s.AdditionalDerivedKeysPtr);
    }

    [Fact]
    public void AdditionalDerivedKeys_MarshalTemplatesAndReadBackHandles()
    {
        var templateA = new List<ObjectAttribute> { new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_AES) };
        var templateB = new List<ObjectAttribute> { new(CKA.CKA_VALUE_LEN, 16UL) };
        try
        {
            var p = CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC)
                .IterationCounter().ByteArray([1]).DkmLength(Sp800108DkmLengthMethod.SumOfKeys)
                .AddDerivedKey(templateA)
                .AddDerivedKey(templateB)
                .Build();

            using var scope = new MechanismParameterScope();
            Pkcs11ParameterBlock block = p.BuildMarshalable(scope);
            var s = block.Read<CK_SP800_108_KDF_PARAMS>();
            Assert.Equal(2UL, (ulong)s.AdditionalDerivedKeys);
            Assert.NotEqual(IntPtr.Zero, s.AdditionalDerivedKeysPtr);

            int dkSize = UnmanagedMemory.SizeOf<CK_DERIVED_KEY>();
            var dk0 = UnmanagedMemory.Read<CK_DERIVED_KEY>(s.AdditionalDerivedKeysPtr);
            var dk1 = UnmanagedMemory.Read<CK_DERIVED_KEY>(IntPtr.Add(s.AdditionalDerivedKeysPtr, dkSize));
            Assert.Equal(2UL, (ulong)dk0.AttributeCount);
            Assert.Equal(1UL, (ulong)dk1.AttributeCount);
            Assert.NotEqual(IntPtr.Zero, dk0.Template);
            Assert.NotEqual(IntPtr.Zero, dk1.Template);

            // Slots start zero-filled, so absorbing before the token has written reports
            // CK_INVALID_HANDLE rather than garbage.
            p.AbsorbOutput(block);
            Assert.Equal([0, 0], p.GetRawAdditionalDerivedKeyHandles());

            // Simulate the token writing the derived handles into the phKey slots.
            WriteHandle(dk0.Key, 0x111);
            WriteHandle(dk1.Key, 0x222);
            p.AbsorbOutput(block);
            Assert.Equal([0x111, 0x222], p.GetRawAdditionalDerivedKeyHandles());
        }
        finally
        {
            foreach (var a in templateA) a.Dispose();
            foreach (var a in templateB) a.Dispose();
        }
    }

    /// <summary>
    /// The scope-based path puts the <c>phKey</c> slots in scope-owned memory, so the handles have to
    /// be copied into managed state before the scope is released. Simulates the token's write and
    /// checks that <c>AbsorbOutput</c> surfaces both handles through the public accessor, including
    /// after the scope is disposed.
    /// </summary>
    [Fact]
    public void AbsorbOutput_RecoversTheHandlesTheTokenWroteIntoTheScope()
    {
        var templateA = new List<ObjectAttribute> { new(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY), new(CKA.CKA_KEY_TYPE, CKK.CKK_AES) };
        var templateB = new List<ObjectAttribute> { new(CKA.CKA_VALUE_LEN, 16UL) };
        try
        {
            var p = CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC)
                .IterationCounter(widthInBits: 16, littleEndian: true)
                .ByteArray([0x5A])
                .DkmLength(Sp800108DkmLengthMethod.SumOfSegments, widthInBits: 64, littleEndian: true)
                .AddDerivedKey(templateA)
                .AddDerivedKey(templateB)
                .Build();

            using (var scope = new MechanismParameterScope())
            {
                Pkcs11ParameterBlock block = p.BuildMarshalable(scope);
                var s = block.Read<CK_SP800_108_KDF_PARAMS>();
                Assert.Equal(2UL, (ulong)s.AdditionalDerivedKeys);
                Assert.NotEqual(IntPtr.Zero, s.AdditionalDerivedKeysPtr);

                int dkSize = UnmanagedMemory.SizeOf<CK_DERIVED_KEY>();
                var dk0 = UnmanagedMemory.Read<CK_DERIVED_KEY>(s.AdditionalDerivedKeysPtr);
                var dk1 = UnmanagedMemory.Read<CK_DERIVED_KEY>(IntPtr.Add(s.AdditionalDerivedKeysPtr, dkSize));
                Assert.Equal(2UL, (ulong)dk0.AttributeCount);
                Assert.Equal(1UL, (ulong)dk1.AttributeCount);

                WriteHandle(dk0.Key, 0xDEAD);
                WriteHandle(dk1.Key, 0xBEEF);
                p.AbsorbOutput(block);
            }

            // Read after the scope is gone: the handles must have been copied out, not re-read.
            Assert.Equal([0xDEAD, 0xBEEF], p.GetRawAdditionalDerivedKeyHandles());
        }
        finally
        {
            foreach (var a in templateA) a.Dispose();
            foreach (var a in templateB) a.Dispose();
        }
    }

    // Feedback mode marshals its own top-level struct, so the derived-key array is found through it.
    [Fact]
    public void FeedbackMode_AbsorbOutput_ReadsTheHandlesTheTokenWrote()
    {
        using var valueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 16UL);
        var p = CkmSp800108KdfParams.Feedback(CKM.CKM_SHA256_HMAC)
            .IterationCounter().ByteArray([1]).DkmLength(Sp800108DkmLengthMethod.SumOfKeys)
            .WithIV([0xA0, 0xA1])
            .AddDerivedKey([valueLen])
            .Build();

        using var scope = new MechanismParameterScope();
        Pkcs11ParameterBlock block = p.BuildMarshalable(scope);
        var s = block.Read<CK_SP800_108_FEEDBACK_KDF_PARAMS>();
        Assert.Equal(1UL, (ulong)s.AdditionalDerivedKeys);

        WriteHandle(UnmanagedMemory.Read<CK_DERIVED_KEY>(s.AdditionalDerivedKeysPtr).Key, 0x333);
        p.AbsorbOutput(block);

        Assert.Equal([0x333], p.GetRawAdditionalDerivedKeyHandles());
    }

    [Fact]
    public void AddDerivedKey_Null_Throws()
        => Assert.Equal("template", Assert.Throws<ArgumentNullException>(
            () => CkmSp800108KdfParams.Counter(CKM.CKM_SHA256_HMAC).AddDerivedKey(null!)).ParamName);
}
