using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Internal;

/// <summary>
/// The span-destination sign and digest, <c>TrySign</c> and <c>TryDigest</c>. A destination the output fits takes it
/// in one call, with no length query. One it does not fit gets <see langword="false"/>, but only after the operation
/// is finished, so the session is free for the next one, and with nothing left in the destination. The modules here
/// misbehave the ways real ones do on <c>CKR_BUFFER_TOO_SMALL</c>: NSS ends the operation, and for an RSA signature
/// reports a length it never set; opencryptoki leaves the length unreported; and a module may ask for more room than
/// it writes.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class SignDigestTryTests
{
    private const int Produced = 48;

    public static TheoryData<Quirk> Quirks => [Quirk.None, Quirk.EndsOperation, Quirk.LeavesLengthUnreported, Quirk.ReportsAnUnsetLength];

    /// <summary>
    /// Lengths NSS has reported for a signature that did not fit: what was on its stack (NssBackendFixture.
    /// NssReportsTheRsaSignatureLengthOnAShortBuffer). 2411981160 was seen in CI; it is past <see cref="Array.MaxLength"/>.
    /// </summary>
    public static TheoryData<ulong> UnsetLengths => [0UL, 0x01010101UL, 0x41414141UL, 2411981160UL, 0xFFFFFFFFUL];

    [Fact]
    public void TrySign_IntoADestinationItFits_MakesOneCall()
    {
        using var module = new OutputModule();
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced + 7];

        Assert.True(session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, destination, context: null, out int written));

        Assert.Equal(Produced, written);
        Assert.All(destination.AsSpan(0, written).ToArray(), b => Assert.Equal(0x5A, b));
        Assert.Equal(1, module.CallCount("C_Sign"));
        Assert.False(module.Active);
    }

    [Fact]
    public void TryDigest_IntoADestinationItFits_MakesOneCall()
    {
        using var module = new OutputModule();
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced];

        Assert.True(session.TryDigest(new Mechanism(CKM.CKM_SHA384), "data"u8, destination, out int written));

        Assert.Equal(Produced, written);
        Assert.Equal(1, module.CallCount("C_Digest"));
        Assert.False(module.Active);
    }

    // The one "false": the operation is still finished, the destination is left cleared, and the next operation on the
    // session starts cleanly.
    [Theory]
    [MemberData(nameof(Quirks))]
    public void TrySign_WhenTheSignatureDoesNotFit_ReturnsFalse_AndFinishesTheOperation(Quirk quirk)
    {
        using var module = new OutputModule { Quirk = quirk };
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced - 1];
        destination.AsSpan().Fill(0xA5);

        Assert.False(session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, destination, context: null, out int written));

        Assert.Equal(Produced, written);
        Assert.All(destination, b => Assert.Equal(0, b));
        Assert.False(module.Active);
        Assert.True(session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, new byte[Produced], context: null, out _));
    }

    [Theory]
    [MemberData(nameof(Quirks))]
    public void TryDigest_WhenTheDigestDoesNotFit_ReturnsFalse_AndFinishesTheOperation(Quirk quirk)
    {
        using var module = new OutputModule { Quirk = quirk };
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced - 1];

        Assert.False(session.TryDigest(new Mechanism(CKM.CKM_SHA384), "data"u8, destination, out int written));

        Assert.Equal(Produced, written);
        Assert.All(destination, b => Assert.Equal(0, b));
        Assert.False(module.Active);
    }

    // A module that wants more room than the signature takes refuses the destination, but the signature itself fits:
    // that is success, finished in a buffer of the size asked for and copied over.
    [Theory]
    [MemberData(nameof(Quirks))]
    public void TrySign_WhenTheModuleAsksForMoreRoomThanItUses_StillSucceeds(Quirk quirk)
    {
        using var module = new OutputModule { Quirk = quirk, Needs = Produced + 16 };
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced];

        Assert.True(session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, destination, context: null, out int written));

        Assert.Equal(Produced, written);
        Assert.All(destination, b => Assert.Equal(0x5A, b));
        Assert.False(module.Active);
    }

    // The length a short-buffer answer carries is not used: NSS leaves it unset, and whatever it holds, large enough
    // to refuse or to allocate a gigabyte for, the length-only call that follows gives the right one.
    [Theory]
    [MemberData(nameof(UnsetLengths))]
    public void TrySign_WhenTheModuleReportsAnUnsetLength_ReturnsFalse_WithTheLengthItNeeds(ulong unset)
    {
        using var module = new OutputModule { Quirk = Quirk.ReportsAnUnsetLength, UnsetLength = unset };
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced - 1];

        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.False(session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, destination, context: null, out int written));
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(Produced, written);
        Assert.All(destination, b => Assert.Equal(0, b));
        Assert.False(module.Active);
        Assert.True(allocated < 1 << 20, $"TrySign allocated {allocated} bytes for a {Produced}-byte signature.");
    }

    // A module can write into the output before it fails; none of it is left in the destination.
    [Fact]
    public void TrySign_WhenTheModuleFailsAfterWriting_ClearsTheDestination()
    {
        using var module = new OutputModule { FailsAfterWriting = true };
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced];

        Assert.ThrowsAny<Pkcs11Exception>(() => session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, destination, context: null, out _));

        Assert.All(destination, b => Assert.Equal(0, b));
    }

    [Fact]
    public void TrySign_OfAMisreportedLength_IsRefused_AndClearsTheDestination()
    {
        using var module = new OutputModule { ReportsOnSuccess = Produced * 2 };
        using var session = module.CreateSession();
        byte[] destination = new byte[Produced];

        Assert.ThrowsAny<Pkcs11Exception>(() => session.TrySign(Hmac(), new ObjectHandle(1), "data"u8, destination, context: null, out _));

        Assert.All(destination, b => Assert.Equal(0, b));
    }

    private static Mechanism Hmac() => new(CKM.CKM_SHA384_HMAC);

    public enum Quirk
    {
        /// <summary>Reports the length it needs and keeps the operation active (PKCS#11 v3.2 §5.2).</summary>
        None,

        /// <summary>Ends the operation on <c>CKR_BUFFER_TOO_SMALL</c> (NSS).</summary>
        EndsOperation,

        /// <summary>Answers <c>CKR_BUFFER_TOO_SMALL</c> without updating the length (opencryptoki).</summary>
        LeavesLengthUnreported,

        /// <summary>
        /// Ends the operation on <c>CKR_BUFFER_TOO_SMALL</c> and reports a length it never set (NSS's RSA
        /// <c>C_Sign</c>): <see cref="OutputModule.UnsetLength"/>.
        /// </summary>
        ReportsAnUnsetLength,
    }

    /// <summary>
    /// Signs and digests to <see cref="Produced"/> bytes of 0x5A, refusing a buffer shorter than <see cref="Needs"/>.
    /// It tracks whether an operation is active as a module does.
    /// </summary>
    private sealed class OutputModule : SessionTestModule
    {
        public Quirk Quirk { get; init; }

        /// <summary>The smallest buffer it accepts.</summary>
        public int Needs { get; init; } = Produced;

        public bool FailsAfterWriting { get; init; }

        /// <summary>A length it reports for a successful call, larger than it can have written.</summary>
        public int? ReportsOnSuccess { get; init; }

        public bool Active { get; private set; }

        /// <summary>What <see cref="Quirk.ReportsAnUnsetLength"/> reports.</summary>
        public ulong UnsetLength { get; init; }

        protected override CKR C_DigestInit(NativeCULong session, CK_MECHANISM mechanism) => Begin();
        protected override CKR C_SignInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => Begin();

        protected override CKR C_Digest(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> digest, ref NativeCULong digestLen)
            => Output(digest, ref digestLen);

        protected override CKR C_Sign(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> signature, ref NativeCULong signatureLen)
            => Output(signature, ref signatureLen);

        private CKR Begin()
        {
            if (Active)
                return CKR.CKR_OPERATION_ACTIVE;
            Active = true;
            return CKR.CKR_OK;
        }

        private CKR Output(NativeBuffer<byte> output, ref NativeCULong length)
        {
            if (!Active)
                return CKR.CKR_OPERATION_NOT_INITIALIZED;
            if (output.IsNull)
            {
                length = (NativeCULong)(ulong)Needs;
                return CKR.CKR_OK;
            }
            if (FailsAfterWriting)
            {
                output.Span.Fill(0xFF);
                Active = false;
                return CKR.CKR_FUNCTION_FAILED;
            }
            if (output.Span.Length < Needs)
            {
                if (Quirk == Quirk.ReportsAnUnsetLength)
                    length = (NativeCULong)UnsetLength;
                else if (Quirk != Quirk.LeavesLengthUnreported)
                    length = (NativeCULong)(ulong)Needs;
                if (Quirk is Quirk.EndsOperation or Quirk.ReportsAnUnsetLength)
                    Active = false;
                return CKR.CKR_BUFFER_TOO_SMALL;
            }
            output.Span[..Produced].Fill(0x5A);
            length = (NativeCULong)(ulong)(ReportsOnSuccess ?? Produced);
            Active = false;
            return CKR.CKR_OK;
        }
    }
}
