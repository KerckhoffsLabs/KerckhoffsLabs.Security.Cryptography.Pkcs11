using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// The hash and HMAC adapters' <c>TryHashFinal</c>, which digests or signs straight into the caller's span through
/// <see cref="Pkcs11Session.TryDigest"/> and <see cref="Pkcs11Key.TrySign"/>. The output's size is fixed by the
/// hash, so a destination shorter than that is refused before the token is called, and a token that answers with any
/// other length is an error (not a "too small" to retry) that leaves nothing in the destination.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class TokenHashFinalTests
{
    private const int HmacKey = 2;
    private static readonly byte[] Data = "data"u8.ToArray();

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TryComputeHash_WritesTheTokensOutput_AsComputeHashReturnsIt(bool hmac)
    {
        using var module = new FixedOutputModule { Length = 32 };
        using var library = Load(module);
        using Pkcs11Session session = library.GetSlotList()[0].OpenSession(SessionAccess.ReadOnly);
        using var key = HmacKeyOn(session);
        using HashAlgorithm algorithm = Adapter(session, key, hmac);
        byte[] destination = new byte[40];

        Assert.True(algorithm.TryComputeHash(Data, destination, out int written));

        Assert.Equal(32, written);
        Assert.Equal(algorithm.ComputeHash(Data), destination.AsSpan(0, written).ToArray());
    }

    // HashAlgorithm itself refuses a destination shorter than the hash before any input is buffered, and the adapter
    // refuses it before the token is called.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TryComputeHash_IntoTooSmallADestination_ReturnsFalse_WithoutCallingTheToken(bool hmac)
    {
        using var module = new FixedOutputModule { Length = 32 };
        using var library = Load(module);
        using Pkcs11Session session = library.GetSlotList()[0].OpenSession(SessionAccess.ReadOnly);
        using var key = HmacKeyOn(session);
        using HashAlgorithm algorithm = Adapter(session, key, hmac);

        Assert.False(algorithm.TryComputeHash(Data, new byte[31], out int written));

        Assert.Equal(0, written);
        Assert.Equal(0, module.CallCount(hmac ? "C_Sign" : "C_Digest"));
    }

    // A token answering with a shorter or a longer output than the hash's: an error, and nothing it wrote is left.
    [Theory]
    [InlineData(false, 20)]
    [InlineData(false, 48)]
    [InlineData(true, 20)]
    [InlineData(true, 48)]
    public void TryComputeHash_WhenTheTokensOutputIsNotTheHashsLength_Throws_AndClearsTheDestination(bool hmac, int length)
    {
        using var module = new FixedOutputModule { Length = length };
        using var library = Load(module);
        using Pkcs11Session session = library.GetSlotList()[0].OpenSession(SessionAccess.ReadOnly);
        using var key = HmacKeyOn(session);
        using HashAlgorithm algorithm = Adapter(session, key, hmac);
        byte[] destination = new byte[64];
        destination.AsSpan().Fill(0xCC);

        Assert.Throws<Pkcs11ModuleContractException>(() => algorithm.TryComputeHash(Data, destination, out _));

        Assert.All(destination.AsSpan(0, 32).ToArray(), b => Assert.Equal(0, b));
    }

    private static Pkcs11Library Load(FixedOutputModule module)
        => module.Load(new Pkcs11LibraryOptions { Policy = TestPolicies.RecommendedWithoutKeyInspection });

    private static Pkcs11Key HmacKeyOn(Pkcs11Session session)
        => new(session, new ObjectHandle(HmacKey), ObjectHandle.Invalid, CKK.CKK_GENERIC_SECRET, label: null, id: []);

    private static HashAlgorithm Adapter(Pkcs11Session session, Pkcs11Key key, bool hmac)
        => hmac ? new HMACPkcs11(key, HashAlgorithmName.SHA256) : new SHA256Pkcs11(session);

    /// <summary>One slot whose digest and sign calls answer <see cref="Length"/> bytes of 0xA5.</summary>
    private sealed class FixedOutputModule : FakeModule
    {
        public int Length { get; init; }

        protected override bool ReleasedByFinalize => true;

        protected override CKR C_GetSlotList(bool tokenPresent, NativeBuffer<NativeCULong> slotList, ref NativeCULong count)
        {
            if (!slotList.IsNull)
            {
                if (slotList.Span.Length < 1)
                {
                    count = (NativeCULong)1;
                    return CKR.CKR_BUFFER_TOO_SMALL;
                }
                slotList.Span[0] = (NativeCULong)0;
            }
            count = (NativeCULong)1;
            return CKR.CKR_OK;
        }

        protected override CKR C_OpenSession(NativeCULong slotId, NativeCULong flags, IntPtr application, IntPtr notify, ref NativeCULong session)
        {
            session = NewSessionHandle();
            return CKR.CKR_OK;
        }

        protected override CKR C_CloseSession(NativeCULong session) => CKR.CKR_OK;
        protected override CKR C_SignInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => CKR.CKR_OK;
        protected override CKR C_DigestInit(NativeCULong session, CK_MECHANISM mechanism) => CKR.CKR_OK;

        protected override CKR C_Sign(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> signature, ref NativeCULong signatureLen)
            => Output(signature, ref signatureLen);

        protected override CKR C_Digest(NativeCULong session, ReadOnlySpan<byte> data, NativeBuffer<byte> digest, ref NativeCULong digestLen)
            => Output(digest, ref digestLen);

        private CKR Output(NativeBuffer<byte> output, ref NativeCULong outputLen)
        {
            if (!output.IsNull)
            {
                if (output.Span.Length < Length)
                {
                    outputLen = (NativeCULong)(ulong)Length;
                    return CKR.CKR_BUFFER_TOO_SMALL;
                }
                output.Span[..Length].Fill(0xA5);
            }
            outputLen = (NativeCULong)(ulong)Length;
            return CKR.CKR_OK;
        }
    }
}
