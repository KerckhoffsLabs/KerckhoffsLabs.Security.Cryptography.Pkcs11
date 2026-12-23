using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>BufferConvention over NSS softoken — thin wrapper over <see cref="BufferConventionTestCases"/>.</summary>
[Collection("Nss")]
public sealed class BufferConventionTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.MultipartFinals), MemberType = typeof(BufferConventionTestCases))]
    public void MultipartFinal_BufferTooSmall_KeepsTheOperation(string operation)
    {
        if (operation.StartsWith("AES-GCM", StringComparison.Ordinal))
            Assert.Skip("NSS softoken runs classic AES-GCM single-part only, so it has no multi-part final.");
        if (operation == "SHA-256 digest")
            Assert.Skip("NSS softoken truncates a C_DigestFinal into a buffer too small and returns CKR_OK.");
        if (operation is "HMAC-SHA256 sign" or "AES-CMAC sign" && !NssBackendFixture.NssRefusesAMacIntoAShortBuffer)
            Assert.Skip("NSS truncates a MAC into a buffer too small and returns CKR_OK");
        BufferConventionTestCases.Assert_MultipartFinal_BufferTooSmall_KeepsTheOperation(_backend, operation);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.EmptyEncryptions), MemberType = typeof(BufferConventionTestCases))]
    public void EncryptFinal_WithNoUpdate_IsTheEmptyMessage(string mode)
    {
        if (mode == "AES-GCM")
            Assert.Skip("NSS softoken runs classic AES-GCM single-part only, so it has no final.");
        // NSS softoken's C_EncryptFinal length query ends an operation that has nothing left to write.
        BufferConventionTestCases.Assert_EncryptFinal_WithNoUpdate_IsTheEmptyMessage(_backend, mode, lengthQueryEndsIt: true);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Digest_EmptyStream_IsTheHashOfNothing() => BufferConventionTestCases.Assert_Digest_EmptyStream_IsTheHashOfNothing(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void HmacVerify_EmptyStream_IsTheMacOfNothing()
    {
        _backend.RequireSoftoken(3, 52, "NSS 3.51 answers a wrong HMAC at C_VerifyFinal with CKR_ARGUMENTS_BAD, not CKR_SIGNATURE_INVALID");
        BufferConventionTestCases.Assert_HmacVerify_EmptyStream_IsTheMacOfNothing(_backend);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.SearchResultCounts), MemberType = typeof(BufferConventionTestCases))]
    public void FindAllObjects_AcrossPages_ReturnsEveryObjectOnce(int count) => BufferConventionTestCases.Assert_FindAllObjects_AcrossPages_ReturnsEveryObjectOnce(_backend, count);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.LargeRandomLengths), MemberType = typeof(BufferConventionTestCases))]
    public void GenerateRandom_Large_FillsTheBuffer(int length)
    {
        // NSS softoken's DRBG gives at most 64 KiB per C_GenerateRandom (PRNG_MAX_REQUEST_SIZE).
        BufferConventionTestCases.Assert_GenerateRandom_Large_FillsTheBuffer(_backend, length, maxRequest: 0x10000);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SeedRandom_IsTakenOrRefusedCleanly() => BufferConventionTestCases.Assert_SeedRandom_IsTakenOrRefusedCleanly(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.BoundaryDigests), MemberType = typeof(BufferConventionTestCases))]
    public void Digest_AroundBlockBoundaries_MatchesBcl(CKM mechanism) => BufferConventionTestCases.Assert_Digest_AroundBlockBoundaries_MatchesBcl(_backend, mechanism);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.CbcPadWholeBlockLengths), MemberType = typeof(BufferConventionTestCases))]
    public void CbcPadEncrypt_LengthQuery_CoversThePaddingBlock(int length) => BufferConventionTestCases.Assert_CbcPadEncrypt_LengthQuery_CoversThePaddingBlock(_backend, length);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Digest_LengthQuery_KeepsTheOperation() => BufferConventionTestCases.Assert_Digest_LengthQuery_KeepsTheOperation(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.AttributeBufferLengthAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS copies an attribute past a buffer too short for it")]
    [MemberData(nameof(BufferConventionTestCases.ShortBufferAttributes), MemberType = typeof(BufferConventionTestCases))]
    public void GetAttributeValue_ShortBuffer_WritesNothingPastIt(string attribute) => BufferConventionTestCases.Assert_GetAttributeValue_ShortBuffer_WritesNothingPastIt(_backend, attribute);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BufferConventionTestCases.LargeBufferAttributes), MemberType = typeof(BufferConventionTestCases))]
    public void GetAttributeValue_LargeBuffer_SetsTheExactLength(string attribute) => BufferConventionTestCases.Assert_GetAttributeValue_LargeBuffer_SetsTheExactLength(_backend, attribute);

    [Fact(SkipUnless = nameof(NssBackendFixture.AttributeBufferLengthAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS copies an attribute past a buffer too short for it")]
    public void GetAttributeValue_ShortBuffer_IsUnavailableInformation() => BufferConventionTestCases.Assert_GetAttributeValue_ShortBuffer_IsUnavailableInformation(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.PartialCbcBlockAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses a CBC update that is not whole blocks with CKR_DATA_LEN_RANGE")]
    [MemberData(nameof(BufferConventionTestCases.StreamPieceLengths), MemberType = typeof(BufferConventionTestCases))]
    public void StreamCbc_AnyPieceLength_MatchesBcl(int bufferLength) => BufferConventionTestCases.Assert_StreamCbc_AnyPieceLength_MatchesBcl(_backend, bufferLength);

    [Fact(SkipUnless = nameof(NssBackendFixture.SlotListLengthAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS writes the whole slot list past a list too short for it")]
    public void GetSlotList_OneShort_WritesNothingPastIt() => BufferConventionTestCases.Assert_GetSlotList_OneShort_WritesNothingPastIt(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.MechanismListLengthAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS writes the whole mechanism list past a list too short for it")]
    public void GetMechanismList_OneShort_WritesNothingPastIt() => BufferConventionTestCases.Assert_GetMechanismList_OneShort_WritesNothingPastIt(_backend);
}
