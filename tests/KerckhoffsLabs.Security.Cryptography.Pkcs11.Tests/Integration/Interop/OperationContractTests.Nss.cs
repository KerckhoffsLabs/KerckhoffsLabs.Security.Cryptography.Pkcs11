using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>OperationContract over NSS softoken — thin wrapper over <see cref="OperationContractTestCases"/>.</summary>
[Collection("Nss")]
public sealed class OperationContractTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CbcPad_MultipartDecrypt_MatchesBcl() => OperationContractTestCases.Assert_CbcPad_MultipartDecrypt_MatchesBcl(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.BufferTooSmallOperations), MemberType = typeof(OperationContractTestCases))]
    public void SingleCall_BufferTooSmall_ReportsAUsableLength(string operation)
    {
        if (operation == "Ed25519")
            Assert.Skip("NSS softoken refuses an Ed25519 C_Sign into any buffer but 64 bytes with CKR_ARGUMENTS_BAD (https://bugzilla.mozilla.org/show_bug.cgi?id=2075850).");
        if (operation == "Ed448")
            Assert.Skip("NSS softoken has no Ed448.");
        if (operation is "HMAC-SHA256" or "AES-CMAC" && !NssBackendFixture.NssRefusesAMacIntoAShortBuffer)
            Assert.Skip("NSS truncates a MAC into a buffer too small and returns CKR_OK");
        if (operation == "SHA-256 digest" && !NssBackendFixture.NssRefusesASinglePartDigestIntoAShortBuffer)
            Assert.Skip("NSS truncates a C_Digest into a buffer too small and returns CKR_OK");
        if (operation == "AES-CBC-PAD decrypt update" && !NssBackendFixture.NssKeepsADecryptUpdateOnAShortBuffer)
            Assert.Skip("NSS consumes the last block of a C_DecryptUpdate it refuses for a short buffer");
        if (operation == "RSA sign-recover" && !NssBackendFixture.NssReportsTheRsaSignatureLengthOnAShortBuffer)
            Assert.Skip("NSS reports an uninitialised length for an RSA C_SignRecover it refuses for a short buffer");
        if (operation == "RSA-OAEP-SHA256")
            _backend.RequireSoftoken(3, 52, "NSS 3.51 answers an RSA-OAEP C_Decrypt into a 1-byte buffer with CKR_DEVICE_ERROR, not CKR_BUFFER_TOO_SMALL");
        if (operation == "RSA-OAEP-SHA256 encrypt")
            _backend.RequireSoftoken(3, 52, "NSS 3.51 reports the RSA-OAEP C_Encrypt length on a 1-byte buffer, then answers the call at that length with CKR_DEVICE_ERROR");
        OperationContractTestCases.Assert_SingleCall_BufferTooSmall_ReportsAUsableLength(_backend, operation);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.FailingOperations), MemberType = typeof(OperationContractTestCases))]
    public void Operation_AfterAnError_TheSessionStaysUsable(string failure)
    {
        if (failure == "AES-CBC partial block")
            _backend.RequireSoftoken(3, 52, "NSS 3.51 keeps a multi-part decryption active after C_DecryptFinal refuses a partial block, and has no C_SessionCancel (v3.0) for the library to end it with");
        if (failure == "HMAC wrong MAC")
            _backend.RequireSoftoken(3, 52, "NSS 3.51 answers a wrong HMAC at C_VerifyFinal with CKR_ARGUMENTS_BAD, not CKR_SIGNATURE_INVALID");
        OperationContractTestCases.Assert_Operation_AfterAnError_TheSessionStaysUsable(_backend, failure);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Session_ClosedMidOperation_LeavesTheNextSessionClean() => OperationContractTestCases.Assert_Session_ClosedMidOperation_LeavesTheNextSessionClean(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.MultipartDigests), MemberType = typeof(OperationContractTestCases))]
    public void Digest_Multipart_MatchesSinglePart(CKM mechanism) => OperationContractTestCases.Assert_Digest_Multipart_MatchesSinglePart(_backend, mechanism);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.MultipartHmacs), MemberType = typeof(OperationContractTestCases))]
    public void Hmac_Multipart_MatchesBcl(CKM mechanism) => OperationContractTestCases.Assert_Hmac_Multipart_MatchesBcl(_backend, mechanism);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.UnpaddedStreamModes), MemberType = typeof(OperationContractTestCases))]
    public void UnpaddedBlockMode_StreamRoundTrip_MatchesBcl(CKM mode) => OperationContractTestCases.Assert_UnpaddedBlockMode_StreamRoundTrip_MatchesBcl(_backend, mode);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CbcPad_MultipartEncrypt_MatchesBcl() => OperationContractTestCases.Assert_CbcPad_MultipartEncrypt_MatchesBcl(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void AesCtr_LengthQuery_ReportsTheInputLength() => OperationContractTestCases.Assert_AesCtr_LengthQuery_ReportsTheInputLength(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.MultipartClassicAesGcmAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.MultipartClassicAesGcmAvailable))]
    [MemberData(nameof(OperationContractTestCases.GcmPieceLengths), MemberType = typeof(OperationContractTestCases))]
    public void AesGcm_MultipartInOddPieces_MatchesBcl(int piece) => OperationContractTestCases.Assert_AesGcm_MultipartInOddPieces_MatchesBcl(_backend, piece);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void MessageEncrypt_AesGcm_MatchesBcl() => OperationContractTestCases.Assert_MessageEncrypt_AesGcm_MatchesBcl(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SignMessage_Hmac_MatchesBcl() => OperationContractTestCases.Assert_SignMessage_Hmac_MatchesBcl(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.MessageHmacFamilies), MemberType = typeof(OperationContractTestCases))]
    public void SignMessage_Hmac_EqualsSinglePartHmac(string family) => OperationContractTestCases.Assert_SignMessage_Hmac_EqualsSinglePartHmac(_backend, family);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void VerifySignature_TakesTheSignatureFirst() => OperationContractTestCases.Assert_VerifySignature_TakesTheSignatureFirst(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Session_ClosedMidSearch_LeavesTheNextSessionClean()
        // NSS softoken answers C_FindObjects and C_FindObjectsFinal with no search active with CKR_OK.
        => OperationContractTestCases.Assert_Session_ClosedMidSearch_LeavesTheNextSessionClean(_backend, CKR.CKR_OK, CKR.CKR_OK);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.HandlesThatNameNothing), MemberType = typeof(OperationContractTestCases))]
    public void HandleThatNamesNothing_IsObjectHandleInvalid(string row)
        => OperationContractTestCases.Assert_HandleThatNamesNothing_IsObjectHandleInvalid(_backend, row, NssBackendFixture.NssChecksTheHandleInGetObjectSize);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(OperationContractTestCases.InOneBufferBlockModes), MemberType = typeof(OperationContractTestCases))]
    public void Update_InOneBuffer_MatchesBcl(CKM mode)
    {
        if (mode is CKM.CKM_AES_CBC_PAD or CKM.CKM_DES3_CBC_PAD && !NssBackendFixture.NssEncryptsACbcPadPartInPlace)
            Assert.Skip("NSS writes a wrong CBC-PAD ciphertext into the part's own buffer");
        OperationContractTestCases.Assert_Update_InOneBuffer_MatchesBcl(_backend, mode);
    }
}
