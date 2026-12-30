using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>OperationContract over Kryoptic — thin wrapper over <see cref="OperationContractTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class OperationContractTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    // No CbcPad_MultipartDecrypt_MatchesBcl: Kryoptic's C_DecryptFinal length query answers 0 for the
    // plaintext tail CBC-PAD holds back (decryption_len counts its own buffer, not the block the OpenSSL
    // context holds; latchset/kryoptic#543), so a caller that allocates what was reported gets no tail.
    // The case's raw half checks that query itself. The library's stream decryption gives the final part
    // a block regardless, which DecryptAesTests_Kryoptic.AesCbcPad_StreamDecrypt_LastBlockComesFromFinal covers.

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.BufferTooSmallOperations), MemberType = typeof(OperationContractTestCases))]
    public void SingleCall_BufferTooSmall_ReportsAUsableLength(string operation)
    {
        if (operation == "AES-CBC-PAD encrypt" && !KryopticBackendFixture.KryopticReportsTheCbcPadCiphertextLengthOnAShortBuffer)
            Assert.Skip("Kryoptic reports the whole blocks of the input, not the padded ciphertext, for a CBC-PAD C_Encrypt into a short buffer");
        OperationContractTestCases.Assert_SingleCall_BufferTooSmall_ReportsAUsableLength(_backend, operation);
    }

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.FailingOperations), MemberType = typeof(OperationContractTestCases))]
    public void Operation_AfterAnError_TheSessionStaysUsable(string failure)
        => OperationContractTestCases.Assert_Operation_AfterAnError_TheSessionStaysUsable(_backend, failure);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void Session_ClosedMidOperation_LeavesTheNextSessionClean() => OperationContractTestCases.Assert_Session_ClosedMidOperation_LeavesTheNextSessionClean(_backend);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.MultipartDigests), MemberType = typeof(OperationContractTestCases))]
    public void Digest_Multipart_MatchesSinglePart(CKM mechanism) => OperationContractTestCases.Assert_Digest_Multipart_MatchesSinglePart(_backend, mechanism);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.MultipartHmacs), MemberType = typeof(OperationContractTestCases))]
    public void Hmac_Multipart_MatchesBcl(CKM mechanism) => OperationContractTestCases.Assert_Hmac_Multipart_MatchesBcl(_backend, mechanism);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.UnpaddedStreamModes), MemberType = typeof(OperationContractTestCases))]
    public void UnpaddedBlockMode_StreamRoundTrip_MatchesBcl(CKM mode) => OperationContractTestCases.Assert_UnpaddedBlockMode_StreamRoundTrip_MatchesBcl(_backend, mode);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void CbcPad_MultipartEncrypt_MatchesBcl() => OperationContractTestCases.Assert_CbcPad_MultipartEncrypt_MatchesBcl(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void AesCtr_LengthQuery_ReportsTheInputLength() => OperationContractTestCases.Assert_AesCtr_LengthQuery_ReportsTheInputLength(_backend);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.GcmPieceLengths), MemberType = typeof(OperationContractTestCases))]
    public void AesGcm_MultipartInOddPieces_MatchesBcl(int piece) => OperationContractTestCases.Assert_AesGcm_MultipartInOddPieces_MatchesBcl(_backend, piece);

    // Kryoptic implements the message functions (PKCS#11 v3.0) for AES-GCM and reads the parameter of each message:
    // it takes C_MessageEncryptInit with or without one. Not SignMessage_Hmac_MatchesBcl: its HMACs advertise no
    // CKF_MESSAGE_SIGN.
    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void MessageEncrypt_AesGcm_MatchesBcl() => OperationContractTestCases.Assert_MessageEncrypt_AesGcm_MatchesBcl(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void SignMessage_Hmac_MatchesBcl() => OperationContractTestCases.Assert_SignMessage_Hmac_MatchesBcl(_backend);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.MessageHmacFamilies), MemberType = typeof(OperationContractTestCases))]
    public void SignMessage_Hmac_EqualsSinglePartHmac(string family) => OperationContractTestCases.Assert_SignMessage_Hmac_EqualsSinglePartHmac(_backend, family);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void VerifySignature_TakesTheSignatureFirst() => OperationContractTestCases.Assert_VerifySignature_TakesTheSignatureFirst(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void Session_ClosedMidSearch_LeavesTheNextSessionClean()
        // Kryoptic answers C_FindObjectsFinal with no search active with CKR_OK.
        => OperationContractTestCases.Assert_Session_ClosedMidSearch_LeavesTheNextSessionClean(_backend, findObjectsFinalWithoutASearch: CKR.CKR_OK);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.HandlesThatNameNothing), MemberType = typeof(OperationContractTestCases))]
    public void HandleThatNamesNothing_IsObjectHandleInvalid(string row) => OperationContractTestCases.Assert_HandleThatNamesNothing_IsObjectHandleInvalid(_backend, row);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(OperationContractTestCases.InOneBufferBlockModes), MemberType = typeof(OperationContractTestCases))]
    public void Update_InOneBuffer_MatchesBcl(CKM mode)
    {
        if (mode == CKM.CKM_AES_CBC_PAD && !KryopticBackendFixture.KryopticEncryptsACbcPadPartInPlace)
            Assert.Skip("Kryoptic writes a wrong CBC-PAD ciphertext into the part's own buffer");
        OperationContractTestCases.Assert_Update_InOneBuffer_MatchesBcl(_backend, mode);
    }
}
