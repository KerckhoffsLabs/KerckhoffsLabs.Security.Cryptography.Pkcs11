using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per SoftHSM bug a gate on <see cref="SoftHsmBackendFixture"/> works around: each reproduces the bug
/// directly and asserts that it is still there. When a SoftHSM bump brings the fix, the matching test fails,
/// telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("SoftHsm")]
public sealed class SoftHsmQuirkTests(SoftHsmBackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void DestroyedKeyRole_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, "C_DeriveKey base key"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as C_DeriveKey's base key now gets CKR_KEY_HANDLE_INVALID ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmNamesADestroyedKeysRole to true and delete this test.");
    }

    // SoftHSM2 makes a 15-byte AES key of a well-formed CKM_RSA_PKCS block around a 15-byte value.
    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void UnwrappedAesKeyLength_QuirkStillPresent()
    {
        var answers = AlgorithmConformanceTestCases.RsaPkcs1UnwrapAnswers(_backend, out _);
        Assert.True(answers["a 15-byte key"] == "CKR_OK",
            $"C_UnwrapKey(CKM_RSA_PKCS) no longer makes a 15-byte AES key (it answered {answers["a 15-byte key"]}): set " +
            "SoftHsmBackendFixture.SoftHsmChecksAnUnwrappedAesKeyLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void MlKemValueImport_QuirkStillPresent()
    {
        AcvpVectors.MlKemDecapsulation v = AcvpVectors.MlKemDecapsulations.First(c => c.Reason == "valid decapsulation");
        Exception? failure = Record.Exception(() => AcvpKnownAnswerTestCases.Assert_MlKem_Decapsulation_Acvp(_backend, v.ParameterSet, v.TcId));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is Pkcs11Exception { ReturnValue: CKR.CKR_GENERAL_ERROR },
            $"An ML-KEM key imported from its CKA_VALUE alone no longer fails C_DecapsulateKey with CKR_GENERAL_ERROR ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmDecapsulatesWithAKeyImportedFromItsValue to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void DhPeerOutOfRange_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_DH_PKCS_DERIVE);
        var (rv, _) = Derive.DhDeriveTestCases.DeriveDhWithPeer(_backend, "p − 1");

        Assert.True(rv == CKR.CKR_GENERAL_ERROR,
            $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with the peer value p − 1 no longer answers CKR_GENERAL_ERROR (got {rv}): set " +
            "SoftHsmBackendFixture.SoftHsmRefusesAnOutOfRangeDhPeerAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData("C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX")]
    [InlineData("C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX / 8 + 1")]
    [InlineData("C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA) CK_ULONG_MAX")]
    [InlineData("C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA) CK_ULONG_MAX / 8 + 1")]
    public void HugeDerivedKeyLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"A derived CKA_VALUE_LEN near CK_ULONG_MAX no longer gets CKR_FUNCTION_FAILED ({row}: {failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmRefusesAHugeDerivedKeyLengthAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData("CKK_DES3")]
    [InlineData("CKK_DES")]
    public void UnwrapAsAnotherShape_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 16-byte AES key no longer unwraps as a DES or DES3 key ({row}: {failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmChecksAnUnwrappedKeysShape to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData("C_GenerateKey with a 4-byte CKA_TOKEN")]
    [InlineData("C_GenerateKeyPair with a 4-byte CKA_TOKEN in the public template")]
    [InlineData("C_GenerateKeyPair with a 4-byte CKA_TOKEN in the private template")]
    public void OverlongKeyGenBool_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Objects.ObjectConformanceTestCases.Assert_MalformedKeyGenAttribute_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 4-byte CKA_TOKEN no longer generates a key ({row}: {failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmRefusesAnOverlongKeyGenBool to true and delete this test.");
    }

    // === C_*Init with a NULL mechanism (BL-225) ===

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void NullMechanismInit_QuirkStillPresent()
    {
        if (!_backend.Library.LowLevelLibrary!.IsBoundThroughV3Interface)
            Assert.Skip("The module is bound through its v2.40 function list.");
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation(_backend, "Digest"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("C_DigestInit with a NULL mechanism", StringComparison.Ordinal),
            $"SoftHSM2 now ends a digest on a C_DigestInit with a NULL mechanism ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmEndsAnOperationOnANullMechanism to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void NestedTemplateSearch_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => Objects.ObjectConformanceTestCases.Assert_FindObjects_ByANestedTemplate_FindsTheKey(_backend, CKA.CKA_WRAP_TEMPLATE));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("does not find it", StringComparison.Ordinal),
            $"A search by a CKA_WRAP_TEMPLATE now finds the key that holds it ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmFindsAKeyByANestedTemplate to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void PinSetByAnotherProcess_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => Auth.TokenAdministrationTestCases.Assert_PinChangedByAnotherProcess_Holds(_backend, new Lifecycle.SharedTokenTestCases.Child(Environment: ((SoftHsmBackendFixture)_backend).ChildEnvironment)));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("the old one still logs in here", StringComparison.Ordinal),
            $"This process is now refused the user PIN another process changed ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmLogsInWithAPinAnotherProcessSet to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ObjectOfAnotherToken_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => TokenAdministrationTestCases.Assert_ObjectsOfOneToken_AreNotReachedFromAnother(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("reads the value of the scratch token's object", StringComparison.Ordinal),
            $"A session on one token no longer reads another token's object by handle ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmKeepsEachTokensObjectsApart to true and delete this test.");
    }
}
