using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Sessions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Encrypt;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per tpm2-pkcs11 departure from PKCS#11 a flag on <see cref="Tpm2Pkcs11BackendFixture"/> records: each
/// reproduces it directly and asserts that it is still there. When a tpm2-pkcs11 bump brings the fix, the matching
/// test fails, telling us to set the flag so the shared test cases assert the spec's answer again. The flags for what a
/// TPM can't do (an OAEP label without a final zero byte, a key over 128 bytes) or what tpm2-pkcs11 leaves out by design
/// (private-key import and unwrap, a readable AES key, objects only in a read/write user session, private data objects
/// with a value) have none. Where the shared test case shows the departure, the test runs it and asserts it still fails
/// on it. The empty-HMAC crash (Tpm2Pkcs11BackendFixture.Tpm2Pkcs11VerifiesTheHmacOfNothing) would take the test host
/// down, so its test runs it in a child process (<see cref="LifecycleProbe.Assert_Crashes(IPkcs11Backend, ProbeScenario, string, string?, IReadOnlyDictionary{string, string}?)"/>).
/// </summary>
[Collection("Tpm2Pkcs11")]
public sealed class Tpm2Pkcs11QuirkTests(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void OperationRefusedForWantOfAContextLogin_QuirkStillPresent()
    {
        CKR answer = TokenLoginTestCases.SignInitAfterARefusalForWantOfAContextLogin(_backend);
        Assert.True(answer == CKR.CKR_OPERATION_ACTIVE,
            $"C_SignInit after C_Sign refused for want of a context login answered {answer}, not CKR_OPERATION_ACTIVE: set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11EndsAnOperationRefusedForWantOfAContextLogin to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void ContextLoginKeptToTheKey_QuirkStillPresent()
    {
        CKR answer = TokenLoginTestCases.SignInASecondSessionAfterTheFirstsContextLogin(_backend);
        Assert.True(answer == CKR.CKR_OK,
            $"C_Sign in a second session with no context login of its own answered {answer}, not CKR_OK: set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11KeepsAContextLoginToItsSession to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void UnknownObjectHandle_QuirkStillPresent()
    {
        using Pkcs11Session session = _backend.OpenSession();
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var label = new ObjectAttribute(CKA.CKA_LABEL, $"kl-tpm2-unknown-handle-{Guid.NewGuid():N}");
        using var value = new ObjectAttribute(CKA.CKA_VALUE, new byte[] { 0x01 });
        ObjectHandle data = session.Core.CreateObject([cls, token, label, value]);
        session.Core.DestroyObject(data);

        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        CK_ATTRIBUTE[] template = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CLASS }];
        CKR answer = lowLevel.C_GetAttributeValue((NativeCULong)session.Core.SessionId, (NativeCULong)data.ObjectId, template);
        Assert.True(answer == CKR.CKR_KEY_HANDLE_INVALID,
            $"C_GetAttributeValue of a destroyed object's handle answered {answer}, not CKR_KEY_HANDLE_INVALID: set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11NamesAnObjectHandleInvalid to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void DestroyingAKeyAnOperationHolds_QuirkStillPresent()
    {
        using Pkcs11Session session = _backend.OpenSession();
        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        var sid = (NativeCULong)session.Core.SessionId;
        ObjectHandle key = TestKeys.CreateGenericSecretKey(session.Core, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        CKR answer;
        try
        {
            using (var scope = new MechanismParameterScope())
            {
                CK_MECHANISM mech = new Mechanism(CKM.CKM_SHA256_HMAC).Marshal(scope, out _);
                Assert.Equal(CKR.CKR_OK, lowLevel.C_SignInit(sid, in mech, (NativeCULong)key.ObjectId));
            }
            answer = lowLevel.C_DestroyObject(sid, (NativeCULong)key.ObjectId);
        }
        finally
        {
            lowLevel.C_SessionCancel(sid, (NativeCULong)CKF.CKF_SIGN);
            lowLevel.C_DestroyObject(sid, (NativeCULong)key.ObjectId);
        }
        Assert.True(answer == CKR.CKR_FUNCTION_FAILED,
            $"C_DestroyObject of a key a signature holds answered {answer}, not CKR_FUNCTION_FAILED: set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11DestroysAKeyAnOperationHolds to true and delete this test.");
    }

    // The AES-CBC half, which every TPM with AES-CBC shows.
    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void AesCbcWithoutAnIv_QuirkStillPresent()
    {
#pragma warning disable KLPKCS11009 // the TPM's AES-CBC, whose parameter is under test
        _backend.RequireMechanism(CKM.CKM_AES_CBC);
#pragma warning restore KLPKCS11009
        using Pkcs11Session session = _backend.OpenSession();
        LowLevelPkcs11Library lowLevel = _backend.Library.LowLevelLibrary!;
        var sid = (NativeCULong)session.Core.SessionId;
        ObjectHandle key = TestKeys.CreateAes256Key(session.Core, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        CKR answer;
        try
        {
            using var scope = new MechanismParameterScope();
#pragma warning disable KLPKCS11009 // the mechanism under test goes through the raw dispatch, past the policy
            CK_MECHANISM mech = new Mechanism(CKM.CKM_AES_CBC).Marshal(scope, out _);
#pragma warning restore KLPKCS11009
            answer = lowLevel.C_EncryptInit(sid, in mech, (NativeCULong)key.ObjectId);
        }
        finally
        {
            lowLevel.C_SessionCancel(sid, (NativeCULong)CKF.CKF_ENCRYPT);
            lowLevel.C_DestroyObject(sid, (NativeCULong)key.ObjectId);
        }
        Assert.True(answer == CKR.CKR_OK,
            $"C_EncryptInit(CKM_AES_CBC) with no IV answered {answer}, not CKR_OK: check the PSS half of " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11RequiresTheMechanismParameter on the TCG reference TPM, then set it to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void PinOutsideItsRange_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SessionConformanceTestCases.Assert_PinOutsideTheLengthRange_IsRefused(_backend));
        Assert.True(failure?.Message.Contains("C_SetPIN to a", StringComparison.Ordinal) == true,
            $"C_SetPIN to a PIN longer than ulMaxPinLen is now refused ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11RefusesAPinOutsideItsRange to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void UnmodifiableObject_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_UnmodifiableObject_RefusesChanges(_backend));
        Assert.True(failure is Xunit.Sdk.ThrowsAnyException,
            $"C_SetAttributeValue of a CKA_MODIFIABLE = FALSE object is now refused ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11KeepsUnmodifiableObjects to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void AesCtrPartialBlock_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            AesCtrParamsTestCases.Assert_Encrypt_MatchesTheBclCtr(_backend, 128, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", 37));
        Assert.True(failure is Exceptions.Pkcs11Exception { ReturnValue: CKR.CKR_DATA_LEN_RANGE },
            $"AES-CTR of 37 bytes is no longer refused with CKR_DATA_LEN_RANGE ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11StreamsAesCtrAndCfb to true and delete this test.");
    }

    // The first of the codes the flag lists.
    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void InitTokenWithASessionOpen_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SessionConformanceTestCases.Assert_InitToken_WithASessionOpen_IsSessionExists(_backend));
        Assert.True(failure?.Message.Contains("CKR_ARGUMENTS_BAD", StringComparison.Ordinal) == true,
            $"C_InitToken with a session open no longer answers CKR_ARGUMENTS_BAD ({failure?.Message ?? "the case passes"}): " +
            "check the other codes Tpm2Pkcs11BackendFixture.Tpm2Pkcs11AnswersTheSpecifiedErrorCodes lists, and split the flag or set it.");
    }

    // The first of the templates the flag lists.
    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void SecretKeyWithoutAKeyType_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            ObjectConformanceTestCases.Assert_IncompleteTemplate_IsTemplateIncomplete(_backend, "secret key without CKA_KEY_TYPE"));
        Assert.True(failure?.Message.Contains("got success", StringComparison.Ordinal) == true,
            $"A secret key template without CKA_KEY_TYPE is now refused ({failure?.Message ?? "the case passes"}): " +
            "check the other templates Tpm2Pkcs11BackendFixture.Tpm2Pkcs11ChecksKeyTemplates lists, and split the flag or set it.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void NestedTemplateReadBack_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => KekTemplateEnforcementTestCases.Assert_KekTemplates_ReadBackAsSet(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKA_SENSITIVE=00", StringComparison.Ordinal),
            $"A CKA_WRAP_TEMPLATE now reads back as set ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11ReadsANestedTemplateBack to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void KeyGenValueWidth_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            ObjectConformanceTestCases.Assert_MalformedKeyGenAttribute_IsRefused(_backend, "C_GenerateKey with a 4-byte CKA_TOKEN"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"C_GenerateKey with a 4-byte CKA_TOKEN is now refused ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11ChecksTheKeyGenValueWidth to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void CombinedEcdsaHashLongerThanTheCurve_QuirkStillPresent()
    {
        // wolfTPM's fwTPM truncates the digest itself, so only another TPM shows it.
        Assert.SkipWhen(Tpm2Pkcs11BackendFixture.TpmKind == SoftwareTpmKind.Fwtpm, "wolfTPM's fwTPM truncates the digest itself.");
        Exception? failure = Record.Exception(() =>
            ECDsaPkcs11TestCases.Assert_AdvertisedEcdsaHashMechanism_VerifiesUnderBcl(_backend, CKM.CKM_ECDSA_SHA512));
        Assert.True(failure is Exceptions.Pkcs11Exception { ReturnValue: CKR.CKR_GENERAL_ERROR },
            $"CKM_ECDSA_SHA512 on a P-256 key no longer fails with CKR_GENERAL_ERROR ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11TruncatesTheCombinedEcdsaHash to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void SigningWithADerivedKey_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            AlgorithmConformanceTestCases.Assert_Ecdh_X963Kdf_OnAGeneratedKey_MatchesTheBcl(_backend, CKD.CKD_SHA1_KDF));
        Assert.True(failure is Exceptions.Pkcs11Exception { ReturnValue: CKR.CKR_GENERAL_ERROR },
            $"C_SignInit with an ECDH-derived generic secret no longer fails with CKR_GENERAL_ERROR ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11SignsWithADerivedKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void HmacOfNothingVerify_QuirkStillPresent()
    {
        var ex = Record.Exception(() => LifecycleProbe.Assert_Crashes(_backend, ProbeScenario.HmacVerifyFinalOfNothing, "C_VerifyFinal"));

        Assert.True(ex is null,
            "C_VerifyFinal of the empty message's HMAC no longer kills the process: set " +
            $"Tpm2Pkcs11BackendFixture.Tpm2Pkcs11VerifiesTheHmacOfNothing to true and delete this test. ({ex?.Message})");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void ObjectMadeByAnotherProcess_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SharedTokenTestCases.Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("is not found here", StringComparison.Ordinal),
            $"A token object another process makes is now found here ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11SeesAnotherProcessesTokenObjects to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void NullOaepLabel_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => EncryptRsaOaepLabelTestCases.Assert_OaepNullLabelWithLength_IsRefused(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_HOST_MEMORY", StringComparison.Ordinal),
            $"tpm2-pkcs11 no longer answers a NULL OAEP label of 8 bytes with CKR_HOST_MEMORY ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11RefusesANullOaepLabelAsInvalid to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void PublicAlwaysAuthenticateCopy_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("made a public, always-authenticate copy", StringComparison.Ordinal),
            $"C_CopyObject no longer makes a public copy of an always-authenticate key ({failure?.Message ?? "the case passes"}): set " +
            "Tpm2Pkcs11BackendFixture.Tpm2Pkcs11RefusesAPublicAlwaysAuthenticateCopy to true and delete this test.");
    }
}
