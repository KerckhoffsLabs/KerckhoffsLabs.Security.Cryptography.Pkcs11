using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per Kryoptic bug a gate on <see cref="KryopticBackendFixture"/> works around: each reproduces the bug
/// directly and asserts that it is still there. When a Kryoptic bump brings the fix, the matching test fails,
/// telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("Kryoptic")]
public sealed class KryopticQuirkTests(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void PrivateSecondKey_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused(_backend, "EC"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("holds the private key's bytes", StringComparison.Ordinal),
            $"Kryoptic no longer puts an EC private key into CKM_CONCATENATE_BASE_AND_KEY's result ({failure?.Message ?? "the case passes"}): make " +
            "KryopticBackendFixture.KryopticRefusesAPrivateSecondKey true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void SecondKeyWithDeriveFalse_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, "CONCATENATE_BASE_AND_KEY, second key"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("made a key", StringComparison.Ordinal),
            $"Kryoptic no longer concatenates a second key whose CKA_DERIVE is FALSE ({failure?.Message ?? "the case passes"}): make " +
            "KryopticBackendFixture.KryopticChecksTheSecondKeysDerive true and delete this test.");
    }

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [InlineData("C_WrapKey wrapping key")]
    [InlineData("C_WrapKey wrapped key")]
    [InlineData("C_UnwrapKey unwrapping key")]
    [InlineData("C_DeriveKey base key")]
    [InlineData("C_EncapsulateKey public key")]
    [InlineData("C_DecapsulateKey private key")]
    public void DestroyedKeyRole_QuirkStillPresent(string role)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, role));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as the {role} now gets the spec's code ({failure?.Message ?? "the case passes"}): set " +
            "KryopticBackendFixture.KryopticNamesADestroyedKeysRole to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void CbcPadEncryptShortBufferLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationContractTestCases.Assert_SingleCall_BufferTooSmall_ReportsAUsableLength(_backend, "AES-CBC-PAD encrypt"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_BUFFER_TOO_SMALL reported 48 bytes for a 64-byte result", StringComparison.Ordinal),
            $"Kryoptic no longer reports 48 bytes for a 64-byte CBC-PAD C_Encrypt into a 1-byte buffer ({failure?.Message ?? "the case passes"}): make " +
            "KryopticBackendFixture.KryopticReportsTheCbcPadCiphertextLengthOnAShortBuffer true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void LockFlagAfterInitPin_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            TokenAdministrationTestCases.Assert_LockedUserPin_IsUnlockedByTheSosInitPin(_backend, tries: 10, initPinClearsTheLockFlag: true));
        Assert.True(failure is XunitException and not SkipException
                && failure.Message.Contains("CKF_USER_PIN_LOCKED is still set after the SO's C_InitPIN", StringComparison.Ordinal),
            $"The SO's C_InitPIN now clears CKF_USER_PIN_LOCKED ({failure?.Message ?? "the case passes"}): set " +
            "KryopticBackendFixture.KryopticClearsTheLockFlagOnInitPin to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void HmacAsTheHkdfPrf_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_HKDF_DERIVE);
        var (rv, valueLen) = Derive.HkdfTestCases.DeriveHkdfWithFault(_backend, "prfHashMechanism CKM_SHA256_HMAC");

        Assert.True(rv == CKR.CKR_OK && valueLen == 42,
            $"C_DeriveKey(CKM_HKDF_DERIVE) with prfHashMechanism CKM_SHA256_HMAC no longer makes a key (got {rv}): set " +
            "KryopticBackendFixture.KryopticRefusesAnHmacAsTheHkdfPrf to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void DhPeerOutOfRange_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_DH_PKCS_DERIVE);
        var (rv, _) = Derive.DhDeriveTestCases.DeriveDhWithPeer(_backend, "p − 1");

        Assert.True(rv == CKR.CKR_KEY_INDIGESTIBLE,
            $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with the peer value p − 1 no longer answers CKR_KEY_INDIGESTIBLE (got {rv}): set " +
            "KryopticBackendFixture.KryopticRefusesAnOutOfRangeDhPeerAsInvalid to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void FfdhSecretWithALeadingZero_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_DH_PKCS_DERIVE);
        var (rv, _) = Derive.DhDeriveTestCases.DeriveDhWithALeadingZeroSecret(_backend);

        Assert.True(rv == CKR.CKR_ATTRIBUTE_VALUE_INVALID,
            $"C_DeriveKey(CKM_DH_PKCS_DERIVE) of a secret that leads with a zero byte no longer answers CKR_ATTRIBUTE_VALUE_INVALID (got {rv}): set " +
            "KryopticBackendFixture.KryopticKeepsTheLeadingZeroOfAnFfdhSecret to true and delete this test.");
    }

    // === Nested template read-back ===

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void ZeroFilledNestedMembers_QuirkStillPresent()
    {
        CKR rv = KekTemplateEnforcementTestCases.ReadMembersOfAZeroFilledArray(_backend);
        Assert.True(rv == CKR.CKR_TEMPLATE_INCONSISTENT,
            $"Kryoptic now answers a nested template's member call whose member types are zero ({rv}): set " +
            "KryopticBackendFixture.KryopticIgnoresANestedMembersTypeOnInput to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void CbcPadUpdateInOneBuffer_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationContractTestCases.Assert_Update_InOneBuffer_MatchesBcl(_backend, CKM.CKM_AES_CBC_PAD));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("in one buffer per part differ", StringComparison.Ordinal),
            $"A CKM_AES_CBC_PAD C_EncryptUpdate into its own input buffer no longer writes a wrong ciphertext ({failure?.Message ?? "the case passes"}): set " +
            "KryopticBackendFixture.KryopticEncryptsACbcPadPartInPlace to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void UnextractableCopy_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => WrapUnwrapKeyTestCases.Assert_WrapKey_RefusesEveryUnextractableKey(_backend, CKM.CKM_AES_KEY_WRAP, "CopyObject"));
        Assert.True(failure is Pkcs11Exception { ReturnValue: CKR.CKR_ATTRIBUTE_READ_ONLY },
            $"Kryoptic now copies a key with CKA_EXTRACTABLE = FALSE in the template ({failure?.Message ?? "the case passes"}): set " +
            "KryopticBackendFixture.KryopticMakesAnUnextractableCopy to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void PublicAlwaysAuthenticateCopy_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("made a public, always-authenticate copy", StringComparison.Ordinal),
            $"C_CopyObject no longer makes a public copy of an always-authenticate key ({failure?.Message ?? "the case passes"}): set " +
            "KryopticBackendFixture.KryopticRefusesAPublicAlwaysAuthenticateCopy to true and delete this test.");
    }
}
