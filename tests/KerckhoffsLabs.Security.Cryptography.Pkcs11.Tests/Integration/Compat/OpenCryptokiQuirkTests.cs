using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per opencryptoki gap a gate on <see cref="OpenCryptokiBackendFixture"/> works around: each reproduces it
/// directly and asserts that it is still there. When an opencryptoki bump brings the fix, the matching test fails,
/// telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("OpenCryptoki")]
public sealed class OpenCryptokiQuirkTests(OpenCryptokiBackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void AesKeyGeneratedAsRsa_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_InconsistentTemplate_IsTemplateInconsistent(_backend, "AES key generated as CKK_RSA"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("got success", StringComparison.Ordinal),
            "opencryptoki no longer generates an AES key whose template asks for CKK_RSA: set " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAnAesKeyGeneratedAsRsa to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void CheckValue_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CheckValue_IdentifiesTheValue(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("The AES key's CKA_CHECK_VALUE is ;", StringComparison.Ordinal),
            $"opencryptoki no longer gives an AES key an empty CKA_CHECK_VALUE ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiComputesTheCheckValue to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("encrypt; empty")]
    [InlineData("sign; empty")]
    [InlineData("wrapping key; empty")]
    [InlineData("unwrapping key; empty")]
    public void EmptyAllowedMechanisms_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => KeyCapabilityEnforcementTestCases.Assert_AllowedMechanisms_AreEnforced(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was done", StringComparison.Ordinal),
            $"opencryptoki now refuses the {row} key ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiEnforcesAnEmptyAllowedMechanisms to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void CombinedEcdsaAllowedMechanism_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ECDsaPkcs11TestCases.Assert_EveryDataOverload_InBothFormats_SignsOnTokenAndInteroperatesWithBcl(_backend));
        Assert.True(failure is Pkcs11Exception { ReturnValue: CKR.CKR_MECHANISM_INVALID },
            $"opencryptoki now signs with CKM_ECDSA_SHA256 for a key whose CKA_ALLOWED_MECHANISMS names only it ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiSignsWithTheCombinedEcdsaMechanismItsKeyAllows to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void UnwrapDuplicate_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => KekTemplateEnforcementTestCases.Assert_Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(_backend, "the template's first"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("is not CKA_SENSITIVE", StringComparison.Ordinal),
            $"opencryptoki now keeps the KEK's CKA_UNWRAP_TEMPLATE against a later duplicate ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiKeepsTheUnwrapTemplateAgainstADuplicate to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("C_EncapsulateKey public key")]
    [InlineData("C_DecapsulateKey private key")]
    public void DestroyedKeyRole_QuirkStillPresent(string role)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, role));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as the {role} now gets the spec's code ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiNamesADestroyedKeysRole to true and delete this test.");
    }

    // Each probe, alone in a child process: a 31-byte MAC that ends at a guard page kills the child in its own call.
    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("C_Verify/CKM_SHA256_HMAC/short")]
    [InlineData("C_VerifyFinal/CKM_SHA256_HMAC/short")]
    public void ShortHmacReadPastItsEnd_QuirkStillPresent(string probe)
    {
        Exception? failure = Record.Exception(() => GuardedInputTestCases.Assert_GuardedInput_Crashes(_backend, GuardedInputFamily.SignAndVerify, probe));
        Assert.True(failure is null,
            $"opencryptoki no longer reads past a short HMAC in {probe} ({failure?.Message}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiReadsAShortHmacWithinItsLength to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void HmacOfAnotherLengthVerify_QuirkStillPresent()
    {
        // The case's first row, half the MAC over the MAC's own buffer, is read to its 32 bytes and verifies.
        Exception? failure = Record.Exception(() => SignatureLengthTestCases.Assert_Mac_OfAnotherLength_IsRefusedByTheToken(_backend, "HMAC-SHA256"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("of a 16-byte MAC (the MAC is 32 bytes) returned CKR_OK", StringComparison.Ordinal),
            $"opencryptoki no longer verifies an HMAC of another length by reading the MAC's 32 bytes ({failure?.Message ?? "the case passes"}): make " +
            "OpenCryptokiBackendFixture.OpenCryptokiChecksAnHmacLengthOnVerify true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void EdwardsPointOffTheCurve_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_MalformedEcPublicKey_IsRefused(_backend, "Ed25519: off the curve"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An Ed25519 public key whose point is off the curve is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiChecksAnImportedEdwardsPointIsOnTheCurve to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void PqcKeyOfTheWrongLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, "ML-KEM-768", "a public key 1 byte short"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An ML-KEM-768 public key one byte short is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiChecksTheLengthOfAPqcKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void PqcBadSeed_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, "ML-DSA-65", "a seed 1 byte short"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An ML-DSA-65 private key from a 31-byte seed is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiChecksTheSeedOfAnImportedPqcKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void DhPeerOutOfRange_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_DH_PKCS_DERIVE);
        var (rv, _) = Derive.DhDeriveTestCases.DeriveDhWithPeer(_backend, "p − 1");

        Assert.True(rv == CKR.CKR_FUNCTION_FAILED,
            $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with the peer value p − 1 no longer answers CKR_FUNCTION_FAILED (got {rv}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAnOutOfRangeDhPeerAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("CKM_AES_MAC_GENERAL")]
    [InlineData("CKM_DES3_MAC_GENERAL")]
    [InlineData("CKM_SHA256_HMAC_GENERAL")]
    public void MissingMacGeneralParameter_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_ParameterRequiredMechanism_WithNoParameter_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"A general-length MAC with no parameter no longer gets CKR_FUNCTION_FAILED ({row}: {failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAMissingMacGeneralParameterAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX")]
    [InlineData("C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX / 8 + 1")]
    public void HugeEcdhKeyLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_ARGUMENTS_BAD", StringComparison.Ordinal),
            $"An ECDH CKA_VALUE_LEN near CK_ULONG_MAX no longer gets CKR_ARGUMENTS_BAD ({row}: {failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAHugeEcdhKeyLengthAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("AES-CMAC sign with an RSA private key")]
    public void CmacWithAnRsaKey_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_KeyOfAnotherFamily_IsKeyTypeInconsistent(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"C_SignInit(CKM_AES_CMAC) with an RSA key no longer succeeds ({row}: {failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiChecksACmacKeysType to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("CKK_DES")]
    // Not the "CKK_AES with CKA_VALUE_LEN 32" row: aes_unwrap copies CKA_VALUE_LEN bytes out of the 16 it unwrapped,
    // a heap over-read the AddressSanitizer leg reports (usr/lib/common/key.c, aes_unwrap).
    public void UnwrapAsAnotherShape_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 16-byte AES key no longer unwraps as a DES key or a 32-byte AES key ({row}: {failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiChecksAnUnwrappedKeysShape to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void CbcPadUpdateInOneBuffer_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationContractTestCases.Assert_Update_InOneBuffer_MatchesBcl(_backend, CKM.CKM_AES_CBC_PAD));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("in one buffer per part differ", StringComparison.Ordinal),
            $"A CKM_AES_CBC_PAD C_EncryptUpdate into its own input buffer no longer writes a wrong ciphertext ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiEncryptsACbcPadPartInPlace to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData("a ciphertext 1 byte short")]
    [InlineData("a ciphertext 1 byte long")]
    public void MlKemCiphertextLength_QuirkStillPresent(string malformed)
    {
        Exception? failure = Record.Exception(() => EncapsulateKeyTestCases.Assert_MlKem_MalformedInput_IsRefused(_backend, malformed));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_FUNCTION_FAILED", StringComparison.Ordinal),
            $"opencryptoki no longer answers {malformed} with CKR_FUNCTION_FAILED ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAWrongLengthMlKemCiphertextAsLenRange to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [InlineData(32, "a1a2a3a4a5a6a7a8a9aaabacad0000fe", 80)]
    [InlineData(64, "b1b2b3b4b5b6b7b8000000ffffffffff", 48)]
    public void NarrowCtrCounter_QuirkStillPresent(int counterBits, string blockHex, int length)
    {
        Exception? failure = Record.Exception(() => AesCtrParamsTestCases.Assert_Encrypt_MatchesTheBclCtr(_backend, counterBits, blockHex, length));
        Assert.True(failure is XunitException and not SkipException,
            $"opencryptoki now runs a {counterBits}-bit AES-CTR counter from the whole block ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiKeepsTheNonceOfANarrowCounter to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void PublicAlwaysAuthenticateCopy_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("made a public, always-authenticate copy", StringComparison.Ordinal),
            $"C_CopyObject no longer makes a public copy of an always-authenticate key ({failure?.Message ?? "the case passes"}): set " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAPublicAlwaysAuthenticateCopy to true and delete this test.");
    }
}
