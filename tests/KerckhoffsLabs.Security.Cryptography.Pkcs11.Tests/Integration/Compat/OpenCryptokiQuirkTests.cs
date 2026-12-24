using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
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

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void OverlongHmacVerify_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SignatureLengthTestCases.Assert_Mac_OfAnotherLength_IsRefusedByTheToken(_backend, "HMAC-SHA256"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("of a 33-byte MAC (the MAC is 32 bytes) returned CKR_OK", StringComparison.Ordinal),
            $"opencryptoki no longer verifies an HMAC with a byte appended ({failure?.Message ?? "the case passes"}): make " +
            "OpenCryptokiBackendFixture.OpenCryptokiRefusesAnOverlongHmacOnVerify true and delete this test.");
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
}
