using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per FreeHSM gap a gate on <see cref="FreeHsmBackendFixture"/> works around: each reproduces it directly and
/// asserts that it is still there. When a FreeHSM bump brings the fix, the matching test fails, telling us to remove the
/// gate so the shared test cases run again.
/// </summary>
[Collection("FreeHsm")]
public sealed class FreeHsmQuirkTests(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void CopyUsageRefusal_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_Loosening_AnswersAsRecorded(_backend, "CKA_DECRYPT to true", refused: true));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("was refused with CKR_ATTRIBUTE_TYPE_INVALID", StringComparison.Ordinal),
            $"C_CopyObject no longer refuses a widened usage with CKR_ATTRIBUTE_TYPE_INVALID ({failure?.Message ?? "the case passes"}): set " +
            "FreeHsmBackendFixture.FreeHsmRefusesAUsageChangeInACopyAsReadOnly to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    [InlineData("encapsulate with a parameter")]
    [InlineData("decapsulate with a parameter")]
    [InlineData("a ciphertext 1 byte short")]
    [InlineData("a ciphertext 1 byte long")]
    public void MlKemMalformedInput_QuirkStillPresent(string malformed)
    {
        Exception? failure = Record.Exception(() => EncapsulateKeyTestCases.Assert_MlKem_MalformedInput_IsRefused(_backend, malformed));
        Assert.True(failure is XunitException and not SkipException,
            $"FreeHSM now refuses ML-KEM input that is {malformed} as specified: set " +
            "FreeHsmBackendFixture.FreeHsmRefusesMalformedMlKemInput to true and delete this test.");
    }
}
