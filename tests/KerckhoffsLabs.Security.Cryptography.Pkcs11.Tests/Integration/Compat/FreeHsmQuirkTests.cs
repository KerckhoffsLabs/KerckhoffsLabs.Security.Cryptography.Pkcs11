using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Sessions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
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
    public void SessionLimit_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SessionConformanceTestCases.Assert_AdvertisedSessionLimits_AreEnforced(_backend));
        Assert.True(failure is XunitException and not SkipException
                && failure.Message.Contains(nameof(CKR.CKR_HOST_MEMORY), StringComparison.Ordinal),
            $"C_OpenSession past the session table no longer answers CKR_HOST_MEMORY ({failure?.Message ?? "the case passes"}): set " +
            "FreeHsmBackendFixture.FreeHsmEnforcesItsAdvertisedSessionLimit to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void CloseAllSessions_QuirkStillPresent()
    {
        NativeCULong scratch = _backend.ScratchSlotId ?? throw SkipException.ForSkip("The fixture has no scratch slot.");
        CKR rv = _backend.Library.LowLevelLibrary!.C_CloseAllSessions(scratch);
        Assert.True(rv == CKR.CKR_SLOT_ID_INVALID,
            $"C_CloseAllSessions of slot {(ulong)scratch} now answers {rv}: check that it closes that slot's sessions alone, set " +
            "FreeHsmBackendFixture.FreeHsmClosesTheSessionsOfTheSlotGiven to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    [InlineData("C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA) CK_ULONG_MAX")]
    [InlineData("C_DeriveKey(CKM_CONCATENATE_BASE_AND_DATA) CK_ULONG_MAX / 8 + 1")]
    public void HugeConcatenatedKeyLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"FreeHSM now refuses a concatenated CKA_VALUE_LEN near CK_ULONG_MAX ({row}: {failure?.Message ?? "the case passes"}): set " +
            "FreeHsmBackendFixture.FreeHsmBoundsAConcatenatedKeyLength to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    [InlineData("CKK_DES")]
    public void UnwrapAsAnotherShape_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 16-byte AES key no longer unwraps as a DES key ({row}: {failure?.Message ?? "the case passes"}): set " +
            "FreeHsmBackendFixture.FreeHsmChecksAnUnwrappedKeysShape to true and delete this test.");
    }

    // === Unload with other threads alive (BL-224) ===

    // No tripwire: the crash kills the process, and a child that reproduces it does not die every time (an ubuntu-latest
    // runner exits cleanly where others crash), so it could pin nothing. FreeHsmUnloadLeavesOtherThreadsSafe and
    // KeepLoaded record it.

    // === C_*Init with a NULL mechanism (BL-225) ===

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void NullMechanismInit_QuirkStillPresent()
    {
        if (!_backend.Library.LowLevelLibrary!.IsBoundThroughV3Interface)
            Assert.Skip("The module is bound through its v2.40 function list.");
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation(_backend, "Digest"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("C_DigestInit with a NULL mechanism", StringComparison.Ordinal),
            $"FreeHSM now ends a digest on a C_DigestInit with a NULL mechanism ({failure?.Message ?? "the case passes"}): set " +
            "FreeHsmBackendFixture.FreeHsmEndsAnOperationOnANullMechanism to true and delete this test.");
    }

    // === C_SetAttributeValue with a value of the wrong width ===

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void WrongWidthValue_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() =>
            ObjectConformanceTestCases.Assert_MalformedAttribute_IsRefusedHarmlessly(_backend, "C_SetAttributeValue with a 4-byte CKA_SIGN"));
        Assert.True(failure is XunitException and not SkipException
                && failure.Message.Contains("returned CKR_ATTRIBUTE_TYPE_INVALID", StringComparison.Ordinal),
            $"C_SetAttributeValue of a 4-byte CKA_SIGN no longer answers CKR_ATTRIBUTE_TYPE_INVALID ({failure?.Message ?? "the case passes"}): set " +
            "FreeHsmBackendFixture.FreeHsmRefusesAWrongWidthValueAsInvalid to true and delete this test.");
    }
}
