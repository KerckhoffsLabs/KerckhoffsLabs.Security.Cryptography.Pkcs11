using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>Token administration over BouncyHsm — thin wrapper over <see cref="TokenAdministrationTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class TokenAdministrationTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void LogoutOfOneToken_LeavesTheOtherLoggedIn() =>
        TokenAdministrationTestCases.Assert_LogoutOfOneToken_LeavesTheOtherLoggedIn(_backend,
            destroysPrivateSessionObjects: BouncyHsmBackendFixture.BouncyHsmDestroysPrivateSessionObjectsOnLogout);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void ReinitializedToken_KeepsNothingFromBefore() =>
        TokenAdministrationTestCases.Assert_ReinitializedToken_KeepsNothingFromBefore(_backend,
            initTokenDisablesTheUser: BouncyHsmBackendFixture.BouncyHsmDisablesTheUserOnInitToken);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void ConcurrentSetPin_ThroughTheLibrary_OneWins() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_ThroughTheLibrary_OneWins(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.AtomicSetPinAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.AtomicSetPinAvailable))]
    public void ConcurrentSetPin_AtTheModule_Linearizes() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_AtTheModule_Linearizes(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void InitToken_WithAWrongSoPin_KeepsTheToken() => TokenAdministrationTestCases.Assert_InitToken_WithAWrongSoPin_KeepsTheToken(_backend);

    // BouncyHsm locks no PIN, however many wrong ones it is given.
    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.PinCountLowAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "BouncyHsm raises no CKF_*_PIN_COUNT_LOW after a wrong PIN")]
    public void WrongPins_RaiseTheRetryFlags_UntilTheLock() => TokenAdministrationTestCases.Assert_WrongPins_RaiseTheRetryFlags_UntilTheLock(_backend, tries: null);

    // The token locks no PIN, so the lockout cases skip.
    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void LockedUserPin_IsUnlockedByTheSosInitPin() =>
        TokenAdministrationTestCases.Assert_LockedUserPin_IsUnlockedByTheSosInitPin(_backend, tries: null);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void ObjectsOfOneToken_AreNotReachedFromAnother() =>
        TokenAdministrationTestCases.Assert_ObjectsOfOneToken_AreNotReachedFromAnother(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void WrongPinsOnOneToken_LeaveTheOtherAlone() =>
        TokenAdministrationTestCases.Assert_WrongPinsOnOneToken_LeaveTheOtherAlone(_backend, tries: null);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void WrongPins_SurviveAModuleRestart() =>
        TokenAdministrationTestCases.Assert_WrongPins_SurviveAModuleRestart(_backend, tries: null, isolate: null);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.InitPinLengthCheckAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "BouncyHsm's C_InitPIN takes a PIN of any length")]
    public void InitPin_OutsideTheLengthRange_IsPinLenRange() =>
        TokenAdministrationTestCases.Assert_InitPin_OutsideTheLengthRange_IsPinLenRange(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void PinChangedByAnotherProcess_Holds() => TokenAdministrationTestCases.Assert_PinChangedByAnotherProcess_Holds(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void WrongPinsInTwoProcesses_AreCountedTogether() => TokenAdministrationTestCases.Assert_WrongPinsInTwoProcesses_AreCountedTogether(_backend, tries: null);
}
