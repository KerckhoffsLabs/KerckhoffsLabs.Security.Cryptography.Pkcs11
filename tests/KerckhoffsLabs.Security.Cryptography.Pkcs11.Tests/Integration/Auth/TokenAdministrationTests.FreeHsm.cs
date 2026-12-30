using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>Token administration over FreeHSM — thin wrapper over <see cref="TokenAdministrationTestCases"/>.</summary>
[Collection("FreeHsm")]
public sealed class TokenAdministrationTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void LogoutOfOneToken_LeavesTheOtherLoggedIn() =>
        TokenAdministrationTestCases.Assert_LogoutOfOneToken_LeavesTheOtherLoggedIn(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ReinitializedToken_KeepsNothingFromBefore() =>
        TokenAdministrationTestCases.Assert_ReinitializedToken_KeepsNothingFromBefore(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ConcurrentSetPin_ThroughTheLibrary_OneWins() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_ThroughTheLibrary_OneWins(_backend);

    // FreeHSM installs the new PIN over the old one it verified from 2.9.0 (afchine1337/freehsm#46); in 2.8.0
    // concurrent calls from the same old PIN could all answer CKR_OK.
    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ConcurrentSetPin_AtTheModule_Linearizes() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_AtTheModule_Linearizes(_backend);

    // FreeHSM takes a 4-byte SO PIN at a slot's first C_InitToken from 2.10.0; it asked for 8 before
    // (CKR_PIN_INCORRECT).
    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void FirstInitToken_TakesAnSoPinOfTheMinimumLength() =>
        TokenAdministrationTestCases.Assert_FirstInitToken_TakesAnSoPinOfTheMinimumLength(_backend, _backend.FreshSlotId);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void InitToken_WithAWrongSoPin_KeepsTheToken() => TokenAdministrationTestCases.Assert_InitToken_WithAWrongSoPin_KeepsTheToken(_backend);

    // FreeHSM reports CKF_*_PIN_COUNT_LOW and CKF_*_PIN_FINAL_TRY from 2.11.0; before, only the *_LOCKED flags. Five
    // wrong PINs in a row lock a PIN.
    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void WrongPins_RaiseTheRetryFlags_UntilTheLock() => TokenAdministrationTestCases.Assert_WrongPins_RaiseTheRetryFlags_UntilTheLock(_backend, tries: 5);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void LockedUserPin_IsUnlockedByTheSosInitPin() =>
        TokenAdministrationTestCases.Assert_LockedUserPin_IsUnlockedByTheSosInitPin(_backend, tries: 5);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ObjectsOfOneToken_AreNotReachedFromAnother() =>
        TokenAdministrationTestCases.Assert_ObjectsOfOneToken_AreNotReachedFromAnother(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void WrongPinsOnOneToken_LeaveTheOtherAlone() =>
        TokenAdministrationTestCases.Assert_WrongPinsOnOneToken_LeaveTheOtherAlone(_backend, tries: 5);

    // On a private instance of the module with a token directory of its own: see FreeHsmBackendFixture.CreateIsolatedModule.
    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void WrongPins_SurviveAModuleRestart() =>
        TokenAdministrationTestCases.Assert_WrongPins_SurviveAModuleRestart(_backend, tries: 5, isolate: _backend.CreateIsolatedModule);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void InitPin_OutsideTheLengthRange_IsPinLenRange() =>
        TokenAdministrationTestCases.Assert_InitPin_OutsideTheLengthRange_IsPinLenRange(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void PinChangedByAnotherProcess_Holds() => TokenAdministrationTestCases.Assert_PinChangedByAnotherProcess_Holds(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void WrongPinsInTwoProcesses_AreCountedTogether() => TokenAdministrationTestCases.Assert_WrongPinsInTwoProcesses_AreCountedTogether(_backend, tries: 5);
}
