using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>Token administration over Craton HSM — thin wrapper over <see cref="TokenAdministrationTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class TokenAdministrationTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    private const string CrossProcessSkip =
        "The fixture keeps Craton HSM's tokens in this process's memory (persist_objects = false), so another process has tokens of its own: " +
        "since 0.11.6 Craton persists objects for a one-slot configuration only, and the fixture's has three.";

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void LogoutOfOneToken_LeavesTheOtherLoggedIn() =>
        TokenAdministrationTestCases.Assert_LogoutOfOneToken_LeavesTheOtherLoggedIn(_backend,
            destroysPrivateSessionObjects: CratonHsmBackendFixture.CratonHsmDestroysPrivateSessionObjectsOnLogout);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void ReinitializedToken_KeepsNothingFromBefore() =>
        TokenAdministrationTestCases.Assert_ReinitializedToken_KeepsNothingFromBefore(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void InitToken_WithAWrongSoPin_KeepsTheToken() =>
        TokenAdministrationTestCases.Assert_InitToken_WithAWrongSoPin_KeepsTheToken(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void ConcurrentSetPin_ThroughTheLibrary_OneWins() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_ThroughTheLibrary_OneWins(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void ConcurrentSetPin_AtTheModule_Linearizes() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_AtTheModule_Linearizes(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void FirstInitToken_TakesAnSoPinOfTheMinimumLength() => TokenAdministrationTestCases.Assert_FirstInitToken_TakesAnSoPinOfTheMinimumLength(_backend, _backend.FreshSlotId);

    // Craton HSM locks a PIN after ten wrong ones (max_failed_logins, whose default is 10 once a configuration file is
    // read, as the fixture's is; 5 without one).
    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.PinCountFlagsAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Craton HSM reports no CKF_*_PIN_COUNT_LOW or CKF_USER_PIN_FINAL_TRY")]
    public void WrongPins_RaiseTheRetryFlags_UntilTheLock() => TokenAdministrationTestCases.Assert_WrongPins_RaiseTheRetryFlags_UntilTheLock(_backend, tries: 10);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void LockedUserPin_IsUnlockedByTheSosInitPin() =>
        TokenAdministrationTestCases.Assert_LockedUserPin_IsUnlockedByTheSosInitPin(_backend, tries: 10);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void ObjectsOfOneToken_AreNotReachedFromAnother() =>
        TokenAdministrationTestCases.Assert_ObjectsOfOneToken_AreNotReachedFromAnother(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void WrongPinsOnOneToken_LeaveTheOtherAlone() =>
        TokenAdministrationTestCases.Assert_WrongPinsOnOneToken_LeaveTheOtherAlone(_backend, tries: 10);

    // On a private instance of the module whose token persists (the fixture's keeps it in memory): see
    // CratonHsmBackendFixture.CreateIsolatedModule. Craton HSM reports no CKF_USER_PIN_FINAL_TRY: see CratonHsmReportsThePinCountFlags.
    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void WrongPins_SurviveAModuleRestart() =>
        TokenAdministrationTestCases.Assert_WrongPins_SurviveAModuleRestart(_backend, tries: 5, isolate: _backend.CreateIsolatedModule,
            reportsCountFlags: CratonHsmBackendFixture.CratonHsmReportsThePinCountFlags);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void InitPin_OutsideTheLengthRange_IsPinLenRange() =>
        TokenAdministrationTestCases.Assert_InitPin_OutsideTheLengthRange_IsPinLenRange(_backend);

    [Fact(Skip = CrossProcessSkip)]
    public void PinChangedByAnotherProcess_Holds() => TokenAdministrationTestCases.Assert_PinChangedByAnotherProcess_Holds(_backend);

    [Fact(Skip = CrossProcessSkip)]
    public void WrongPinsInTwoProcesses_AreCountedTogether() => TokenAdministrationTestCases.Assert_WrongPinsInTwoProcesses_AreCountedTogether(_backend, tries: 10);
}
