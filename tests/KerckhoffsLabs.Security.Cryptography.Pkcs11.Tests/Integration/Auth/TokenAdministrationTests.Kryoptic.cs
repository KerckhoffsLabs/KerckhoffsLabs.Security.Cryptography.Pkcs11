using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>Token administration over Kryoptic — thin wrapper over <see cref="TokenAdministrationTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class TokenAdministrationTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void LogoutOfOneToken_LeavesTheOtherLoggedIn() =>
        TokenAdministrationTestCases.Assert_LogoutOfOneToken_LeavesTheOtherLoggedIn(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void ReinitializedToken_KeepsNothingFromBefore() =>
        TokenAdministrationTestCases.Assert_ReinitializedToken_KeepsNothingFromBefore(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void ConcurrentSetPin_ThroughTheLibrary_OneWins() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_ThroughTheLibrary_OneWins(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void ConcurrentSetPin_AtTheModule_Linearizes() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_AtTheModule_Linearizes(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void InitToken_WithAWrongSoPin_KeepsTheToken() => TokenAdministrationTestCases.Assert_InitToken_WithAWrongSoPin_KeepsTheToken(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.PinLengthRangeAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Kryoptic sets a PIN shorter than its own minimum")]
    public void FirstInitToken_TakesAnSoPinOfTheMinimumLength() => TokenAdministrationTestCases.Assert_FirstInitToken_TakesAnSoPinOfTheMinimumLength(_backend, _backend.FreshSlotId);

    // Kryoptic locks a PIN after ten wrong ones (MAX_LOGIN_ATTEMPTS).
    [Fact(SkipUnless = nameof(KryopticBackendFixture.PinCountFlagsAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Kryoptic sets CKF_*_PIN_COUNT_LOW only with two or three tries left")]
    public void WrongPins_RaiseTheRetryFlags_UntilTheLock() => TokenAdministrationTestCases.Assert_WrongPins_RaiseTheRetryFlags_UntilTheLock(_backend, tries: 10);

    // See KryopticBackendFixture.KryopticClearsTheLockFlagOnInitPin.
    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void LockedUserPin_IsUnlockedByTheSosInitPin() =>
        TokenAdministrationTestCases.Assert_LockedUserPin_IsUnlockedByTheSosInitPin(_backend, tries: 10,
            initPinClearsTheLockFlag: KryopticBackendFixture.KryopticClearsTheLockFlagOnInitPin);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void ObjectsOfOneToken_AreNotReachedFromAnother() =>
        TokenAdministrationTestCases.Assert_ObjectsOfOneToken_AreNotReachedFromAnother(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void WrongPinsOnOneToken_LeaveTheOtherAlone() =>
        TokenAdministrationTestCases.Assert_WrongPinsOnOneToken_LeaveTheOtherAlone(_backend, tries: 10);

    // On a private instance of the module with a token store of its own: see KryopticBackendFixture.CreateIsolatedModule,
    // and KryopticClearsTheLockFlagOnInitPin.
    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void WrongPins_SurviveAModuleRestart() =>
        TokenAdministrationTestCases.Assert_WrongPins_SurviveAModuleRestart(_backend, tries: 10, isolate: _backend.CreateIsolatedModule,
            initPinClearsTheLockFlag: KryopticBackendFixture.KryopticClearsTheLockFlagOnInitPin);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.PinLengthRangeAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Kryoptic sets a PIN shorter than its own minimum")]
    public void InitPin_OutsideTheLengthRange_IsPinLenRange() =>
        TokenAdministrationTestCases.Assert_InitPin_OutsideTheLengthRange_IsPinLenRange(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void PinChangedByAnotherProcess_Holds() => TokenAdministrationTestCases.Assert_PinChangedByAnotherProcess_Holds(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void WrongPinsInTwoProcesses_AreCountedTogether() => TokenAdministrationTestCases.Assert_WrongPinsInTwoProcesses_AreCountedTogether(_backend, tries: 10);
}
