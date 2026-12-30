using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;

/// <summary>Token administration over SoftHSM2 — thin wrapper over <see cref="TokenAdministrationTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class TokenAdministrationTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void LogoutOfOneToken_LeavesTheOtherLoggedIn() =>
        TokenAdministrationTestCases.Assert_LogoutOfOneToken_LeavesTheOtherLoggedIn(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ReinitializedToken_KeepsNothingFromBefore() =>
        TokenAdministrationTestCases.Assert_ReinitializedToken_KeepsNothingFromBefore(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ConcurrentSetPin_ThroughTheLibrary_OneWins() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_ThroughTheLibrary_OneWins(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ConcurrentSetPin_AtTheModule_Linearizes() =>
        TokenAdministrationTestCases.Assert_ConcurrentSetPin_AtTheModule_Linearizes(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void InitToken_WithAWrongSoPin_KeepsTheToken() => TokenAdministrationTestCases.Assert_InitToken_WithAWrongSoPin_KeepsTheToken(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void FirstInitToken_TakesAnSoPinOfTheMinimumLength() => TokenAdministrationTestCases.Assert_FirstInitToken_TakesAnSoPinOfTheMinimumLength(_backend, _backend.FreshSlotId);

    // SoftHSM2 raises CKF_*_PIN_COUNT_LOW on a wrong PIN and clears it on the right one, and locks no PIN.
    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void WrongPins_RaiseTheRetryFlags_UntilTheLock() => TokenAdministrationTestCases.Assert_WrongPins_RaiseTheRetryFlags_UntilTheLock(_backend, tries: null);

    // The token locks no PIN, so the lockout cases skip.
    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void LockedUserPin_IsUnlockedByTheSosInitPin() =>
        TokenAdministrationTestCases.Assert_LockedUserPin_IsUnlockedByTheSosInitPin(_backend, tries: null);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.TokenObjectScopeAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 lets a session read another token's objects by handle")]
    public void ObjectsOfOneToken_AreNotReachedFromAnother() =>
        TokenAdministrationTestCases.Assert_ObjectsOfOneToken_AreNotReachedFromAnother(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void WrongPinsOnOneToken_LeaveTheOtherAlone() =>
        TokenAdministrationTestCases.Assert_WrongPinsOnOneToken_LeaveTheOtherAlone(_backend, tries: null);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void WrongPins_SurviveAModuleRestart() =>
        TokenAdministrationTestCases.Assert_WrongPins_SurviveAModuleRestart(_backend, tries: null, isolate: null);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void InitPin_OutsideTheLengthRange_IsPinLenRange() =>
        TokenAdministrationTestCases.Assert_InitPin_OutsideTheLengthRange_IsPinLenRange(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.PinSetByAnotherProcessAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 keeps the PIN it read when it loaded the token")]
    public void PinChangedByAnotherProcess_Holds() => TokenAdministrationTestCases.Assert_PinChangedByAnotherProcess_Holds(_backend, new SharedTokenTestCases.Child(Environment: _backend.ChildEnvironment));

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void WrongPinsInTwoProcesses_AreCountedTogether() => TokenAdministrationTestCases.Assert_WrongPinsInTwoProcesses_AreCountedTogether(_backend, tries: null, new SharedTokenTestCases.Child(Environment: _backend.ChildEnvironment));
}
