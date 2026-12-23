using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Cross-session concurrency over SoftHSM2 — thin wrapper over <see cref="SessionParallelTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class SessionParallelTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ParallelSessions_GenerateFindAndDestroyOwnKeys() =>
        SessionParallelTestCases.Assert_ParallelSessions_GenerateFindAndDestroyOwnKeys(_backend);

    // SoftHSM2 before upstream #933 was not safe when one session's objects were freed while another read them
    // (https://github.com/softhsm/SoftHSMv2/issues/924): see SoftHsmBackendFixture.SessionCloseRaceAvailable.
    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SessionCloseRaceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 before upstream #933 crashes or answers CKR_ATTRIBUTE_VALUE_INVALID when a session's objects are freed while another session reads them")]
    public void ClosingSessionsWithLiveObjects_WhileOtherSessionsSearch_LeavesNoObjectsBehind() =>
        SessionParallelTestCases.Assert_ClosingSessionsWithLiveObjects_WhileOtherSessionsSearch_LeavesNoObjectsBehind(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public async Task Dispose_RacingInFlightCallsOnTheSameSession_NeverReachesAClosedSession() =>
        await SessionParallelTestCases.Assert_Dispose_RacingInFlightCallsOnTheSameSession_NeverReachesAClosedSession(_backend);
}
