using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>
/// The child-process probe's own checks, over pkcs11-mock, which the child loads but does not use: a native read past a
/// guarded buffer kills the child, <see cref="LifecycleProbe.Assert_Crashes(ProbeOutcome, string)"/> takes that for the
/// crash and <see cref="LifecycleProbe.Assert_Completes(ProbeOutcome)"/> fails naming the step; a read within it
/// completes, and the crash tripwire then fails. Were any of these not so, a crash tripwire would pass over a fixed
/// crash, or a crash would pass for a completed probe.
/// </summary>
[Collection("Mock")]
public sealed class LifecycleProbeTests_Pkcs11Mock(MockBackendFixture backend)
{
    private readonly MockBackendFixture _backend = backend;

    [Fact]
    public void NativeReadPastAGuardPage_IsACrashInItsStep()
    {
        ProbeOutcome outcome = LifecycleProbe.Run(_backend, ProbeScenario.NativeReadPastAGuardPage, moduleParameters: null);

        Assert.NotNull(outcome.Fault);
        LifecycleProbe.Assert_Crashes(outcome, "memcmp of 17 bytes from a 16-byte guarded buffer");
        var completes = Assert.ThrowsAny<XunitException>(() => LifecycleProbe.Assert_Completes(outcome));
        Assert.Contains($"died on {outcome.Fault}", completes.Message, StringComparison.Ordinal);
        Assert.Contains("in memcmp of 17 bytes from a 16-byte guarded buffer", completes.Message, StringComparison.Ordinal);
        // The tripwire fails on a crash elsewhere than the one it expects.
        Assert.ThrowsAny<XunitException>(() => LifecycleProbe.Assert_Crashes(outcome, "C_Verify"));
    }

    [Fact]
    public void NativeReadWithinAGuardedBuffer_Completes()
    {
        ProbeOutcome outcome = LifecycleProbe.Run(_backend, ProbeScenario.NativeReadWithinAGuardedBuffer, moduleParameters: null);

        LifecycleProbe.Assert_Completes(outcome);
        Assert.Null(outcome.Fault);
        Assert.Null(outcome.LastStep);
        Assert.Equal(["read 16 bytes"], outcome.Report);
        // The tripwire of a crash that no longer happens fails.
        var crashes = Assert.ThrowsAny<XunitException>(() => LifecycleProbe.Assert_Crashes(outcome, "memcmp"));
        Assert.Contains("exited with code 0", crashes.Message, StringComparison.Ordinal);
    }
}
