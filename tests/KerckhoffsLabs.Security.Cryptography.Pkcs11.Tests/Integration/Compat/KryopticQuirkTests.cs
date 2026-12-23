using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per Kryoptic bug a gate on <see cref="KryopticBackendFixture"/> works around: each reproduces the bug
/// directly and asserts that it is still there. When a Kryoptic bump brings the fix, the matching test fails,
/// telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("Kryoptic")]
public sealed class KryopticQuirkTests(KryopticBackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void PrivateSecondKey_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused(_backend, "EC"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("holds the private key's bytes", StringComparison.Ordinal),
            $"Kryoptic no longer puts an EC private key into CKM_CONCATENATE_BASE_AND_KEY's result ({failure?.Message ?? "the case passes"}): make " +
            "KryopticBackendFixture.KryopticRefusesAPrivateSecondKey true and delete this test.");
    }

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void SecondKeyWithDeriveFalse_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, "CONCATENATE_BASE_AND_KEY, second key"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("made a key", StringComparison.Ordinal),
            $"Kryoptic no longer concatenates a second key whose CKA_DERIVE is FALSE ({failure?.Message ?? "the case passes"}): make " +
            "KryopticBackendFixture.KryopticChecksTheSecondKeysDerive true and delete this test.");
    }
}
