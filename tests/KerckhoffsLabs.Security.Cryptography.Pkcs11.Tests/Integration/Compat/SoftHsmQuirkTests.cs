using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per SoftHSM bug a gate on <see cref="SoftHsmBackendFixture"/> works around: each reproduces the bug
/// directly and asserts that it is still there. When a SoftHSM bump brings the fix, the matching test fails,
/// telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("SoftHsm")]
public sealed class SoftHsmQuirkTests(SoftHsmBackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void DestroyedKeyRole_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, "C_DeriveKey base key"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as C_DeriveKey's base key now gets CKR_KEY_HANDLE_INVALID ({failure?.Message ?? "the case passes"}): set " +
            "SoftHsmBackendFixture.SoftHsmNamesADestroyedKeysRole to true and delete this test.");
    }
}
