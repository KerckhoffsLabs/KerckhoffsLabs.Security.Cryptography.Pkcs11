using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>Key handles across sessions and tokens over Craton HSM — thin wrapper over <see cref="KeyHandleBindingTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class KeyHandleBindingTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void WrapOfAKeyOnAnotherToken_IsRefused() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyOnAnotherToken_IsRefused(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void WrapOfAKeyFromAnotherSessionOfTheToken_Wraps() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyFromAnotherSessionOfTheToken_Wraps(_backend);
}
