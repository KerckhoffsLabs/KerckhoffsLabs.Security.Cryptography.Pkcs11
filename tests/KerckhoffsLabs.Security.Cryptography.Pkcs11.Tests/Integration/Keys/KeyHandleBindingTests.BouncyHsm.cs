using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>Key handles across sessions and tokens over BouncyHsm — thin wrapper over <see cref="KeyHandleBindingTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class KeyHandleBindingTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void WrapOfAKeyOnAnotherToken_IsRefused() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyOnAnotherToken_IsRefused(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void WrapOfAKeyFromAnotherSessionOfTheToken_Wraps() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyFromAnotherSessionOfTheToken_Wraps(_backend);
}
