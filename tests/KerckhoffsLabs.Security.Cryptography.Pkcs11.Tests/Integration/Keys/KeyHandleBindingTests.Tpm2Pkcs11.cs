using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>Key handles across sessions and tokens over tpm2-pkcs11 — thin wrapper over <see cref="KeyHandleBindingTestCases"/>.</summary>
[Collection("Tpm2Pkcs11")]
public sealed class KeyHandleBindingTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void WrapOfAKeyOnAnotherToken_IsRefused() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyOnAnotherToken_IsRefused(_backend);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void WrapOfAKeyFromAnotherSessionOfTheToken_Wraps() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyFromAnotherSessionOfTheToken_Wraps(_backend);
}
