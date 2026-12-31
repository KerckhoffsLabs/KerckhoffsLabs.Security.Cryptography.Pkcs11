using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>Key handles across sessions and tokens over NSS — thin wrapper over <see cref="KeyHandleBindingTestCases"/>.</summary>
[Collection("Nss")]
public sealed class KeyHandleBindingTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void WrapOfAKeyOnAnotherToken_IsRefused() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyOnAnotherToken_IsRefused(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void WrapOfAKeyFromAnotherSessionOfTheToken_Wraps() =>
        KeyHandleBindingTestCases.Assert_WrapOfAKeyFromAnotherSessionOfTheToken_Wraps(_backend);
}
