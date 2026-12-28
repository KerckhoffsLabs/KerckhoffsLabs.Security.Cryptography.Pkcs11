using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>CkmAesCtrParams over tpm2-pkcs11 — thin wrapper over <see cref="AesCtrParamsTestCases"/>.</summary>
[Collection("Tpm2Pkcs11")]
public sealed class AesCtrParamsTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    [MemberData(nameof(AesCtrParamsTestCases.Rows), MemberType = typeof(AesCtrParamsTestCases))]
    public void Encrypt_MatchesTheBclCtr(int counterBits, string blockHex, int length)
    {
        Assert.SkipWhen(!Tpm2Pkcs11BackendFixture.Tpm2Pkcs11StreamsAesCtrAndCfb && (counterBits != 128 || length % 16 != 0),
            "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11StreamsAesCtrAndCfb));
        AesCtrParamsTestCases.Assert_Encrypt_MatchesTheBclCtr(_backend, counterBits, blockHex, length);
    }

    [Theory(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    [MemberData(nameof(AesCtrParamsTestCases.RowsUsingTheLastCounterValue), MemberType = typeof(AesCtrParamsTestCases))]
    public void Encrypt_UsingTheLastCounterValue_MatchesTheBclCtr(int counterBits, string blockHex, int length)
    {
        Assert.SkipWhen(!Tpm2Pkcs11BackendFixture.Tpm2Pkcs11StreamsAesCtrAndCfb && (counterBits != 128 || length % 16 != 0),
            "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11StreamsAesCtrAndCfb));
        AesCtrParamsTestCases.Assert_Encrypt_MatchesTheBclCtr(_backend, counterBits, blockHex, length);
    }
}
