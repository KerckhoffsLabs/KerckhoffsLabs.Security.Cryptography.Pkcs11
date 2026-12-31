using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>CkmAesCtrParams over opencryptoki — thin wrapper over <see cref="AesCtrParamsTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class AesCtrParamsTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(AesCtrParamsTestCases.Rows), MemberType = typeof(AesCtrParamsTestCases))]
    public void Encrypt_MatchesTheBclCtr(int counterBits, string blockHex, int length)
    {
        SkipTheKnownDepartures(counterBits, length);
        AesCtrParamsTestCases.Assert_Encrypt_MatchesTheBclCtr(_backend, counterBits, blockHex, length);
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(AesCtrParamsTestCases.RowsUsingTheLastCounterValue), MemberType = typeof(AesCtrParamsTestCases))]
    public void Encrypt_UsingTheLastCounterValue_MatchesTheBclCtr(int counterBits, string blockHex, int length)
    {
        SkipTheKnownDepartures(counterBits, length);
        AesCtrParamsTestCases.Assert_Encrypt_MatchesTheBclCtr(_backend, counterBits, blockHex, length);
    }

    private static void SkipTheKnownDepartures(int counterBits, int length)
    {
        if (counterBits % 8 != 0 && !OpenCryptokiBackendFixture.AesCtrCounterOverflowAvailable)
            Assert.Skip("opencryptoki refuses a counter that is not a whole number of bytes.");
        if (counterBits < 128 && !OpenCryptokiBackendFixture.AesCtrNarrowCounterAvailable)
            Assert.Skip("opencryptoki drops the nonce of a counter narrower than the block.");
        if (length % 16 != 0 && !OpenCryptokiBackendFixture.AesCtrPartialBlockAvailable)
            Assert.Skip("opencryptoki refuses a single-part CTR length that is not a whole number of blocks.");
    }
}
