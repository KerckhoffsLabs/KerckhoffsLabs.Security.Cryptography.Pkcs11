using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;

/// <summary>SignatureLength over opencryptoki — thin wrapper over <see cref="SignatureLengthTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class SignatureLengthTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void EcDsa_WrongLengthSignature_ReturnsFalse() => SignatureLengthTestCases.Assert_EcDsa_WrongLengthSignature_ReturnsFalse(_backend);

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void Rsa_WrongLengthSignature_ReturnsFalse() => SignatureLengthTestCases.Assert_Rsa_WrongLengthSignature_ReturnsFalse(_backend);

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    public void Hmac_WrongLengthMac_ReturnsFalse() => SignatureLengthTestCases.Assert_Hmac_WrongLengthMac_ReturnsFalse(_backend);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(SignatureLengthTestCases.FixedLengthMacs), MemberType = typeof(SignatureLengthTestCases))]
    public void Mac_OfAnotherLength_IsRefusedByTheToken(string mac)
    {
        if (mac == "HMAC-SHA256" && !OpenCryptokiBackendFixture.OpenCryptokiChecksAnHmacLengthOnVerify)
            Assert.Skip("opencryptoki compares an HMAC's 32 bytes whatever its length (OpenCryptokiBackendFixture.OpenCryptokiChecksAnHmacLengthOnVerify).");
        SignatureLengthTestCases.Assert_Mac_OfAnotherLength_IsRefusedByTheToken(_backend, mac);
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(SignatureLengthTestCases.FixedLengthMacs), MemberType = typeof(SignatureLengthTestCases))]
    public void Mac_WrongInOneByte_IsRefusedByTheToken(string mac)
        => SignatureLengthTestCases.Assert_Mac_WrongInOneByte_IsRefusedByTheToken(_backend, mac);
}
