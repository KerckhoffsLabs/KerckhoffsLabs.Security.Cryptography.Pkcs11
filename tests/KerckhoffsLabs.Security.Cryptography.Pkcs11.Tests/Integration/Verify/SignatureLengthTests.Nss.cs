using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;

/// <summary>SignatureLength over NSS — thin wrapper over <see cref="SignatureLengthTestCases"/>.</summary>
[Collection("Nss")]
public sealed class SignatureLengthTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void EcDsa_WrongLengthSignature_ReturnsFalse() => SignatureLengthTestCases.Assert_EcDsa_WrongLengthSignature_ReturnsFalse(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Rsa_WrongLengthSignature_ReturnsFalse() => SignatureLengthTestCases.Assert_Rsa_WrongLengthSignature_ReturnsFalse(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Hmac_WrongLengthMac_ReturnsFalse() => SignatureLengthTestCases.Assert_Hmac_WrongLengthMac_ReturnsFalse(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(SignatureLengthTestCases.FixedLengthMacs), MemberType = typeof(SignatureLengthTestCases))]
    public void Mac_OfAnotherLength_IsRefusedByTheToken(string mac)
    {
        if (mac == "AES-CMAC" && !NssBackendFixture.SupportsCmacVerify)
            Assert.Skip("NSS softoken refuses C_VerifyInit for CKM_AES_CMAC (https://bugzilla.mozilla.org/show_bug.cgi?id=2075845)");
        if (mac == "HMAC-SHA256" && !NssBackendFixture.NssChecksAnHmacLengthOnVerify)
            Assert.Skip("NSS softoken verifies a prefix of the HMAC as the HMAC");
        SignatureLengthTestCases.Assert_Mac_OfAnotherLength_IsRefusedByTheToken(_backend, mac);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(SignatureLengthTestCases.FixedLengthMacs), MemberType = typeof(SignatureLengthTestCases))]
    public void Mac_WrongInOneByte_IsRefusedByTheToken(string mac)
    {
        if (mac == "AES-CMAC" && !NssBackendFixture.SupportsCmacVerify)
            Assert.Skip("NSS softoken refuses C_VerifyInit for CKM_AES_CMAC (https://bugzilla.mozilla.org/show_bug.cgi?id=2075845)");
        SignatureLengthTestCases.Assert_Mac_WrongInOneByte_IsRefusedByTheToken(_backend, mac);
    }
}
