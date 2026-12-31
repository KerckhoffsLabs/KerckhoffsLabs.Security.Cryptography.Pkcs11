using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Encrypt;

/// <summary>RSA-OAEP with a label over tpm2-pkcs11 — thin wrapper over <see cref="EncryptRsaOaepLabelTestCases"/>.</summary>
[Collection("Tpm2Pkcs11")]
public sealed class EncryptRsaOaepLabelTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.OaepAnyLabelAvailable), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "A TPM decrypts RSA-OAEP only with a label that ends with a zero byte")]
    public void OaepWithLabel_RoundTrips() =>
        EncryptRsaOaepLabelTestCases.Assert_OaepWithLabel_RoundTrips(_backend);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void OaepWithWrongLabel_FailsToDecrypt() =>
        EncryptRsaOaepLabelTestCases.Assert_OaepWithWrongLabel_FailsToDecrypt(_backend);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.NullOaepLabelRefusalAvailable), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "tpm2-pkcs11 answers a NULL OAEP label of non-zero length with CKR_HOST_MEMORY")]
    public void OaepNullLabelWithLength_IsRefused() =>
        EncryptRsaOaepLabelTestCases.Assert_OaepNullLabelWithLength_IsRefused(_backend);
}
