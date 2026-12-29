using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>Dual-function calls over tpm2-pkcs11 — thin wrapper over <see cref="DualFunctionTestCases"/>.</summary>
[Collection("Tpm2Pkcs11")]
public sealed class DualFunctionTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(4096)]
    public void DigestEncrypt_MatchesBclDigestAndCiphertext(int bufferLength) => DualFunctionTestCases.Assert_DigestEncrypt_MatchesBclDigestAndCiphertext(_backend, bufferLength);

    [Theory(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(48)]
    [InlineData(4096)]
    public void DecryptDigest_MatchesBclPlaintextAndDigest(int bufferLength) => DualFunctionTestCases.Assert_DecryptDigest_MatchesBclPlaintextAndDigest(_backend, bufferLength);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void DecryptDigest_APartEndingLikePadding_KeepsEveryByte() => DualFunctionTestCases.Assert_DecryptDigest_APartEndingLikePadding_KeepsEveryByte(_backend);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void DecryptVerify_APartEndingLikePadding_KeepsEveryByte() => DualFunctionTestCases.Assert_DecryptVerify_APartEndingLikePadding_KeepsEveryByte(_backend);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void DecryptDigest_BadPadding_IsEncryptedDataInvalid() => DualFunctionTestCases.Assert_DecryptDigest_BadPadding_IsEncryptedDataInvalid(_backend);

    [Theory(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(4096)]
    public void DecryptVerify_AcceptsOnlyTheSignatureOfThePlaintext(int bufferLength) => DualFunctionTestCases.Assert_DecryptVerify_AcceptsOnlyTheSignatureOfThePlaintext(_backend, bufferLength);
}
