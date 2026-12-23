using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

/// <summary>ChaCha20Poly1305Pkcs11 over SoftHsm — thin wrapper over <see cref="ChaCha20Poly1305Pkcs11TestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class ChaCha20Poly1305Pkcs11Tests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Ctor_NonChaChaKey_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Ctor_NonChaChaKey_Throws(_backend);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData(8)]
    [InlineData(13)]
    public void Encrypt_InvalidNonceLength_Throws(int n) => ChaCha20Poly1305Pkcs11TestCases.Assert_Encrypt_InvalidNonceLength_Throws(_backend, n);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData(8)]
    [InlineData(13)]
    public void Decrypt_InvalidNonceLength_Throws(int n) => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_InvalidNonceLength_Throws(_backend, n);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData(12)]
    [InlineData(17)]
    public void Encrypt_InvalidTagLength_Throws(int t) => ChaCha20Poly1305Pkcs11TestCases.Assert_Encrypt_InvalidTagLength_Throws(_backend, t);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [InlineData(12)]
    [InlineData(17)]
    public void Decrypt_InvalidTagLength_Throws(int t) => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_InvalidTagLength_Throws(_backend, t);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Encrypt_CiphertextLengthMismatch_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Encrypt_CiphertextLengthMismatch_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Decrypt_PlaintextLengthMismatch_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_PlaintextLengthMismatch_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Encrypt_AfterDispose_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Encrypt_AfterDispose_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void Decrypt_AfterDispose_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_AfterDispose_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void ByteArrayOverloads_NullArguments_FailAsBcl() => ChaCha20Poly1305Pkcs11TestCases.Assert_ByteArrayOverloads_NullArguments_FailAsBcl(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void ByteArrayOverloads_MatchBcl() => ChaCha20Poly1305Pkcs11TestCases.Assert_ByteArrayOverloads_MatchBcl(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void EncryptDecrypt_RoundTrips_WithAad() => ChaCha20Poly1305Pkcs11TestCases.Assert_EncryptDecrypt_RoundTrips_WithAad(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void EncryptDecrypt_RoundTrips_NoAad() => ChaCha20Poly1305Pkcs11TestCases.Assert_EncryptDecrypt_RoundTrips_NoAad(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void Decrypt_TamperedTag_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_TamperedTag_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void Decrypt_TamperedCiphertext_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_TamperedCiphertext_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void Decrypt_WrongAad_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_WrongAad_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void Decrypt_WrongNonce_Throws() => ChaCha20Poly1305Pkcs11TestCases.Assert_Decrypt_WrongNonce_Throws(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.ChaCha20Poly1305ByteNonceAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "SoftHSM2 reads the ChaCha20-Poly1305 ulNonceLen in bits and refuses the bytes the library passes")]
    public void Encrypt_KnownAnswer_MatchesReferenceVector() => ChaCha20Poly1305Pkcs11TestCases.Assert_Encrypt_KnownAnswer_MatchesReferenceVector(_backend);
}
