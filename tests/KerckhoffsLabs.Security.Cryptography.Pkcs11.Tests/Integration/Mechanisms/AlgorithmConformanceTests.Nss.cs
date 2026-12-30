using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>AlgorithmConformance over NSS — thin wrapper over <see cref="AlgorithmConformanceTestCases"/>.</summary>
[Collection("Nss")]
public sealed class AlgorithmConformanceTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaPss_SignatureCarriesTheSaltAndMaskAsked() => AlgorithmConformanceTestCases.Assert_RsaPss_SignatureCarriesTheSaltAndMaskAsked(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaPss_SaltLength_IsBoundedByTheModulus() => AlgorithmConformanceTestCases.Assert_RsaPss_SaltLength_IsBoundedByTheModulus(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaOaep_IsRandomised() => AlgorithmConformanceTestCases.Assert_RsaOaep_IsRandomised(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaOaep_TransportsAnAesKey() => AlgorithmConformanceTestCases.Assert_RsaOaep_TransportsAnAesKey(_backend);

    private const string NoX448 = "NSS does not take an X448 key (CKR_DOMAIN_PARAMS_INVALID).";

    // NSS's C_CreateObject refuses the id-Ed448 OID, and its C_SignInit refuses any CK_EDDSA_PARAMS that selects
    // Ed25519ctx or Ed25519ph.
    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.EdDsaVariants), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void EdDsa_Rfc8032Variant_SignsTheKnownAnswer(string variant) =>
        AlgorithmConformanceTestCases.Assert_EdDsa_Rfc8032Variant_SignsTheKnownAnswer(_backend, variant, notTakenBecause: variant switch
        {
            "Ed448" or "Ed448ctx" or "Ed448ph" => "NSS does not take an Ed448 key (CKR_DOMAIN_PARAMS_INVALID).",
            "Ed25519ctx" or "Ed25519ph" => "NSS signs pure Ed25519 only: CK_EDDSA_PARAMS with a context or phFlag is CKR_MECHANISM_PARAM_INVALID.",
            _ => null,
        });

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Ed25519_MixedOrderPublicKey_SignatureDoesNotVerify() => AlgorithmConformanceTestCases.Assert_Ed25519_MixedOrderPublicKey_SignatureDoesNotVerify(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.EcdsaCurves), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void Ecdsa_OnTheCurve_VerifiesUnderBcl(string curve) => AlgorithmConformanceTestCases.Assert_Ecdsa_OnTheCurve_VerifiesUnderBcl(_backend, curve);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.DigestVectors), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void Digest_KnownAnswer(CKM mechanism, string message, string expected) => AlgorithmConformanceTestCases.Assert_Digest_KnownAnswer(_backend, mechanism, message, expected);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.EmptyDigestVectors), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void Digest_OfNothing_KnownAnswer(CKM mechanism, string message, string expected) => AlgorithmConformanceTestCases.Assert_Digest_KnownAnswer(_backend, mechanism, message, expected);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void DigestKey_IsTheDigestOfTheKeysValue() => AlgorithmConformanceTestCases.Assert_DigestKey_IsTheDigestOfTheKeysValue(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Ecdh_Sha256Kdf_IsX963OverZAndTheSharedData() => AlgorithmConformanceTestCases.Assert_Ecdh_Sha256Kdf_IsX963OverZAndTheSharedData(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.X963Kdfs), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void Ecdh_X963Kdf_IsTheKdfOutputAsLongAsAsked(CKD kdf) => AlgorithmConformanceTestCases.Assert_Ecdh_X963Kdf_IsTheKdfOutputAsLongAsAsked(_backend, kdf);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void EcdhCofactor_OnP256_AgreesThePlainSecret() => AlgorithmConformanceTestCases.Assert_EcdhCofactor_OnP256_AgreesThePlainSecret(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void X25519_LowOrderPeer_IsRefused() => AlgorithmConformanceTestCases.Assert_X25519_LowOrderPeer_IsRefused(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void X448_LowOrderPeer_IsRefused() => AlgorithmConformanceTestCases.Assert_X448_LowOrderPeer_IsRefused(_backend, notTakenBecause: NoX448);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void X448_Rfc7748_AgreesTheKnownSecret() => AlgorithmConformanceTestCases.Assert_X448_Rfc7748_AgreesTheKnownSecret(_backend, notTakenBecause: NoX448);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Hkdf_Sha512_MatchesBcl() => AlgorithmConformanceTestCases.Assert_Hkdf_Sha512_MatchesBcl(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Hkdf_SaltFromAKey_MatchesBcl() => AlgorithmConformanceTestCases.Assert_Hkdf_SaltFromAKey_MatchesBcl(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Sha256KeyDerivation_IsTheDigestOfTheBaseKey() => AlgorithmConformanceTestCases.Assert_Sha256KeyDerivation_IsTheDigestOfTheBaseKey(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void AesKeyWrap_ExplicitDefaultIv_GivesTheSameBlob() => AlgorithmConformanceTestCases.Assert_AesKeyWrap_ExplicitDefaultIv_GivesTheSameBlob(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.AesKeyWrapTampering), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void AesKeyWrap_TamperedBlob_IsRefused(string tampering)
    {
        if (tampering is "8 bytes" or "20 bytes" && !NssBackendFixture.NssRefusesAShortCiphertextAsEncryptedDataLenRange)
            Assert.Skip("NSS refuses a key-wrap blob of a wrong length with CKR_DATA_LEN_RANGE");
        AlgorithmConformanceTestCases.Assert_AesKeyWrap_TamperedBlob_IsRefused(_backend, tampering);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void AesKeyWrap_UnwrapWithAGenericSecret_IsRefused() => AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapWithAGenericSecret_IsRefused(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void MlKem_DecapsulationUnderAnotherKey_GivesAnotherSecret() => AlgorithmConformanceTestCases.Assert_MlKem_DecapsulationUnderAnotherKey_GivesAnotherSecret(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void HashMlDsa_UnderAnotherHash_DoesNotVerify() => AlgorithmConformanceTestCases.Assert_HashMlDsa_UnderAnotherHash_DoesNotVerify(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void HashMlDsa_WeakerPrehash_IsTakenOrRefusedAsAParameter() => AlgorithmConformanceTestCases.Assert_HashMlDsa_WeakerPrehash_IsTakenOrRefusedAsAParameter(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void DigestState_SavedAndRestored_FinishesTheDigest() => AlgorithmConformanceTestCases.Assert_DigestState_SavedAndRestored_FinishesTheDigest(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.StateBufferOffsets), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void DigestState_SavedAtAnOffset_FinishesTheDigest(int offset) => AlgorithmConformanceTestCases.Assert_DigestState_SavedAndRestored_FinishesTheDigest(_backend, stateOffset: offset);

    [Fact(SkipUnless = nameof(NssBackendFixture.WrappedKeyLenRangeAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses an RSA-OAEP blob of a wrong length with CKR_DATA_LEN_RANGE")]
    public void RsaOaep_UnwrapOfABlobNotKBytes_IsWrappedKeyLenRange() => AlgorithmConformanceTestCases.Assert_RsaOaep_UnwrapOfABlobNotKBytes_IsWrappedKeyLenRange(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.RawRsaWholeBlockVerifyAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS verifies raw RSA data against the trailing bytes of the block only")]
    public void RsaX509_Verify_RequiresTheLeadingBytes() => AlgorithmConformanceTestCases.Assert_RsaX509_Verify_RequiresTheLeadingBytes(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.OverlongRawRsaVerifyAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses raw RSA data longer than the modulus with CKR_DEVICE_ERROR")]
    public void RsaX509_Verify_OfDataLongerThanTheModulus_IsRefused() => AlgorithmConformanceTestCases.Assert_RsaX509_Verify_OfDataLongerThanTheModulus_IsRefused(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.OverlongRawRsaSignAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses raw RSA data longer than the modulus with CKR_DEVICE_ERROR")]
    public void RsaX509_Sign_OfDataLongerThanTheModulus_IsDataLenRange() => AlgorithmConformanceTestCases.Assert_RsaX509_Sign_OfDataLongerThanTheModulus_IsDataLenRange(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.PrivateKeyDigestRefusalAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses to digest a private key with CKR_KEY_TYPE_INCONSISTENT")]
    public void DigestKey_OfAPrivateKey_IsKeyIndigestible() => AlgorithmConformanceTestCases.Assert_DigestKey_OfAPrivateKey_IsKeyIndigestible(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.OperationStateMisuses), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void OperationState_Misuse_IsRefused(string misuse)
    {
        if (misuse == "restore a truncated state" && !NssBackendFixture.NssChecksTheLengthOfARestoredState)
            Assert.Skip("NSS restores a saved state cut by its last byte");
        if (misuse is "restore with an encryption key" or "restore with an authentication key" && !NssBackendFixture.NssRefusesAKeyNotNeeded)
            Assert.Skip("NSS restores a digest state given a key it does not need");
        AlgorithmConformanceTestCases.Assert_OperationState_Misuse_IsRefused(_backend, misuse);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.PssParameterFaults), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void RsaPss_ParameterOutOfRange_IsMechanismParamInvalid(string fault)
    {
        if (fault == "sLen 2^32 + 32" && !NssBackendFixture.NssRefusesAnOutOfRangePssParameterAsInvalid)
            Assert.Skip("NSS narrows a PSS sLen of 2^32 + 32 and signs");
        AlgorithmConformanceTestCases.Assert_RsaPss_ParameterOutOfRange_IsMechanismParamInvalid(_backend, fault);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.EcdhParameterFaults), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void Ecdh_ParameterOutOfRange_IsRefused(string fault)
    {
        if (fault is "a 1 KiB peer value" or "a DER length that lies" && !NssBackendFixture.NssRefusesAMalformedEcdhPeerAsInvalid)
            Assert.Skip("NSS refuses a malformed ECDH peer with CKR_ARGUMENTS_BAD or CKR_KEY_SIZE_RANGE");
        if (fault == "CKA_VALUE_LEN 33" && !NssBackendFixture.NssRefusesAnEcdhValueLenAboveTheSecret)
            Assert.Skip("NSS derives an ECDH key longer than the secret");
        AlgorithmConformanceTestCases.Assert_Ecdh_ParameterOutOfRange_IsRefused(_backend, fault);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Derive_AesKeyOfAnInvalidLength_IsRefused() => AlgorithmConformanceTestCases.Assert_Derive_AesKeyOfAnInvalidLength_IsRefused(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaPkcs1_Plaintext_IsBoundedByKMinus11() => AlgorithmConformanceTestCases.Assert_RsaPkcs1_Plaintext_IsBoundedByKMinus11(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.RsaPkcs1BadBlocks), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void RsaPkcs1_DecryptOfABadBlock_WritesNothingOfIt(string fault) => AlgorithmConformanceTestCases.Assert_RsaPkcs1_DecryptOfABadBlock_WritesNothingOfIt(_backend, fault);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaOaep_DecryptFailures_AreIndistinguishable() => AlgorithmConformanceTestCases.Assert_RsaOaep_DecryptFailures_AreIndistinguishable(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void RsaPkcs1_UnwrapOfABadBlock_AnswersEveryFaultAlike()
    {
        // NSS 3.51 (the v2.40 leg) tells the faults apart: CKR_DEVICE_ERROR for every bad block, CKR_KEY_SIZE_RANGE for a
        // well-formed block around a 15-byte key. The pinned NSS answers them alike.
        _backend.RequireSoftoken(3, 135, "NSS 3.51 answers a bad CKM_RSA_PKCS block CKR_DEVICE_ERROR and a 15-byte key CKR_KEY_SIZE_RANGE, a padding oracle the pinned NSS does not have");
        AlgorithmConformanceTestCases.Assert_RsaPkcs1_UnwrapOfABadBlock_AnswersEveryFaultAlike(_backend);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.SigningStateAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS answers C_GetOperationState during a signature with CKR_OPERATION_NOT_INITIALIZED")]
    public void SignState_RestoredWithAnotherKey_IsKeyChanged() => AlgorithmConformanceTestCases.Assert_SignState_RestoredWithAnotherKey_IsKeyChanged(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.DsaDigestLengthAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS signs a CKM_DSA digest of any length")]
    public void Dsa_DigestOfAnotherLength_IsDataLenRange() => AlgorithmConformanceTestCases.Assert_Dsa_DigestOfAnotherLength_IsDataLenRange(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.AesKeyWrapTargetsOfAnotherShape), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void AesKeyWrap_UnwrapAsAnotherShape_IsRefused(string target)
    {
        if (target == "CKK_AES with CKA_VALUE_LEN 32" && !NssBackendFixture.NssChecksAnUnwrappedKeysLength)
            Assert.Skip("NSS unwraps a 16-byte AES key for a template naming CKA_VALUE_LEN 32");
        AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, target);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(AlgorithmConformanceTestCases.X963Kdfs), MemberType = typeof(AlgorithmConformanceTestCases))]
    public void Ecdh_X963Kdf_OnAGeneratedKey_MatchesTheBcl(CKD kdf) => AlgorithmConformanceTestCases.Assert_Ecdh_X963Kdf_OnAGeneratedKey_MatchesTheBcl(_backend, kdf);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void AesKeyWrap_ZeroPaddedPrivateKey_Unwraps() => AlgorithmConformanceTestCases.Assert_AesKeyWrap_ZeroPaddedPrivateKey_Unwraps(_backend);
}
