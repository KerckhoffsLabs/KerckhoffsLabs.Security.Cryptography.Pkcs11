using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>MechanismParameter over opencryptoki — thin wrapper over <see cref="MechanismParameterTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class MechanismParameterTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.AeadParameterFaults), MemberType = typeof(MechanismParameterTestCases))]
    public void AeadParameter_OutOfRange_IsMechanismParamInvalid(string fault)
    {
        if (fault is "GCM pIv NULL" or "GCM pAAD NULL" && !OpenCryptokiBackendFixture.OpenCryptokiRefusesANullGcmPointer)
            Assert.Skip("opencryptoki takes a NULL GCM pIv or pAAD behind a length");
        if (fault is "GCM ulTagBits 136" or "GCM ulIvLen 0" && !OpenCryptokiBackendFixture.OpenCryptokiRefusesAGcmParameterAsInvalid)
            Assert.Skip("opencryptoki refuses a GCM parameter out of range with CKR_FUNCTION_FAILED");
        MechanismParameterTestCases.Assert_AeadParameter_OutOfRange_IsMechanismParamInvalid(_backend, fault);
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.AesCtrCounterBitsOutOfRange), MemberType = typeof(MechanismParameterTestCases))]
    public void AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(ulong counterBits) => MechanismParameterTestCases.Assert_AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(_backend, counterBits);

    [Fact(SkipUnless = nameof(OpenCryptokiBackendFixture.AesCtrCounterOverflowAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "opencryptoki refuses an AES-CTR counter that is not a whole number of bytes")]
    public void AesCtr_CounterOverflow_IsDataLenRange() => MechanismParameterTestCases.Assert_AesCtr_CounterOverflow_IsDataLenRange(_backend);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.AesCtrFullWidthCounterOverflowAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "opencryptoki carries a 128-bit AES-CTR counter past FF..FF into 00..00 (OpenCryptokiBackendFixture.OpenCryptokiRefusesAFullWidthCounterOverflow)")]
    [MemberData(nameof(MechanismParameterTestCases.AesCtrDirections), MemberType = typeof(MechanismParameterTestCases))]
    public void AesCtr_FullWidthCounterOverflow_IsDataLenRange(string direction) => MechanismParameterTestCases.Assert_AesCtr_FullWidthCounterOverflow_IsDataLenRange(_backend, direction);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.MacGeneralLengthsOutOfRange), MemberType = typeof(MechanismParameterTestCases))]
    public void MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(string row) => MechanismParameterTestCases.Assert_MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(_backend, row);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.GenericSecretLengths), MemberType = typeof(MechanismParameterTestCases))]
    public void GenericSecretKeyGen_LengthIsBoundedInBits(string row) => MechanismParameterTestCases.Assert_GenericSecretKeyGen_LengthIsBoundedInBits(_backend, row);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.ParameterRequiringMechanisms), MemberType = typeof(MechanismParameterTestCases))]
    public void ParameterRequiredMechanism_WithNoParameter_IsRefused(string row)
    {
        if (row is "CKM_AES_MAC_GENERAL" or "CKM_DES3_MAC_GENERAL" or "CKM_SHA256_HMAC_GENERAL" && !OpenCryptokiBackendFixture.OpenCryptokiRefusesAMissingMacGeneralParameterAsInvalid)
            Assert.Skip("opencryptoki refuses a general-length MAC with no parameter with CKR_FUNCTION_FAILED");
        MechanismParameterTestCases.Assert_ParameterRequiredMechanism_WithNoParameter_IsRefused(_backend, row);
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.HugeValueLenCalls), MemberType = typeof(MechanismParameterTestCases))]
    public void HugeValueLen_IsRefused(string row)
    {
        if (row.StartsWith("C_DeriveKey(CKM_ECDH1_DERIVE)", StringComparison.Ordinal) && !OpenCryptokiBackendFixture.OpenCryptokiRefusesAHugeEcdhKeyLengthAsInvalid)
            Assert.Skip("opencryptoki refuses an ECDH CKA_VALUE_LEN near CK_ULONG_MAX with CKR_ARGUMENTS_BAD");
        MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row);
    }

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.KeySizesOutsideTheAdvertisedRange), MemberType = typeof(MechanismParameterTestCases))]
    public void KeyGeneration_OutsideTheAdvertisedRange_IsRefused(string row) => MechanismParameterTestCases.Assert_KeyGeneration_OutsideTheAdvertisedRange_IsRefused(_backend, row);
}
