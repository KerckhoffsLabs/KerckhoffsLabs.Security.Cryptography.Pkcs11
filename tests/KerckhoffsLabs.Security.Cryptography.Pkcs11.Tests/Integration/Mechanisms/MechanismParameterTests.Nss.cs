using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>MechanismParameter over NSS — thin wrapper over <see cref="MechanismParameterTestCases"/>.</summary>
[Collection("Nss")]
public sealed class MechanismParameterTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.AeadParameterFaults), MemberType = typeof(MechanismParameterTestCases))]
    public void AeadParameter_OutOfRange_IsMechanismParamInvalid(string fault)
    {
        if (fault is "GCM pIv NULL" or "GCM pAAD NULL" && !NssBackendFixture.NssSurvivesANullGcmPointer)
            Assert.Skip("NSS copies from a NULL pIv or pAAD and ends the test process");
        if (fault is "GCM ulIvLen 0" or "GCM ulTagBits 136" && !NssBackendFixture.NssRefusesAnOutOfRangeGcmParameterAsInvalid)
            Assert.Skip("NSS refuses ulIvLen 0 and ulTagBits 136 with CKR_HOST_MEMORY");
        if (fault.StartsWith("GCM", StringComparison.Ordinal))
            _backend.RequireClassicAesGcm();
        MechanismParameterTestCases.Assert_AeadParameter_OutOfRange_IsMechanismParamInvalid(_backend, fault);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.CtrCounterWidthRefusalAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses an AES-CTR counter width out of range with CKR_HOST_MEMORY")]
    [MemberData(nameof(MechanismParameterTestCases.AesCtrCounterBitsOutOfRange), MemberType = typeof(MechanismParameterTestCases))]
    public void AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(ulong counterBits) => MechanismParameterTestCases.Assert_AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(_backend, counterBits);

    [Fact(SkipUnless = nameof(NssBackendFixture.CtrBlockCountAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses the last block a 2-bit AES-CTR counter allows")]
    public void AesCtr_CounterOverflow_IsDataLenRange() => MechanismParameterTestCases.Assert_AesCtr_CounterOverflow_IsDataLenRange(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.AesCtrFullWidthCounterOverflowAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS carries a 128-bit AES-CTR counter past FF..FF into 00..00 (NssBackendFixture.NssRefusesAFullWidthCounterOverflow)")]
    [MemberData(nameof(MechanismParameterTestCases.AesCtrDirections), MemberType = typeof(MechanismParameterTestCases))]
    public void AesCtr_FullWidthCounterOverflow_IsDataLenRange(string direction) => MechanismParameterTestCases.Assert_AesCtr_FullWidthCounterOverflow_IsDataLenRange(_backend, direction);

    [Theory(SkipUnless = nameof(NssBackendFixture.GeneralLengthMacAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses every CKM_SHA256_HMAC_GENERAL and CKM_AES_CMAC_GENERAL parameter")]
    [MemberData(nameof(MechanismParameterTestCases.MacGeneralLengthsOutOfRange), MemberType = typeof(MechanismParameterTestCases))]
    public void MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(string row) => MechanismParameterTestCases.Assert_MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(_backend, row);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.GenericSecretLengths), MemberType = typeof(MechanismParameterTestCases))]
    public void GenericSecretKeyGen_LengthIsBoundedInBits(string row)
    {
        if (row == "ulMaxKeySize / 8 + 1" && !NssBackendFixture.NssBoundsAGenericSecretByItsMaximum)
            Assert.Skip("NSS makes a generic secret past the ulMaxKeySize it reports");
        if (row == "2^32 + 16")
            _backend.RequireSoftoken(3, 53, "NSS 3.52 and older free an uninitialised pbe_param when C_GenerateKey refuses a key length, and can crash");
        MechanismParameterTestCases.Assert_GenericSecretKeyGen_LengthIsBoundedInBits(_backend, row);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.ParameterRequiringMechanisms), MemberType = typeof(MechanismParameterTestCases))]
    public void ParameterRequiredMechanism_WithNoParameter_IsRefused(string row)
    {
        if (row is "CKM_AES_MAC_GENERAL" or "CKM_DES3_MAC_GENERAL" && !NssBackendFixture.NssSurvivesANullMacGeneralParameter)
            Assert.Skip("NSS can read through a NULL CK_MAC_GENERAL_PARAMS and end the test process");
        MechanismParameterTestCases.Assert_ParameterRequiredMechanism_WithNoParameter_IsRefused(_backend, row);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.HugeValueLenCalls), MemberType = typeof(MechanismParameterTestCases))]
    public void HugeValueLen_IsRefused(string row)
    {
        if (row.StartsWith("C_DeriveKey(CKM_ECDH1_DERIVE)", StringComparison.Ordinal) && !NssBackendFixture.NssRefusesAHugeEcdhKeyLengthAsInvalid)
            Assert.Skip("NSS refuses an ECDH CKA_VALUE_LEN near CK_ULONG_MAX with CKR_HOST_MEMORY");
        if (row.StartsWith("C_GenerateKey", StringComparison.Ordinal))
            _backend.RequireSoftoken(3, 53, "NSS 3.52 and older free an uninitialised pbe_param when C_GenerateKey refuses a key length, and can crash");
        MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.KeySizesOutsideTheAdvertisedRange), MemberType = typeof(MechanismParameterTestCases))]
    public void KeyGeneration_OutsideTheAdvertisedRange_IsRefused(string row) => MechanismParameterTestCases.Assert_KeyGeneration_OutsideTheAdvertisedRange_IsRefused(_backend, row);
}
