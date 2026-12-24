using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;

/// <summary>MechanismParameter over BouncyHsm — thin wrapper over <see cref="MechanismParameterTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class MechanismParameterTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.AeadParameterFaults), MemberType = typeof(MechanismParameterTestCases))]
    public void AeadParameter_OutOfRange_IsMechanismParamInvalid(string fault)
    {
        if (fault.EndsWith("pAAD NULL", StringComparison.Ordinal))
        {
            if (!BouncyHsmBackendFixture.BouncyHsmRefusesANullAadPointer)
                Assert.Skip("BouncyHsm takes a NULL pAAD behind a length as no AAD");
        }
        else if (!BouncyHsmBackendFixture.BouncyHsmRefusesAnOutOfRangeAeadParameterAsInvalid)
            Assert.Skip("BouncyHsm refuses an out-of-range GCM or CCM parameter with CKR_GENERAL_ERROR");
        MechanismParameterTestCases.Assert_AeadParameter_OutOfRange_IsMechanismParamInvalid(_backend, fault);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.AesCtrCounterBitsOutOfRange), MemberType = typeof(MechanismParameterTestCases))]
    public void AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(ulong counterBits)
    {
        if (!BouncyHsmBackendFixture.BouncyHsmRefusesOutOfRangeAesCtrCounterBits)
            Assert.Skip("BouncyHsm accepts an AES-CTR ulCounterBits of 0 or above 128");
        MechanismParameterTestCases.Assert_AesCtr_CounterBitsOutOfRange_IsMechanismParamInvalid(_backend, counterBits);
    }

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void AesCtr_CounterOverflow_IsDataLenRange()
    {
        if (!BouncyHsmBackendFixture.BouncyHsmRefusesAesCtrCounterOverflow)
            Assert.Skip("BouncyHsm encrypts an AES-CTR message past the end of its counter instead of refusing it");
        MechanismParameterTestCases.Assert_AesCtr_CounterOverflow_IsDataLenRange(_backend);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.AesCtrDirections), MemberType = typeof(MechanismParameterTestCases))]
    public void AesCtr_FullWidthCounterOverflow_IsDataLenRange(string direction)
    {
        if (!BouncyHsmBackendFixture.BouncyHsmRefusesAesCtrCounterOverflow)
            Assert.Skip("BouncyHsm encrypts an AES-CTR message past the end of its counter instead of refusing it");
        MechanismParameterTestCases.Assert_AesCtr_FullWidthCounterOverflow_IsDataLenRange(_backend, direction);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.MacGeneralLengthsOutOfRange), MemberType = typeof(MechanismParameterTestCases))]
    public void MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(string row)
    {
        if (row.Contains("2^32", StringComparison.Ordinal) && !BouncyHsmBackendFixture.BouncyHsmRefusesAParameterLengthAbove32Bits)
            Assert.Skip("BouncyHsm cuts the MAC length to 32 bits");
        MechanismParameterTestCases.Assert_MacGeneral_LengthOutOfRange_IsMechanismParamInvalid(_backend, row);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.GenericSecretLengths), MemberType = typeof(MechanismParameterTestCases))]
    public void GenericSecretKeyGen_LengthIsBoundedInBits(string row) => MechanismParameterTestCases.Assert_GenericSecretKeyGen_LengthIsBoundedInBits(_backend, row);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.ParameterRequiringMechanisms), MemberType = typeof(MechanismParameterTestCases))]
    public void ParameterRequiredMechanism_WithNoParameter_IsRefused(string row) => MechanismParameterTestCases.Assert_ParameterRequiredMechanism_WithNoParameter_IsRefused(_backend, row);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.HugeValueLenCalls), MemberType = typeof(MechanismParameterTestCases))]
    public void HugeValueLen_IsRefused(string row) => MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(MechanismParameterTestCases.KeySizesOutsideTheAdvertisedRange), MemberType = typeof(MechanismParameterTestCases))]
    public void KeyGeneration_OutsideTheAdvertisedRange_IsRefused(string row) => MechanismParameterTestCases.Assert_KeyGeneration_OutsideTheAdvertisedRange_IsRefused(_backend, row);
}
