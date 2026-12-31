using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>
/// C_EncapsulateKey/C_DecapsulateKey tests over SoftHSM with classical (RSA-OAEP, ECDH1)
/// mechanisms -- thin wrapper over <see cref="EncapsulateKeyTestCases"/>.
/// </summary>
[Collection("SoftHsm")]
public sealed class EncapsulateKeyTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    // SoftHSM2's C_EncapsulateKey/C_DecapsulateKey dispatch (SoftHSM.cpp) only recognizes
    // CKM_ML_KEM_KEY_PAIR_GEN/CKM_ML_KEM -- no RSA or ECDH mechanism is wired to it.
    public static bool SupportsAsymmetricEncapsulate => false;

    [Fact(SkipUnless = nameof(SupportsAsymmetricEncapsulate), Skip = "Requires " + nameof(SupportsAsymmetricEncapsulate))]
    public void RsaOaep_EncapsulateDecapsulate_RoundTrips() => EncapsulateKeyTestCases.Assert_RsaOaep_EncapsulateDecapsulate_RoundTrips(_backend);

    [Fact(SkipUnless = nameof(SupportsAsymmetricEncapsulate), Skip = "Requires " + nameof(SupportsAsymmetricEncapsulate))]
    public void Ecdh1_EncapsulateDecapsulate_RoundTrips() => EncapsulateKeyTestCases.Assert_Ecdh1_EncapsulateDecapsulate_RoundTrips(_backend);

    [Theory(SkipUnless = nameof(SupportsAsymmetricEncapsulate), Skip = "Requires " + nameof(SupportsAsymmetricEncapsulate))]
    [MemberData(nameof(EncapsulateKeyTestCases.MontgomeryCurves), MemberType = typeof(EncapsulateKeyTestCases))]
    public void Ecdh1Montgomery_EncapsulateDecapsulate_ToNonExtractableAesKey(string curve) =>
        EncapsulateKeyTestCases.Assert_Ecdh1Montgomery_EncapsulateDecapsulate_ToNonExtractableAesKey(_backend, curve);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(EncapsulateKeyTestCases.MlKemParameterSets), MemberType = typeof(EncapsulateKeyTestCases))]
    public void MlKem_EncapsulateDecapsulate_ToNonExtractableAesKey(CkpMlKem parameterSet) =>
        EncapsulateKeyTestCases.Assert_MlKem_EncapsulateDecapsulate_ToNonExtractableAesKey(_backend, parameterSet);

    [Fact(SkipUnless = nameof(SupportsAsymmetricEncapsulate), Skip = "Requires " + nameof(SupportsAsymmetricEncapsulate))]
    public void EncapsulatedKeys_HaveNoProtectedHistory() => EncapsulateKeyTestCases.Assert_EncapsulatedKeys_HaveNoProtectedHistory(_backend);

    [Theory(SkipUnless = nameof(SupportsAsymmetricEncapsulate), Skip = "Requires " + nameof(SupportsAsymmetricEncapsulate))]
    [MemberData(nameof(EncapsulateKeyTestCases.MlKemMalformedInputs), MemberType = typeof(EncapsulateKeyTestCases))]
    public void MlKem_MalformedInput_IsRefused(string malformed) => EncapsulateKeyTestCases.Assert_MlKem_MalformedInput_IsRefused(_backend, malformed);
}
