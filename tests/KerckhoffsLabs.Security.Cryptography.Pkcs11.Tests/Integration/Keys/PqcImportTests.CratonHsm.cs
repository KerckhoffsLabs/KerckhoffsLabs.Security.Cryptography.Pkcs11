using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ML-KEM, ML-DSA and SLH-DSA key import over CratonHsm — thin wrapper over <see cref="PqcImportTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class PqcImportTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.MlKemParameterSets), MemberType = typeof(PqcImportTestCases))]
    public void MlKem_EncapsulationKeyOutOfRange_IsRefused(string parameterSet) =>
        PqcImportTestCases.Assert_MlKem_EncapsulationKeyOutOfRange_IsRefused(_backend, parameterSet);

    // Craton HSM imports an ML-DSA private key but cannot sign with it (CKR_KEY_HANDLE_INVALID), as
    // AcvpKnownAnswerTests_CratonHsm.CratonHsmUsesImportedPqcSignatureKeys records, and it has no ML-KEM, so no key
    // made from a seed can be checked.
    public static bool CratonHsmUsesImportedPqcSignatureKeys => false;

    [Theory(SkipUnless = nameof(CratonHsmUsesImportedPqcSignatureKeys), Skip = "Requires " + nameof(CratonHsmUsesImportedPqcSignatureKeys))]
    [MemberData(nameof(PqcImportTestCases.SeedImports), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_FromSeed_IsTheSeedsKey(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_FromSeed_IsTheSeedsKey(_backend, parameterSet, row);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.BadSeeds), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_BadSeed_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, parameterSet, row,
            acceptedBecause: CratonHsmBackendFixture.CratonHsmChecksTheSeedOfAnImportedMlDsaKey
                ? null
                : "Craton HSM stores an ML-DSA private key whose CKA_SEED is the wrong length, or contradicts its CKA_VALUE.");

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.MalformedValues), MemberType = typeof(PqcImportTestCases))]
    public void PqcKey_MalformedValue_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, parameterSet, row,
            acceptedBecause: CratonHsmBackendFixture.CratonHsmChecksTheLengthOfAPqcKey
                ? null
                : "Craton HSM stores an ML-DSA or SLH-DSA key of another parameter set's length.");
}
