using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ML-KEM, ML-DSA and SLH-DSA key import over SoftHsm2 — thin wrapper over <see cref="PqcImportTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class PqcImportTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.MlKemParameterSets), MemberType = typeof(PqcImportTestCases))]
    public void MlKem_EncapsulationKeyOutOfRange_IsRefused(string parameterSet) =>
        PqcImportTestCases.Assert_MlKem_EncapsulationKeyOutOfRange_IsRefused(_backend, parameterSet);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.SeedImports), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_FromSeed_IsTheSeedsKey(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_FromSeed_IsTheSeedsKey(_backend, parameterSet, row,
            notTakenBecause: row == "seed only" ? "SoftHSM makes no ML-KEM or ML-DSA key from CKA_SEED alone (CKR_TEMPLATE_INCOMPLETE)." : null);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.BadSeeds), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_BadSeed_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, parameterSet, row, seedNeedsValue: true,
            acceptedBecause: SoftHsmBackendFixture.SoftHsmChecksTheSeedOfAnImportedPqcKey
                ? null
                : "SoftHSM stores an ML-KEM or ML-DSA private key whose CKA_SEED is the wrong length, or contradicts its CKA_VALUE.");

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.MalformedValues), MemberType = typeof(PqcImportTestCases))]
    public void PqcKey_MalformedValue_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, parameterSet, row);
}
