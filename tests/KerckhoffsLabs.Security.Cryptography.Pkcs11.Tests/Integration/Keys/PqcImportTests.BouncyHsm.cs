using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ML-KEM, ML-DSA and SLH-DSA key import over BouncyHsm — thin wrapper over <see cref="PqcImportTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class PqcImportTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.MlKemParameterSets), MemberType = typeof(PqcImportTestCases))]
    public void MlKem_EncapsulationKeyOutOfRange_IsRefused(string parameterSet) =>
        PqcImportTestCases.Assert_MlKem_EncapsulationKeyOutOfRange_IsRefused(_backend, parameterSet);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.SeedImports), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_FromSeed_IsTheSeedsKey(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_FromSeed_IsTheSeedsKey(_backend, parameterSet, row,
            notTakenBecause: parameterSet.StartsWith("ML-KEM", StringComparison.Ordinal)
                ? "BouncyHsm takes no CKA_SEED on an ML-KEM key (CKR_ATTRIBUTE_TYPE_INVALID)."
                : row == "seed only" ? "BouncyHsm makes no ML-DSA key from CKA_SEED alone (CKR_ATTRIBUTE_VALUE_INVALID)." : null);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.BadSeeds), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_BadSeed_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, parameterSet, row, seedNeedsValue: true,
            acceptedBecause: BouncyHsmBackendFixture.BouncyHsmChecksTheSeedOfAnImportedMlDsaKey
                ? null
                : "BouncyHsm stores an ML-DSA private key whose CKA_SEED is the wrong length, or contradicts its CKA_VALUE.");

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(PqcImportTestCases.MalformedValues), MemberType = typeof(PqcImportTestCases))]
    public void PqcKey_MalformedValue_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, parameterSet, row,
            acceptedBecause: !BouncyHsmBackendFixture.BouncyHsmChecksTheLengthOfAPqcKey && (row.Contains("private", StringComparison.Ordinal) || !parameterSet.StartsWith("ML-DSA", StringComparison.Ordinal))
                ? "BouncyHsm stores an ML-KEM, ML-DSA or SLH-DSA private key, or an ML-KEM or SLH-DSA public key, of another parameter set's length."
                : null);
}
