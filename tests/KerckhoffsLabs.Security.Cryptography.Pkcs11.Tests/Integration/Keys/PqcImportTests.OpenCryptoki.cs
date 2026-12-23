using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ML-KEM, ML-DSA and SLH-DSA key import over OpenCryptoki — thin wrapper over <see cref="PqcImportTestCases"/>.</summary>
[Collection("OpenCryptoki")]
public sealed class PqcImportTests_OpenCryptoki(OpenCryptokiBackendFixture backend)
{
    private readonly OpenCryptokiBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(PqcImportTestCases.MlKemParameterSets), MemberType = typeof(PqcImportTestCases))]
    public void MlKem_EncapsulationKeyOutOfRange_IsRefused(string parameterSet) =>
        PqcImportTestCases.Assert_MlKem_EncapsulationKeyOutOfRange_IsRefused(_backend, parameterSet);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(PqcImportTestCases.SeedImports), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_FromSeed_IsTheSeedsKey(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_FromSeed_IsTheSeedsKey(_backend, parameterSet, row);

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(PqcImportTestCases.BadSeeds), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_BadSeed_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, parameterSet, row,
            acceptedBecause: OpenCryptokiBackendFixture.OpenCryptokiChecksTheSeedOfAnImportedPqcKey
                ? null
                : "opencryptoki stores an ML-KEM or ML-DSA private key whose CKA_SEED is the wrong length, or contradicts its CKA_VALUE.");

    [Theory(SkipUnless = nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable), SkipType = typeof(OpenCryptokiBackendFixture), Skip = "Requires " + nameof(OpenCryptokiBackendFixture.OpenCryptokiAvailable))]
    [MemberData(nameof(PqcImportTestCases.MalformedValues), MemberType = typeof(PqcImportTestCases))]
    public void PqcKey_MalformedValue_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, parameterSet, row,
            acceptedBecause: OpenCryptokiBackendFixture.OpenCryptokiChecksTheLengthOfAPqcKey
                ? null
                : "opencryptoki stores an ML-KEM or ML-DSA key of another parameter set's length.");
}
