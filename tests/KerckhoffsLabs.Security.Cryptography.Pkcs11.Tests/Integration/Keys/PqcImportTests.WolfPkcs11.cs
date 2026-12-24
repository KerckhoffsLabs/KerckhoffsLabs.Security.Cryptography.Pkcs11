using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>ML-KEM, ML-DSA and SLH-DSA key import over WolfPkcs11 — thin wrapper over <see cref="PqcImportTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class PqcImportTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(PqcImportTestCases.MlKemParameterSets), MemberType = typeof(PqcImportTestCases))]
    public void MlKem_EncapsulationKeyOutOfRange_IsRefused(string parameterSet) =>
        PqcImportTestCases.Assert_MlKem_EncapsulationKeyOutOfRange_IsRefused(_backend, parameterSet, alsoAccepted: [CKR.CKR_FUNCTION_FAILED]);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(PqcImportTestCases.SeedImports), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_FromSeed_IsTheSeedsKey(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_FromSeed_IsTheSeedsKey(_backend, parameterSet, row);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(PqcImportTestCases.BadSeeds), MemberType = typeof(PqcImportTestCases))]
    public void PqcPrivateKey_BadSeed_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, parameterSet, row, alsoAccepted: [CKR.CKR_FUNCTION_FAILED]);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(PqcImportTestCases.MalformedValues), MemberType = typeof(PqcImportTestCases))]
    public void PqcKey_MalformedValue_IsRefused(string parameterSet, string row) =>
        PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, parameterSet, row, alsoAccepted: [CKR.CKR_FUNCTION_FAILED]);
}
