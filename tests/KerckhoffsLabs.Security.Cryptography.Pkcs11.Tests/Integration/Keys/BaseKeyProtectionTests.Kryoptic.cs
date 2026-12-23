using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>BaseKeyProtection over Kryoptic — thin wrapper over <see cref="BaseKeyProtectionTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class BaseKeyProtectionTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.Derivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void KeyMadeFromAProtectedKey_KeepsItsProtection(string derivation) => BaseKeyProtectionTestCases.Assert_KeyMadeFromAProtectedKey_KeepsItsProtection(_backend, derivation);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.SecondKeyMechanismLists), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void SecondKeysAllowedMechanisms_AreEnforced(string list)
    {
        if (list == "excludes it" && !KryopticBackendFixture.KryopticChecksTheSecondKeysAllowedMechanisms)
            Assert.Skip("Kryoptic ignores the second key's CKA_ALLOWED_MECHANISMS (KryopticBackendFixture.KryopticChecksTheSecondKeysAllowedMechanisms).");
        BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced(_backend, list);
    }

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeyMechanismLists), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeysAllowedMechanisms_AreEnforced(string row)
    {
        if (row.EndsWith("excludes it", StringComparison.Ordinal) && !KryopticBackendFixture.KryopticChecksTheSecondKeysAllowedMechanisms)
            Assert.Skip("Kryoptic ignores the CKA_ALLOWED_MECHANISMS of the keys a derivation's parameter names (KryopticBackendFixture.KryopticChecksTheSecondKeysAllowedMechanisms).");
        BaseKeyProtectionTestCases.Assert_ParameterKeysAllowedMechanisms_AreEnforced(_backend, row);
    }

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.OneByteDerivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void OneByteKeyFromAProtectedKey_GivesNoByteAway(string derivation)
    {
        if (!KryopticBackendFixture.KryopticKeepsAProtectedKeysBytesFromADigest)
            Assert.Skip("Kryoptic digests a one-byte key made from a protected key (KryopticBackendFixture.KryopticKeepsAProtectedKeysBytesFromADigest).");
        BaseKeyProtectionTestCases.Assert_OneByteKeyFromAProtectedKey_GivesNoByteAway(_backend, derivation);
    }

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.PrivateSecondKeys), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void PrivateKeyAsTheSecondKey_IsRefused(string row)
    {
        if (row == "EC" && !KryopticBackendFixture.KryopticRefusesAPrivateSecondKey)
            Assert.Skip("Kryoptic concatenates an EC private key as the second key (KryopticBackendFixture.KryopticRefusesAPrivateSecondKey).");
        BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused(_backend, row);
    }

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeysThatMayNotDerive), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeyWithDeriveFalse_IsRefused(string row)
    {
        if (row.StartsWith("CONCATENATE", StringComparison.Ordinal) && !KryopticBackendFixture.KryopticChecksTheSecondKeysDerive)
            Assert.Skip("Kryoptic concatenates a second key whose CKA_DERIVE is FALSE (KryopticBackendFixture.KryopticChecksTheSecondKeysDerive).");
        BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, row);
    }
}
