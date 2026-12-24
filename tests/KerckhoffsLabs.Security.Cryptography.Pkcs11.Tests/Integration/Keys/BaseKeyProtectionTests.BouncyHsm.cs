using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>BaseKeyProtection over BouncyHsm — thin wrapper over <see cref="BaseKeyProtectionTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class BaseKeyProtectionTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.Derivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void KeyMadeFromAProtectedKey_KeepsItsProtection(string derivation)
    {
        if (!BouncyHsmBackendFixture.BaseKeyProtectionIsKept(derivation))
            Assert.Skip("BouncyHsm gives a key derived from data and a key the template's protection, not the base key's (harrison314/BouncyHsm#141)");
        BaseKeyProtectionTestCases.Assert_KeyMadeFromAProtectedKey_KeepsItsProtection(_backend, derivation);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.SecondKeyMechanismLists), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void SecondKeysAllowedMechanisms_AreEnforced(string list)
    {
        if (list == "excludes it" && !BouncyHsmBackendFixture.BouncyHsmChecksTheSecondKeysAllowedMechanisms)
            Assert.Skip("BouncyHsm ignores the second key's CKA_ALLOWED_MECHANISMS (BouncyHsmBackendFixture.BouncyHsmChecksTheSecondKeysAllowedMechanisms).");
        BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced(_backend, list);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeyMechanismLists), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeysAllowedMechanisms_AreEnforced(string row)
    {
        if (row.EndsWith("excludes it", StringComparison.Ordinal) && !BouncyHsmBackendFixture.BouncyHsmChecksTheSecondKeysAllowedMechanisms)
            Assert.Skip("BouncyHsm ignores the CKA_ALLOWED_MECHANISMS of the keys a derivation's parameter names (BouncyHsmBackendFixture.BouncyHsmChecksTheSecondKeysAllowedMechanisms).");
        BaseKeyProtectionTestCases.Assert_ParameterKeysAllowedMechanisms_AreEnforced(_backend, row);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.OneByteDerivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void OneByteKeyFromAProtectedKey_GivesNoByteAway(string derivation)
    {
        if (!BouncyHsmBackendFixture.BouncyHsmKeepsAProtectedKeysBytesFromADigest)
            Assert.Skip("BouncyHsm digests a one-byte key made from a protected key (BouncyHsmBackendFixture.BouncyHsmKeepsAProtectedKeysBytesFromADigest).");
        BaseKeyProtectionTestCases.Assert_OneByteKeyFromAProtectedKey_GivesNoByteAway(_backend, derivation);
    }

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.PrivateSecondKeys), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void PrivateKeyAsTheSecondKey_IsRefused(string row) => BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused(_backend, row);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeysThatMayNotDerive), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeyWithDeriveFalse_IsRefused(string row)
    {
        if (row.StartsWith("HKDF", StringComparison.Ordinal) && !BouncyHsmBackendFixture.BouncyHsmChecksTheSaltKeysDerive)
            Assert.Skip("BouncyHsm salts HKDF with a key whose CKA_DERIVE is FALSE (BouncyHsmBackendFixture.BouncyHsmChecksTheSaltKeysDerive).");
        // BouncyHsm refuses a second key whose CKA_DERIVE is FALSE with CKR_MECHANISM_PARAM_INVALID.
        BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, row, CKR.CKR_MECHANISM_PARAM_INVALID);
    }
}
