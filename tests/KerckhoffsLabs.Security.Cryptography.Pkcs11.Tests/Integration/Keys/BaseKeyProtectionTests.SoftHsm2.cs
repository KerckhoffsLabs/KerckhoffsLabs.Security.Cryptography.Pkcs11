using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>BaseKeyProtection over SoftHSM2 — thin wrapper over <see cref="BaseKeyProtectionTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class BaseKeyProtectionTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.Derivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void KeyMadeFromAProtectedKey_KeepsItsProtection(string derivation) => BaseKeyProtectionTestCases.Assert_KeyMadeFromAProtectedKey_KeepsItsProtection(_backend, derivation);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.SecondKeyMechanismLists), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void SecondKeysAllowedMechanisms_AreEnforced(string list)
    {
        if (list == "excludes it" && SoftHsmBackendFixture.IsV240Leg)
            Assert.Skip("SoftHSM2 before upstream #942 ignores the second key's CKA_ALLOWED_MECHANISMS.");
        BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced(_backend, list);
    }

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeyMechanismLists), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeysAllowedMechanisms_AreEnforced(string row) => BaseKeyProtectionTestCases.Assert_ParameterKeysAllowedMechanisms_AreEnforced(_backend, row);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.OneByteDerivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void OneByteKeyFromAProtectedKey_GivesNoByteAway(string derivation) => BaseKeyProtectionTestCases.Assert_OneByteKeyFromAProtectedKey_GivesNoByteAway(_backend, derivation);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.PrivateSecondKeys), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void PrivateKeyAsTheSecondKey_IsRefused(string row) => BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused(_backend, row);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeysThatMayNotDerive), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeyWithDeriveFalse_IsRefused(string row) => BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, row);
}
