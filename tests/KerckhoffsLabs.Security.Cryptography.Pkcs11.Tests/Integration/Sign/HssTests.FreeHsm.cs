using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Sign;

/// <summary>HSS (CKM_HSS) over FreeHSM — thin wrapper over <see cref="HssTestCases"/>. FreeHSM verifies HSS signatures from
/// 2.12.0 and makes no HSS key, so the cases that generate one skip on CKM_HSS_KEY_PAIR_GEN.</summary>
[Collection("FreeHsm")]
public sealed class HssTests_FreeHsm(FreeHsmBackendFixture backend)
{
    private readonly FreeHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    [MemberData(nameof(HssTestCases.Rfc8554TestCases), MemberType = typeof(HssTestCases))]
    public void Rfc8554TestCase_Verifies(string name) => HssTestCases.Assert_Hss_Rfc8554TestCase_Verifies(_backend, name);

    [Theory(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    [InlineData(1)]
    [InlineData(2)]
    public void SignVerify_RoundTrips(int levels) => HssTestCases.Assert_Hss_SignVerify_RoundTrips(_backend, levels);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void EachSignature_UsesTheNextOneTimeKey() => HssTestCases.Assert_Hss_EachSignatureUsesTheNextOneTimeKey(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void ExhaustedKey_IsRefused() => HssTestCases.Assert_Hss_ExhaustedKey_IsRefused(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void PrivateKey_IsSensitiveAndUnextractable() => HssTestCases.Assert_Hss_PrivateKey_IsSensitiveAndUnextractable(_backend);

    [Fact(SkipUnless = nameof(FreeHsmBackendFixture.FreeHsmAvailable), SkipType = typeof(FreeHsmBackendFixture), Skip = "Requires " + nameof(FreeHsmBackendFixture.FreeHsmAvailable))]
    public void PrivateKey_CannotBeCopied() => HssTestCases.Assert_Hss_PrivateKey_CannotBeCopied(_backend);
}
