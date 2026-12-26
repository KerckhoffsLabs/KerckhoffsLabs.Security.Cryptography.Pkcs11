using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>Finite-field DH over BouncyHsm — thin wrapper over <see cref="DhDeriveTestCases"/>.</summary>
[Collection("BouncyHsm")]
public sealed class DhDeriveTests_BouncyHsm(BouncyHsmBackendFixture backend)
{
    private readonly BouncyHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(DhDeriveTestCases.Groups), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_TwoKeyPairs_AgreeTheSameSecret(string group) => DhDeriveTestCases.Assert_DhPkcs_TwoKeyPairs_AgreeTheSameSecret(_backend, group);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(DhDeriveTestCases.PeerEncodings), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_ImportedKey_AgreesTheModPowSecret(string encoding) => DhDeriveTestCases.Assert_DhPkcs_ImportedKey_AgreesTheModPowSecret(_backend, encoding);

    [Theory(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    [MemberData(nameof(DhDeriveTestCases.OutOfRangePeers), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_PeerOutOfRange_IsRefused(string peer) => DhDeriveTestCases.Assert_DhPkcs_PeerOutOfRange_IsRefused(_backend, peer);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void X942Dh_TwoKeyPairs_AgreeTheSameSecret() => DhDeriveTestCases.Assert_X942Dh_TwoKeyPairs_AgreeTheSameSecret(_backend);

    [Fact(SkipUnless = nameof(BouncyHsmBackendFixture.BouncyHsmAvailable), SkipType = typeof(BouncyHsmBackendFixture), Skip = "Requires " + nameof(BouncyHsmBackendFixture.BouncyHsmAvailable))]
    public void DhPkcs_SecretWithALeadingZero_KeepsIt() => DhDeriveTestCases.Assert_DhPkcs_SecretWithALeadingZero_KeepsIt(_backend);
}
