using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>Finite-field DH over SoftHSM2 — thin wrapper over <see cref="DhDeriveTestCases"/>.</summary>
[Collection("SoftHsm")]
public sealed class DhDeriveTests_SoftHsm(SoftHsmBackendFixture backend)
{
    private readonly SoftHsmBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(DhDeriveTestCases.Groups), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_TwoKeyPairs_AgreeTheSameSecret(string group) => DhDeriveTestCases.Assert_DhPkcs_TwoKeyPairs_AgreeTheSameSecret(_backend, group);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(DhDeriveTestCases.PeerEncodings), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_ImportedKey_AgreesTheModPowSecret(string encoding) => DhDeriveTestCases.Assert_DhPkcs_ImportedKey_AgreesTheModPowSecret(_backend, encoding);

    [Theory(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    [MemberData(nameof(DhDeriveTestCases.OutOfRangePeers), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_PeerOutOfRange_IsRefused(string peer) => DhDeriveTestCases.Assert_DhPkcs_PeerOutOfRange_IsRefused(_backend, peer, SoftHsmBackendFixture.DhPeerAnswer(peer));

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void X942Dh_TwoKeyPairs_AgreeTheSameSecret() => DhDeriveTestCases.Assert_X942Dh_TwoKeyPairs_AgreeTheSameSecret(_backend);

    [Fact(SkipUnless = nameof(SoftHsmBackendFixture.SoftHsmAvailable), SkipType = typeof(SoftHsmBackendFixture), Skip = "Requires " + nameof(SoftHsmBackendFixture.SoftHsmAvailable))]
    public void DhPkcs_SecretWithALeadingZero_KeepsIt() => DhDeriveTestCases.Assert_DhPkcs_SecretWithALeadingZero_KeepsIt(_backend);
}
