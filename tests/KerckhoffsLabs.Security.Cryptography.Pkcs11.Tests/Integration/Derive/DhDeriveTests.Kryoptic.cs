using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>Finite-field DH over Kryoptic — thin wrapper over <see cref="DhDeriveTestCases"/>.</summary>
[Collection("Kryoptic")]
public sealed class DhDeriveTests_Kryoptic(KryopticBackendFixture backend)
{
    private readonly KryopticBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(DhDeriveTestCases.Groups), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_TwoKeyPairs_AgreeTheSameSecret(string group) => DhDeriveTestCases.Assert_DhPkcs_TwoKeyPairs_AgreeTheSameSecret(_backend, group);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(DhDeriveTestCases.PeerEncodings), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_ImportedKey_AgreesTheModPowSecret(string encoding) => DhDeriveTestCases.Assert_DhPkcs_ImportedKey_AgreesTheModPowSecret(_backend, encoding);

    [Theory(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    [MemberData(nameof(DhDeriveTestCases.OutOfRangePeers), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_PeerOutOfRange_IsRefused(string peer) => DhDeriveTestCases.Assert_DhPkcs_PeerOutOfRange_IsRefused(_backend, peer, KryopticBackendFixture.DhPeerAnswer(peer));

    [Fact(SkipUnless = nameof(KryopticBackendFixture.KryopticAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Requires " + nameof(KryopticBackendFixture.KryopticAvailable))]
    public void X942Dh_TwoKeyPairs_AgreeTheSameSecret() => DhDeriveTestCases.Assert_X942Dh_TwoKeyPairs_AgreeTheSameSecret(_backend);

    [Fact(SkipUnless = nameof(KryopticBackendFixture.FfdhLeadingZeroSecretAvailable), SkipType = typeof(KryopticBackendFixture), Skip = "Kryoptic refuses a CKM_DH_PKCS_DERIVE secret that leads with a zero byte with CKR_ATTRIBUTE_VALUE_INVALID")]
    public void DhPkcs_SecretWithALeadingZero_KeepsIt() => DhDeriveTestCases.Assert_DhPkcs_SecretWithALeadingZero_KeepsIt(_backend);
}
