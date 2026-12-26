using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>Finite-field DH over NSS — thin wrapper over <see cref="DhDeriveTestCases"/>.</summary>
[Collection("Nss")]
public sealed class DhDeriveTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(DhDeriveTestCases.Groups), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_TwoKeyPairs_AgreeTheSameSecret(string group) => DhDeriveTestCases.Assert_DhPkcs_TwoKeyPairs_AgreeTheSameSecret(_backend, group);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(DhDeriveTestCases.PeerEncodings), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_ImportedKey_AgreesTheModPowSecret(string encoding) => DhDeriveTestCases.Assert_DhPkcs_ImportedKey_AgreesTheModPowSecret(_backend, encoding);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(DhDeriveTestCases.OutOfRangePeers), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_PeerOutOfRange_IsRefused(string peer) => DhDeriveTestCases.Assert_DhPkcs_PeerOutOfRange_IsRefused(_backend, peer, NssBackendFixture.DhPeerAnswer(peer));

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void X942Dh_TwoKeyPairs_AgreeTheSameSecret() => DhDeriveTestCases.Assert_X942Dh_TwoKeyPairs_AgreeTheSameSecret(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void DhPkcs_SecretWithALeadingZero_KeepsIt() => DhDeriveTestCases.Assert_DhPkcs_SecretWithALeadingZero_KeepsIt(_backend);
}
