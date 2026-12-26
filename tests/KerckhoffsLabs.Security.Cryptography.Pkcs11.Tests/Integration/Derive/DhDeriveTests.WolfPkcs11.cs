using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>Finite-field DH over wolfPKCS11 — thin wrapper over <see cref="DhDeriveTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class DhDeriveTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(DhDeriveTestCases.Groups), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_TwoKeyPairs_AgreeTheSameSecret(string group) => DhDeriveTestCases.Assert_DhPkcs_TwoKeyPairs_AgreeTheSameSecret(_backend, group);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(DhDeriveTestCases.PeerEncodings), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_ImportedKey_AgreesTheModPowSecret(string encoding) => DhDeriveTestCases.Assert_DhPkcs_ImportedKey_AgreesTheModPowSecret(_backend, encoding);

    [Theory(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    [MemberData(nameof(DhDeriveTestCases.OutOfRangePeers), MemberType = typeof(DhDeriveTestCases))]
    public void DhPkcs_PeerOutOfRange_IsRefused(string peer) => DhDeriveTestCases.Assert_DhPkcs_PeerOutOfRange_IsRefused(_backend, peer, WolfPkcs11BackendFixture.DhPeerAnswer(peer));

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void X942Dh_TwoKeyPairs_AgreeTheSameSecret() => DhDeriveTestCases.Assert_X942Dh_TwoKeyPairs_AgreeTheSameSecret(_backend);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void DhPkcs_SecretWithALeadingZero_KeepsIt() => DhDeriveTestCases.Assert_DhPkcs_SecretWithALeadingZero_KeepsIt(_backend);
}
