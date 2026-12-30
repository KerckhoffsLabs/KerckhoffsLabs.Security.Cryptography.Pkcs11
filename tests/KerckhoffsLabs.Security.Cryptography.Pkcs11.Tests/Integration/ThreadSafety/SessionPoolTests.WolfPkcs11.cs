using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Session pools over wolfPKCS11 — thin wrapper over <see cref="SessionPoolTestCases"/>.</summary>
[Collection("WolfPkcs11")]
public sealed class SessionPoolTests_WolfPkcs11(WolfPkcs11BackendFixture backend)
{
    private readonly WolfPkcs11BackendFixture _backend = backend;

    // wolfPKCS11 verifies ECDSA through wolfSSL's wc_ecc_verify_hash on the key object's one ecc_key, under a shared
    // (read) lock for a token object and none for a session object. wc_ecc_verify_hash steps through ecc_key.state
    // (decode, verify, result) on that shared key, so a session verifying while another does can find the state past
    // the decode and verify r and s it never decoded: here C_Verify of a changed message answered CKR_FUNCTION_FAILED
    // instead of CKR_SIGNATURE_INVALID on 7 threads of 8. A race, so not pinned by a tripwire: the token signs, and the
    // BCL verifies.
    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce() =>
        SessionPoolTestCases.Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(_backend, verifiesConcurrently: false);

    [Fact(SkipUnless = nameof(WolfPkcs11BackendFixture.WolfPkcs11Available), SkipType = typeof(WolfPkcs11BackendFixture), Skip = "Requires " + nameof(WolfPkcs11BackendFixture.WolfPkcs11Available))]
    public void Pool_HoldsNoMoreSessionsThanTheTokenAllows() =>
        SessionPoolTestCases.Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(_backend);
}
