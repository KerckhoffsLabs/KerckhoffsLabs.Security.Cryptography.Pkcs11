using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>Session pools over tpm2-pkcs11 — thin wrapper over <see cref="SessionPoolTestCases"/>.</summary>
[Collection("Tpm2Pkcs11")]
public sealed class SessionPoolTests_Tpm2Pkcs11(Tpm2Pkcs11BackendFixture backend)
{
    private readonly Tpm2Pkcs11BackendFixture _backend = backend;

    // tpm2-pkcs11 signs through the TPM, a few signatures a second over swtpm: fewer operations per thread.
    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce() =>
        SessionPoolTestCases.Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(_backend, operations: 5);

    [Fact(SkipUnless = nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available), SkipType = typeof(Tpm2Pkcs11BackendFixture), Skip = "Requires " + nameof(Tpm2Pkcs11BackendFixture.Tpm2Pkcs11Available))]
    public void Pool_HoldsNoMoreSessionsThanTheTokenAllows() =>
        SessionPoolTestCases.Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(_backend);
}
