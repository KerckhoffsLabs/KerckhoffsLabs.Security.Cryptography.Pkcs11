using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Costs;

/// <summary>
/// The native calls generating a key costs through <see cref="Pkcs11Session"/>, by policy. After the token creates a
/// key, an inspecting policy may read it back to judge what the token made (the post-check). A policy whose rule
/// cannot refuse a created key, as <see cref="CryptoPolicy.Recommended"/>'s and <see cref="CryptoPolicy.NistApproved"/>'s
/// cannot, is not read for (<c>KeyStrengthRule.JudgesCreatedKeys</c>); <see cref="CryptoPolicy.Cnsa20"/>, which judges
/// every created key's size, is.
/// </summary>
/// <remarks>
/// The <c>C_GetAttributeValue</c> left is the new key's identity read (one call, its label and id being empty), and one
/// <c>CKA_PRIVATE</c> read of a generated pair's public half. A change to either cost updates these pins.
/// </remarks>
[Collection(FakeModuleCollection.Name)]
public sealed class KeyGenerationCallCountTests
{
    [Theory]
    // Before the created-key read was skipped for these policies: AES 2 C_GetAttributeValue, an EC pair 7 (the
    // post-check read both halves, two calls each).
    [InlineData("Recommended", "AES-256", "C_GenerateKey×1, C_GetAttributeValue×1")]
    [InlineData("Recommended", "EC P-384", "C_GenerateKeyPair×1, C_GetAttributeValue×3")]
    [InlineData("NistApproved", "EC P-384", "C_GenerateKeyPair×1, C_GetAttributeValue×3")]
    // The post-check read (one call: the key's type and length) is still made.
    [InlineData("Cnsa20", "AES-256", "C_GenerateKey×1, C_GetAttributeValue×2")]
    // A wrapper around Recommended may judge created keys itself, and the session cannot tell, so it reads them.
    [InlineData("Recommended, wrapped", "EC P-384", "C_GenerateKeyPair×1, C_GetAttributeValue×7")]
    public void Generate(string policyName, string key, string calls)
    {
        ICryptoPolicy policy = policyName switch
        {
            "Cnsa20" => CryptoPolicy.Cnsa20,
            "NistApproved" => CryptoPolicy.NistApproved,
            "Recommended, wrapped" => new Wrapped(CryptoPolicy.Recommended),
            _ => CryptoPolicy.Recommended,
        };
        var token = new ManagedSoftToken { ReportsDefaultAttributes = true };
        using Pkcs11Library library = token.Load(new Pkcs11LibraryOptions { Policy = policy });
        using Pkcs11Session session = ManagedToken.OpenSession(library);

        Assert.Equal(calls, NativeCalls.Of(token, () =>
        {
            if (key == "AES-256")
                session.GenerateAesKey(256).Dispose();
            else
                session.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP384).Dispose();
        }));
    }

    private sealed class Wrapped(ICryptoPolicy inner) : DelegatingCryptoPolicy(inner)
    {
        public override string Name => $"{Inner.Name}+Wrapped";

        public override PolicyDecision Evaluate(PolicyRequest request) => Inner.Evaluate(request);
    }
}
