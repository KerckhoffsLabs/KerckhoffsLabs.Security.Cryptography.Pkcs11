using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Catalogue;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Policy;

// A policy's documented refusals only word a denial, so they are built the first time a denial needs them: building,
// copying or allowing never reads them, and a catalogue reads its source once.
public sealed class PolicyRefusalsLazinessTests
{
    private static readonly DocumentedRefusal Md5Refusal = new("it is cryptographically broken", "SHA256");

    private sealed class CountingSource
    {
        public int Calls;

        public PolicyRefusals Build()
        {
            Interlocked.Increment(ref Calls);
            return new PolicyRefusals
            {
                Mechanisms = new Dictionary<CKM, DocumentedRefusal> { [CKM.CKM_MD5] = Md5Refusal }.ToReadOnlyTable(),
            };
        }
    }

    private static CryptoPolicyBuilder Builder(CountingSource source) => new CryptoPolicyBuilder("App")
        .AllowMechanism(CKM.CKM_AES_GCM, [CryptoOperation.Encrypt], "AEAD.")
        .WithRefusals(source.Build);

    private static PolicyDecision Evaluate(ComposedCryptoPolicy policy, CKM mechanism)
        => policy.Evaluate(new MechanismUseRequest(new Mechanism(mechanism), CryptoOperation.Encrypt));

    [Fact]
    public void BuildingCopyingAndAllowing_NeverReadTheRefusals()
    {
        var source = new CountingSource();
        ComposedCryptoPolicy policy = Builder(source).Build();

        Assert.True(Evaluate(policy, CKM.CKM_AES_GCM).IsAllowed);
        ComposedCryptoPolicy copy = policy.ToBuilder("Copy").RemoveMechanism(CKM.CKM_AES_GCM).Build();

        Assert.Equal(0, source.Calls);
        Assert.NotNull(copy);
    }

    [Fact]
    public void ADenial_ReadsTheSourceOnce_PerCatalogue()
    {
        var source = new CountingSource();
        ComposedCryptoPolicy policy = Builder(source).Build();

        Assert.Equal("CKM_MD5 is not allowed: it is cryptographically broken Use SHA256.", Evaluate(policy, CKM.CKM_MD5).Reason);
        Assert.False(Evaluate(policy, CKM.CKM_MD5).IsAllowed);
        Assert.False(Evaluate(policy, CKM.CKM_DES_CBC).IsAllowed);

        Assert.Equal(1, source.Calls);
    }

    [Fact]
    public void ACopy_SharesTheSource_AndWordsTheSameRefusal()
    {
        var source = new CountingSource();
        ComposedCryptoPolicy copy = Builder(source).Build().ToBuilder("Copy").Build();

        Assert.Equal("CKM_MD5 is not allowed: it is cryptographically broken Use SHA256.", Evaluate(copy, CKM.CKM_MD5).Reason);
    }

    // RemoveMechanism records a removal; a mechanism the source documents keeps its documented refusal, as the
    // builder's TryAdd did before the refusals were lazy.
    [Fact]
    public void ARemovedMechanism_TheSourceDocuments_KeepsItsDocumentedRefusal()
    {
        var source = new CountingSource();
        ComposedCryptoPolicy policy = Builder(source)
            .AllowMechanism(CKM.CKM_MD5, [CryptoOperation.Encrypt], "Test only.")
            .RemoveMechanism(CKM.CKM_MD5)
            .RemoveMechanism(CKM.CKM_AES_GCM)
            .Build();

        Assert.Equal("CKM_MD5 is not allowed: it is cryptographically broken Use SHA256.", Evaluate(policy, CKM.CKM_MD5).Reason);
        Assert.Equal("CKM_AES_GCM is not allowed: This policy removed it from its allow-list.", Evaluate(policy, CKM.CKM_AES_GCM).Reason);
    }

    [Fact]
    public void AllowingARemovedMechanismAgain_ForgetsTheRemoval()
    {
        ComposedCryptoPolicy policy = Builder(new CountingSource())
            .RemoveMechanism(CKM.CKM_AES_GCM)
            .AllowMechanism(CKM.CKM_AES_GCM, [CryptoOperation.Encrypt], "Back.")
            .Build();

        Assert.True(Evaluate(policy, CKM.CKM_AES_GCM).IsAllowed);
        Assert.Empty(policy.Catalogue.RemovedMechanisms);
        Assert.DoesNotContain(CKM.CKM_AES_GCM, policy.Catalogue.DocumentedRefusedMechanisms.Keys);
    }

    // Concurrent first reads may each build, but every reader sees one instance.
    [Fact]
    public void ConcurrentFirstReads_AgreeOnOneInstance()
    {
        ComposedCryptoPolicy policy = Builder(new CountingSource()).Build();
        var seen = new PolicyRefusals[16];

        Parallel.For(0, seen.Length, i => seen[i] = policy.Catalogue.Refusals);

        Assert.All(seen, r => Assert.Same(seen[0], r));
    }

    [Fact]
    public void TheBuiltIns_ShareOneRefusalsInstance_WithTheirCopies()
    {
        PolicyCatalogue builtIn = CryptoPolicy.Recommended.Catalogue;
        PolicyCatalogue copy = CryptoPolicy.Recommended.ToBuilder("App").Build().Catalogue;

        Assert.Same(builtIn.Refusals, copy.Refusals);
        Assert.NotEmpty(builtIn.DocumentedRefusedMechanisms);
    }
}
