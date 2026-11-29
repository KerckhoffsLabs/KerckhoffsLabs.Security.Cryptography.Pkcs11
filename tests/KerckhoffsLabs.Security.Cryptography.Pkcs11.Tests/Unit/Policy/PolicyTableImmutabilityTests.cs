using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Catalogue;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Policy;

/// <summary>
/// A built-in policy's tables are shared by every library in the process, so nothing a caller can reach may change
/// them: a change would weaken the policy everywhere at once. Since CP-029 they are plain dictionaries behind
/// <see cref="ReadOnlyTable{TKey, TValue}"/>, not frozen ones, so the copy on each side of a builder is what keeps them
/// apart, and that is what these pin.
/// </summary>
public sealed class PolicyTableImmutabilityTests
{
    private static bool Allowed(ICryptoPolicy p, CKM m, CryptoOperation op)
        => p.Evaluate(new MechanismUseRequest(new Mechanism(m), op)).IsAllowed;

    // ToBuilder copies the built-in's tables into the builder: what the builder then removes or adds, and the policy
    // it builds, leave the built-in as it was.
    [Fact]
    public void ToBuilder_ChangesAndBuilds_LeaveTheBuiltInUnchanged()
    {
        PolicyCatalogue before = CryptoPolicy.Recommended.Catalogue;
        int mechanisms = before.AllowedMechanisms.Count;
        int curves = before.AllowedCurves.Count;
        Assert.True(Allowed(CryptoPolicy.Recommended, CKM.CKM_AES_GCM, CryptoOperation.Encrypt));
        Assert.False(Allowed(CryptoPolicy.Recommended, CKM.CKM_DES3_CBC, CryptoOperation.Encrypt));

        ComposedCryptoPolicy derived = CryptoPolicy.Recommended.ToBuilder("Derived")
            .RemoveMechanism(CKM.CKM_AES_GCM)
            .AllowMechanism(CKM.CKM_DES3_CBC, [CryptoOperation.Encrypt], "Legacy interop, in a test.")
            .Build();

        Assert.False(Allowed(derived, CKM.CKM_AES_GCM, CryptoOperation.Encrypt));
        Assert.True(Allowed(derived, CKM.CKM_DES3_CBC, CryptoOperation.Encrypt));
        Assert.True(Allowed(CryptoPolicy.Recommended, CKM.CKM_AES_GCM, CryptoOperation.Encrypt));
        Assert.False(Allowed(CryptoPolicy.Recommended, CKM.CKM_DES3_CBC, CryptoOperation.Encrypt));
        Assert.Same(before, CryptoPolicy.Recommended.Catalogue);
        Assert.Equal(mechanisms, before.AllowedMechanisms.Count);
        Assert.Equal(curves, before.AllowedCurves.Count);
    }

    // Build copies the builder's tables: a builder changed after Build does not reach the policy it built.
    [Fact]
    public void Build_ThenChangingTheBuilder_LeavesThePolicyUnchanged()
    {
        CryptoPolicyBuilder builder = new CryptoPolicyBuilder("App")
            .AllowMechanism(CKM.CKM_AES_GCM, [CryptoOperation.Encrypt], "AEAD.");
        ComposedCryptoPolicy built = builder.Build();

        builder.RemoveMechanism(CKM.CKM_AES_GCM)
            .AllowMechanism(CKM.CKM_SHA256_HMAC, [CryptoOperation.Sign], "MAC.");

        Assert.True(Allowed(built, CKM.CKM_AES_GCM, CryptoOperation.Encrypt));
        Assert.False(Allowed(built, CKM.CKM_SHA256_HMAC, CryptoOperation.Sign));
        Assert.Single(built.Catalogue.AllowedMechanisms);
    }

    // No table hands out something that can change it: not the table itself, not its key or value views.
    [Fact]
    public void Tables_OfferNoWayToChangeThem()
    {
        PolicyCatalogue catalogue = CryptoPolicy.Recommended.Catalogue;
        CKM someMechanism = catalogue.AllowedMechanisms.Keys.First();

        Assert.IsNotAssignableFrom<IDictionary<CKM, MechanismRule>>(catalogue.AllowedMechanisms);
        Assert.IsNotAssignableFrom<IDictionary<string, string>>(catalogue.AllowedCurves);
        Assert.Throws<NotSupportedException>(() => ((ICollection<CKM>)catalogue.AllowedMechanisms.Keys).Add(CKM.CKM_DES_ECB));
        Assert.Throws<NotSupportedException>(() => ((ICollection<CKM>)catalogue.AllowedMechanisms.Keys).Remove(someMechanism));
        Assert.Throws<NotSupportedException>(() => ((ICollection<MechanismRule>)catalogue.AllowedMechanisms.Values).Clear());
        Assert.True(catalogue.AllowedMechanisms.ContainsKey(someMechanism));
    }

    // The sets behind the mechanism checks are the same kind: read-only, and a copy of what they were built from.
    [Fact]
    public void ReadOnlyHashSet_IsACopy_AndOffersNoWayToChangeIt()
    {
        var source = new List<CKM> { CKM.CKM_SHA256, CKM.CKM_SHA384 };
        ReadOnlyHashSet<CKM> set = ReadOnlyHashSet.Of(source);

        source.Add(CKM.CKM_SHA_1);

        Assert.False(set.Contains(CKM.CKM_SHA_1));
        Assert.Equal(2, set.Count);
        Assert.IsNotAssignableFrom<ISet<CKM>>(set);
        Assert.IsNotAssignableFrom<ICollection<CKM>>(set);
    }
}
