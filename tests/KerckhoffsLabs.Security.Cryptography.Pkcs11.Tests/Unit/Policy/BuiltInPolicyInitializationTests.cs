using System.Reflection;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.BuiltIn;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Policy;

// Every library resolves CryptoPolicy.Recommended at load, which runs CryptoPolicy's type initializer.
// NistApproved and Cnsa20 are built on their own first read instead (CP-031), so an application that
// never names them neither builds their tables nor, under Native AOT, links their definitions.
public sealed class BuiltInPolicyInitializationTests
{
    // Whether a type was initialized is not observable, so this pins the cause: the shared initializer
    // must not call into a definition other than Recommended's.
    [Fact]
    public void CryptoPolicyInitializer_BuildsOnlyRecommended()
    {
        ConstructorInfo initializer = typeof(CryptoPolicy).TypeInitializer!;
        Type[] definitions = [.. LayerDependencies.IlReferences(initializer)
            .OfType<MethodBase>()
            .Select(m => m.DeclaringType!)
            .Where(t => t.Namespace == typeof(RecommendedDefinition).Namespace)
            .Distinct()];

        Assert.Equal([typeof(RecommendedDefinition)], definitions);
    }

    public static TheoryData<string> BuiltInNames() => ["Recommended", "NistApproved", "Cnsa20", "AllowInsecure"];

    [Theory]
    [MemberData(nameof(BuiltInNames))]
    public void BuiltIn_IsOneInstance_WithItsName(string name)
    {
        PropertyInfo property = typeof(CryptoPolicy).GetProperty(name)!;
        var first = (ICryptoPolicy)property.GetValue(null)!;

        Assert.Same(first, property.GetValue(null));
        Assert.Equal(name, first.Name);
    }

    [Fact]
    public async Task LazyBuiltIns_ReadConcurrently_AreOneInstance()
    {
        ComposedCryptoPolicy[] nist = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => CryptoPolicy.NistApproved, TestContext.Current.CancellationToken)));
        ComposedCryptoPolicy[] cnsa = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => CryptoPolicy.Cnsa20, TestContext.Current.CancellationToken)));

        Assert.All(nist, p => Assert.Same(nist[0], p));
        Assert.All(cnsa, p => Assert.Same(cnsa[0], p));
    }
}
