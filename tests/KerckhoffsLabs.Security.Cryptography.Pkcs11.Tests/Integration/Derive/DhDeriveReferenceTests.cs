namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Derive;

/// <summary>The groups and peer values <see cref="DhDeriveTestCases"/> sends, against their RFCs.</summary>
[NoBackendCollection("Checks the managed DH constants only; touches no module.")]
public sealed class DhDeriveReferenceTests
{
    [Fact]
    public void References_AreTheRfcGroups() => DhDeriveTestCases.Assert_References_AreTheRfcGroups();
}
