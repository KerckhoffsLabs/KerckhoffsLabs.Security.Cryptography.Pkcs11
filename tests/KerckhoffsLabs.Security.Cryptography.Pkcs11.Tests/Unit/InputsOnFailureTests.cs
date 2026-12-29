using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>The helper that puts a case's random inputs into its failure message.</summary>
public sealed class InputsOnFailureTests
{
    [Fact]
    public void AFailure_CarriesTheInputsInHex_AndTheOriginalException()
    {
        var original = new InvalidOperationException("the token said no");

        var ex = Assert.Throws<XunitException>(() =>
            InputsOnFailure.Run(() => throw original, ("iv", [0x00, 0x0A, 0xFF]), ("plaintext", [])));

        Assert.Same(original, ex.InnerException);
        Assert.StartsWith("the token said no", ex.Message);
        Assert.Contains("iv (3 bytes): 000AFF", ex.Message);
        Assert.Contains("plaintext (0 bytes): ", ex.Message);
    }

    [Fact]
    public void ASkip_PassesThroughUnchanged()
    {
        // Caught by hand: Assert.Throws lets xUnit's skip exception through, which would skip this test.
        SkipException? skip = null;
        try
        {
            InputsOnFailure.Run(() => Assert.Skip("not on this token"), ("iv", [0x01]));
        }
        catch (SkipException ex)
        {
            skip = ex;
        }

        Assert.NotNull(skip);
        Assert.DoesNotContain("Inputs:", skip.Message);
    }

    [Fact]
    public void APass_ThrowsNothing() => InputsOnFailure.Run(() => { }, ("iv", [0x01]));

    [Fact]
    public void ALongInput_IsCut()
    {
        string text = InputsOnFailure.Describe(("data", new byte[3000]));

        Assert.Contains("data (3000 bytes): ", text);
        Assert.EndsWith("... (952 more)", text);
        Assert.Contains(new string('0', 2 * 2048) + "...", text);
        Assert.DoesNotContain(new string('0', 2 * 2048 + 1), text);
    }
}
