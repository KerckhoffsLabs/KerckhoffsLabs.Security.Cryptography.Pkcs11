using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

/// <summary>
/// <c>TrySignData</c> on the RSA, ECDSA and DSA adapters, over the in-process managed token. The signature goes
/// straight into the caller's span (<see cref="Pkcs11Key.TrySign"/>). Where the key fixes its length (an RSA
/// modulus; IEEE P1363 r‖s on a known curve) a shorter destination is refused before the token is asked to sign, which
/// on a device is a full private-key operation. A destination overlapping the data, which the BCL allows, still signs.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class TrySignDataSpanTests_Managed
{
    private static readonly byte[] Data = "the data to sign"u8.ToArray();

    [Fact]
    public void Rsa_IntoTooShortADestination_ReturnsFalse_WithoutSigning()
    {
        var token = new ManagedSoftToken();
        using var library = token.Load();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateRsaSigningKeyPair(modulusBits: 2048);
        using var rsa = new RSAPkcs11(key);
        int signs = token.CallCount("C_SignInit");

        Assert.False(rsa.TrySignData(Data, new byte[255], HashAlgorithmName.SHA256, RSASignaturePadding.Pss, out int written));

        Assert.Equal(0, written);
        Assert.Equal(signs, token.CallCount("C_SignInit"));
    }

    [Fact]
    public void Rsa_IntoAnExactDestination_SignsOnce_AndVerifies()
    {
        var token = new ManagedSoftToken();
        using var library = token.Load();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateRsaSigningKeyPair(modulusBits: 2048);
        using var rsa = new RSAPkcs11(key);
        byte[] destination = new byte[256];
        int signs = token.CallCount("C_Sign");

        Assert.True(rsa.TrySignData(Data, destination, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, out int written));

        Assert.Equal(256, written);
        Assert.Equal(signs + 1, token.CallCount("C_Sign"));
        Assert.True(rsa.VerifyData(Data, destination, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }

    // The BCL lets the signature overwrite the data it signs.
    [Fact]
    public void Rsa_IntoADestinationOverlappingTheData_Signs_AndVerifies()
    {
        using var library = ManagedToken.NewLibrary();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateRsaSigningKeyPair(modulusBits: 2048);
        using var rsa = new RSAPkcs11(key);
        byte[] buffer = new byte[256];
        Data.CopyTo(buffer, 0);

        Assert.True(rsa.TrySignData(buffer.AsSpan(0, Data.Length), buffer, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, out int written));

        Assert.Equal(256, written);
        Assert.True(rsa.VerifyData(Data, buffer, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    // CP-023: the array-returning signs know the signature's length from the key, so they sign into an array of that
    // length in one C_Sign, with no length query before it.
    [Fact]
    public void Rsa_SignDataAndSignHash_MakeOneSignCallEach_AndVerify()
    {
        var token = new ManagedSoftToken();
        using var library = token.Load();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateRsaSigningKeyPair(modulusBits: 2048);
        using var rsa = new RSAPkcs11(key);
        byte[] hash = SHA256.HashData(Data);
        int signs = token.CallCount("C_Sign");

        byte[] fromData = rsa.SignData(Data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Assert.Equal(signs + 1, token.CallCount("C_Sign"));
        byte[] fromHash = rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Assert.Equal(signs + 2, token.CallCount("C_Sign"));

        Assert.Equal(256, fromData.Length);
        Assert.Equal(256, fromHash.Length);
        Assert.True(rsa.VerifyData(Data, fromData, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        Assert.True(rsa.VerifyHash(hash, fromHash, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }

    [Fact]
    public void Ecdsa_SignHash_MakesOneSignCall_AndVerifies()
    {
        var token = new ManagedSoftToken();
        using var library = token.Load();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        using var ecdsa = new ECDsaPkcs11(key);
        byte[] hash = SHA256.HashData(Data);
        int signs = token.CallCount("C_Sign");

        byte[] signature = ecdsa.SignHash(hash);

        Assert.Equal(signs + 1, token.CallCount("C_Sign"));
        Assert.Equal(64, signature.Length);
        Assert.True(ecdsa.VerifyHash(hash, signature));
    }

    [Fact]
    public void Ecdsa_IntoTooShortADestination_ReturnsFalse_WithoutSigning()
    {
        var token = new ManagedSoftToken();
        using var library = token.Load();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        using var ecdsa = new ECDsaPkcs11(key);
        int signs = token.CallCount("C_SignInit");

        Assert.False(ecdsa.TrySignData(Data, new byte[63], HashAlgorithmName.SHA256, out int written));

        Assert.Equal(0, written);
        Assert.Equal(signs, token.CallCount("C_SignInit"));
    }

    [Fact]
    public void Ecdsa_IntoAnExactDestination_Signs_AndVerifies()
    {
        using var library = ManagedToken.NewLibrary();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        using var ecdsa = new ECDsaPkcs11(key);
        byte[] destination = new byte[64];

        Assert.True(ecdsa.TrySignData(Data, destination, HashAlgorithmName.SHA256, out int written));

        Assert.Equal(64, written);
        Assert.True(ecdsa.VerifyData(Data, destination, HashAlgorithmName.SHA256));
    }

    [Fact]
    public void Ecdsa_IntoADestinationOverlappingTheData_Signs_AndVerifies()
    {
        using var library = ManagedToken.NewLibrary();
        using var session = ManagedToken.OpenSession(library);
        using var key = session.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP256);
        using var ecdsa = new ECDsaPkcs11(key);
        byte[] buffer = new byte[64];
        Data.CopyTo(buffer, 0);

        Assert.True(ecdsa.TrySignData(buffer.AsSpan(0, Data.Length), buffer, HashAlgorithmName.SHA256, out int written));

        Assert.Equal(64, written);
        Assert.True(ecdsa.VerifyData(Data, buffer, HashAlgorithmName.SHA256));
    }
}
