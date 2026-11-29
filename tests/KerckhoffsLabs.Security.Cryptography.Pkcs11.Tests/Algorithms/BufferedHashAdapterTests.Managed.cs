using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.SoftToken;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

// MD5Pkcs11 and SHA1Pkcs11 are [Obsolete] (broken crypto); they are named here only to hash with them.
#pragma warning disable KLPKCS11001, KLPKCS11002

/// <summary>
/// Every adapter that buffers its input for one token call (the seven digests, MD5 and HMAC) over the
/// in-process <c>ManagedSoftToken</c>: input that makes the buffer grow many times, fed in many chunks, and
/// an instance reused after <see cref="HashAlgorithm.Initialize"/> and after a final, all hash as the BCL does.
/// </summary>
/// <remarks>
/// What the buffer zeroes is checked on the buffer itself (<c>TokenInputBufferTests</c>); this checks that
/// the adapters still hand the token the whole input, and only the current one.
/// </remarks>
[Collection(FakeModuleCollection.Name)]
public sealed class BufferedHashAdapter_Managed
{
    private static readonly byte[] HmacKey = Convert.FromHexString("0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B");

    public static TheoryData<string> Adapters() =>
    [
        "MD5", "SHA1", "SHA256", "SHA384", "SHA512", "SHA3-256", "SHA3-384", "SHA3-512",
        "HMAC-SHA256", "HMAC-SHA512", "HMAC-SHA3-256",
    ];

    [Theory]
    [MemberData(nameof(Adapters))]
    public void ManyChunks_AcrossGrowths_HashAsTheBclDoes(string name) => WithAdapter(name, (hash, oracle) =>
    {
        byte[] data = RandomNumberGenerator.GetBytes(5_000);

        foreach (byte[] chunk in data.Chunk(37))
            hash.TransformBlock(chunk, 0, chunk.Length, null, 0);
        hash.TransformFinalBlock([], 0, 0);

        Assert.Equal(oracle(data), hash.Hash);
    });

    [Theory]
    [MemberData(nameof(Adapters))]
    public void Initialize_DropsWhatWasWritten(string name) => WithAdapter(name, (hash, oracle) =>
    {
        byte[] dropped = RandomNumberGenerator.GetBytes(1_000);
        byte[] data = RandomNumberGenerator.GetBytes(100);
        hash.TransformBlock(dropped, 0, dropped.Length, null, 0);

        hash.Initialize();
        hash.TransformFinalBlock(data, 0, data.Length);

        Assert.Equal(oracle(data), hash.Hash);
    });

    [Theory]
    [MemberData(nameof(Adapters))]
    public void Reuse_AfterAFinal_HashesOnlyTheNewInput(string name) => WithAdapter(name, (hash, oracle) =>
    {
        byte[] first = RandomNumberGenerator.GetBytes(2_000);
        byte[] second = RandomNumberGenerator.GetBytes(10);
        byte[] third = RandomNumberGenerator.GetBytes(700);
        byte[] destination = new byte[hash.HashSize / 8];

        using var secondStream = new MemoryStream(second);

        Assert.Equal(oracle(first), hash.ComputeHash(first));
        Assert.Equal(oracle(second), hash.ComputeHash(secondStream));
        Assert.True(hash.TryComputeHash(third, destination, out int written));
        Assert.Equal(destination.Length, written);
        Assert.Equal(oracle(third), destination);
    });

    private static void WithAdapter(string name, Action<HashAlgorithm, Func<byte[], byte[]>> body)
    {
        Assert.SkipWhen(name.Contains("SHA3-", StringComparison.Ordinal) && !SHA3_256.IsSupported, "The host BCL has no SHA-3.");
        using var library = ManagedToken.NewLibrary();
        using var session = ManagedToken.OpenSession(library);
        // MD5 and SHA-1 need the opt-in; it changes nothing for the others.
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);

        if (name.StartsWith("HMAC-", StringComparison.Ordinal))
        {
            var hashName = new HashAlgorithmName(name["HMAC-".Length..]);
            using var tpl = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET)
                .Label($"hmac-{Guid.NewGuid():N}").Value(HmacKey).Sign().Verify().Build();
            using var key = session.ImportKey(tpl);
            using var hmac = new HMACPkcs11(key, hashName);
            body(hmac, data => CryptographicOperations.HmacData(hashName, HmacKey, data));
            return;
        }

        using HashAlgorithm hash = name switch
        {
            "MD5" => new MD5Pkcs11(session),
            "SHA1" => new SHA1Pkcs11(session),
            "SHA256" => new SHA256Pkcs11(session),
            "SHA384" => new SHA384Pkcs11(session),
            "SHA512" => new SHA512Pkcs11(session),
            "SHA3-256" => new SHA3_256Pkcs11(session),
            "SHA3-384" => new SHA3_384Pkcs11(session),
            "SHA3-512" => new SHA3_512Pkcs11(session),
            _ => throw new ArgumentOutOfRangeException(nameof(name), name, null),
        };
        body(hash, data => CryptographicOperations.HashData(new HashAlgorithmName(name), data));
    }
}
#pragma warning restore KLPKCS11001, KLPKCS11002
