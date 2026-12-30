using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Examples;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Examples;

// docs/guide/session-pool.md
internal static partial class ExampleCatalog
{
    private static ExampleCase[] SessionPoolCases() =>
    [
        new(Name(nameof(SessionPoolExamples), nameof(SessionPoolExamples.SignFromManyThreads)), [],
            [CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA], ExampleBackend.SoftHsm2 | ExampleBackend.Kryoptic,
            b =>
            {
                byte[][] messages = [.. Enumerable.Range(0, 32).Select(i => (byte[])[.. Message, (byte)i])];
                byte[][]? signatures = null;
                WithProvisionedKey(b,
                    (s, label) => s.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP256, label, persistOnToken: b.SupportsTokenObjects),
                    label => signatures = SessionPoolExamples.SignFromManyThreads(
                        b.LibraryPath, b.TokenLabel, () => UserPin(b), label, messages),
                    key =>
                    {
                        // Each signature is over its own message, whichever thread made it.
                        using var adapter = new ECDsaPkcs11(key);
                        using ECDsa verifier = ECDsa.Create(adapter.ExportParameters(includePrivateParameters: false));
                        Assert.NotNull(signatures);
                        for (int i = 0; i < messages.Length; i++)
                        {
                            Assert.True(verifier.VerifyData(messages[i], signatures[i], HashAlgorithmName.SHA256), $"message {i}");
                            Assert.False(verifier.VerifyData(messages[(i + 1) % messages.Length], signatures[i], HashAlgorithmName.SHA256));
                        }
                    });
            },
            NeedsUserLogin: true,
            LoadsModule: true),
        new(Name(nameof(SessionPoolExamples), nameof(SessionPoolExamples.MacOnALease)), [typeof(Pkcs11SessionPool), typeof(Pkcs11SessionLease)],
            [CKM.CKM_SHA256_HMAC], ExampleBackend.SoftHsm2 | ExampleBackend.Kryoptic,
            AssertMacOnALease),
    ];

    // The key is a token object where the backend keeps them, and a session object of a session held for the example
    // otherwise (NSS's crypto token), which a bound key may use as long as that session stays open. The pool is the
    // backend's login's, or its slot's on a token without one.
    private static void AssertMacOnALease(IPkcs11Backend backend)
    {
        byte[] raw = RandomNumberGenerator.GetBytes(32);
        using Pkcs11Session keeper = backend.OpenSession();
        using ObjectTemplate template = ObjectTemplate.ForSecretKey(CKK.CKK_GENERIC_SECRET)
            .Label(NewLabel()).OnToken(backend.SupportsTokenObjects).Value(raw).Sign().Verify().Build();
        using Pkcs11Key macKey = keeper.ImportKey(template);
        try
        {
            var options = new Pkcs11SessionPoolOptions { MaxSessions = 2 };
            using Pkcs11Login? login = backend.RequiresUserLogin
                ? backend.Slot.ShareOrLogin(LoginCredential.FromPinSource(() => UserPin(backend)))
                : null;
            using Pkcs11SessionPool pool = login?.CreateSessionPool(options) ?? backend.Slot.CreateSessionPool(options);

            byte[] expected = HMACSHA256.HashData(raw, Message);
            Assert.Equal(expected, SessionPoolExamples.MacOnALease(pool, macKey, Message));
            Assert.Equal(expected, SessionPoolExamples.MacOnALease(pool, macKey, Message));
        }
        finally
        {
            if (backend.SupportsTokenObjects)
                macKey.Destroy();
        }
    }
}
