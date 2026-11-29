using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;

/// <summary>
/// Which path the AEAD adapters take on a PKCS#11 v3 module (CP-028). The v2.40 single-part path,
/// <c>C_EncryptInit</c> and <c>C_Encrypt</c>, is two round trips; the v3.0 message API,
/// <c>C_MessageEncryptInit</c>, <c>C_EncryptMessage</c> and <c>C_MessageEncryptFinal</c>, is three. The
/// adapters try the classic path first, and take the message API only when the module refuses the classic
/// mechanism (<c>CKR_MECHANISM_INVALID</c> or <c>CKR_FUNCTION_NOT_SUPPORTED</c>) before anything was written.
/// A failed tag check never falls back. The fake's cipher is the identity, and its policy reads no keys, so
/// only the path's own calls are counted.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class AeadPathSelectionTests
{
    private const int TagSize = 16;
    private static readonly byte[] Nonce = new byte[12];
    private static readonly byte[] Payload = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];

    public static TheoryData<string> Adapters => ["AES-GCM", "AES-CCM", "ChaCha20-Poly1305"];

    [Theory]
    [MemberData(nameof(Adapters))]
    public void BothPaths_Encrypt_TakesTheTwoCallClassicPath(string adapter)
    {
        using var module = new IdentityAeadMessageModule { ImplementsClassic = true };

        string calls = Calls(module, adapter, (aead, key) => aead.Encrypt(Payload, new byte[Payload.Length], new byte[TagSize]));

        Assert.Equal("C_Encrypt×1, C_EncryptInit×1", calls);
    }

    [Theory]
    [MemberData(nameof(Adapters))]
    public void BothPaths_Decrypt_TakesTheTwoCallClassicPath(string adapter)
    {
        using var module = new IdentityAeadMessageModule { ImplementsClassic = true };
        byte[] plaintext = new byte[Payload.Length];

        string calls = Calls(module, adapter, (aead, key) => aead.Decrypt(Payload, new byte[TagSize], plaintext));

        Assert.Equal("C_Decrypt×1, C_DecryptInit×1", calls);
        Assert.Equal(Payload, plaintext);
    }

    // The message API was three calls each way, which is what a module that refuses the classic mechanism still
    // costs, plus the refused init.
    [Theory]
    [MemberData(nameof(Adapters))]
    public void ClassicRefused_TakesTheMessageApi(string adapter)
    {
        using var module = new IdentityAeadMessageModule();
        byte[] ciphertext = new byte[Payload.Length];
        byte[] plaintext = new byte[Payload.Length];

        string encrypt = "";
        string decrypt = "";
        Calls(module, adapter, (aead, key) =>
        {
            encrypt = NativeCalls.Of(module, () => aead.Encrypt(Payload, ciphertext, new byte[TagSize]));
            decrypt = NativeCalls.Of(module, () => aead.Decrypt(ciphertext, new byte[TagSize], plaintext));
        });

        Assert.Equal("C_EncryptInit×1, C_EncryptMessage×1, C_MessageEncryptFinal×1, C_MessageEncryptInit×1", encrypt);
        Assert.Equal("C_DecryptInit×1, C_DecryptMessage×1, C_MessageDecryptFinal×1, C_MessageDecryptInit×1", decrypt);
        Assert.Equal(Payload, plaintext);
    }

    // A failed tag check on the classic path is the answer: it is reported as the BCL reports it, the caller's
    // plaintext is cleared, and the message API is not tried, which would decrypt the same forgery again.
    [Theory]
    [MemberData(nameof(Adapters))]
    public void ClassicTagFailure_IsReported_WithoutTryingTheMessageApi(string adapter)
    {
        using var module = new IdentityAeadMessageModule { ImplementsClassic = true, DecryptFailsWith = CKR.CKR_AEAD_DECRYPT_FAILED };
        byte[] plaintext = new byte[Payload.Length];
        plaintext.AsSpan().Fill(0xA5);

        string calls = Calls(module, adapter, (aead, key) =>
            Assert.Throws<AuthenticationTagMismatchException>(() => aead.Decrypt(Payload, new byte[TagSize], plaintext)));

        Assert.Equal("C_Decrypt×1, C_DecryptInit×1", calls);
        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    // Any other classic failure propagates as well: only a refused mechanism means "use the message API".
    [Theory]
    [MemberData(nameof(Adapters))]
    public void ClassicDeviceError_Propagates_WithoutTryingTheMessageApi(string adapter)
    {
        using var module = new IdentityAeadMessageModule { ImplementsClassic = true, DecryptFailsWith = CKR.CKR_DEVICE_ERROR };

        string calls = Calls(module, adapter, (aead, key) =>
        {
            var ex = Assert.ThrowsAny<Exceptions.Pkcs11Exception>(() => aead.Decrypt(Payload, new byte[TagSize], new byte[Payload.Length]));
            Assert.Equal(CKR.CKR_DEVICE_ERROR, ex.ReturnValue);
        });

        Assert.Equal("C_Decrypt×1, C_DecryptInit×1", calls);
    }

    // A module without the message API is unchanged: the classic path, and its errors, as before.
    [Theory]
    [MemberData(nameof(Adapters))]
    public void NoMessageApi_ClassicRefusal_Propagates(string adapter)
    {
        using var module = new RefusingClassicModule();

        Calls(module, adapter, (aead, key) =>
        {
            var ex = Assert.ThrowsAny<Exceptions.Pkcs11Exception>(() => aead.Encrypt(Payload, new byte[Payload.Length], new byte[TagSize]));
            Assert.Equal(CKR.CKR_MECHANISM_INVALID, ex.ReturnValue);
            Assert.False(key.SupportsMessageApi);
        });
    }

    private static string Calls(IdentityAeadModule module, string adapter, Action<Aead, Pkcs11Key> body)
    {
        string calls = "";
        CKK keyType = adapter == "ChaCha20-Poly1305" ? CKK.CKK_CHACHA20 : CKK.CKK_AES;
        module.WithKey(keyType, key =>
        {
            Aead aead = Aead.For(adapter, key);
            try
            {
                calls = NativeCalls.Of(module, () => body(aead, key));
            }
            finally
            {
                aead.Dispose();
            }
        });
        return calls;
    }

    // The three adapters behind one shape, with this class's nonce and no associated data.
    private abstract class Aead : IDisposable
    {
        public abstract void Encrypt(byte[] plaintext, byte[] ciphertext, byte[] tag);

        public abstract void Decrypt(byte[] ciphertext, byte[] tag, byte[] plaintext);

        public abstract void Dispose();

        public static Aead For(string adapter, Pkcs11Key key) => adapter switch
        {
            "AES-GCM" => new Gcm(new AesGcmPkcs11(key, TagSize)),
            "AES-CCM" => new Ccm(new AesCcmPkcs11(key, TagSize)),
            "ChaCha20-Poly1305" => new ChaCha(new ChaCha20Poly1305Pkcs11(key)),
            _ => throw new ArgumentOutOfRangeException(nameof(adapter), adapter, null),
        };

        private sealed class Gcm(AesGcmPkcs11 inner) : Aead
        {
            public override void Encrypt(byte[] plaintext, byte[] ciphertext, byte[] tag) => inner.Encrypt(Nonce, plaintext, ciphertext, tag);
            public override void Decrypt(byte[] ciphertext, byte[] tag, byte[] plaintext) => inner.Decrypt(Nonce, ciphertext, tag, plaintext);
            public override void Dispose() => inner.Dispose();
        }

        private sealed class Ccm(AesCcmPkcs11 inner) : Aead
        {
            public override void Encrypt(byte[] plaintext, byte[] ciphertext, byte[] tag) => inner.Encrypt(Nonce, plaintext, ciphertext, tag);
            public override void Decrypt(byte[] ciphertext, byte[] tag, byte[] plaintext) => inner.Decrypt(Nonce, ciphertext, tag, plaintext);
            public override void Dispose() => inner.Dispose();
        }

        private sealed class ChaCha(ChaCha20Poly1305Pkcs11 inner) : Aead
        {
            public override void Encrypt(byte[] plaintext, byte[] ciphertext, byte[] tag) => inner.Encrypt(Nonce, plaintext, ciphertext, tag);
            public override void Decrypt(byte[] ciphertext, byte[] tag, byte[] plaintext) => inner.Decrypt(Nonce, ciphertext, tag, plaintext);
            public override void Dispose() => inner.Dispose();
        }
    }

    // A v2.40 module (no message API) that does not implement the mechanism.
    private sealed class RefusingClassicModule : IdentityAeadModule
    {
        protected override CKR C_EncryptInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key)
            => CKR.CKR_MECHANISM_INVALID;
    }
}
