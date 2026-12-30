using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// The tripwire of every module-behaviour fact the library detects or learns: each backend's fixture declares, as a
/// <see cref="Pkcs11ModuleBehavior"/>, what its module resolves to, and this case makes the calls that resolve each
/// fact and asserts <see cref="Pkcs11Library.EffectiveModuleBehavior"/> against the declaration. A vendor that fixes
/// a quirk changes what is learned or detected, and fails the case, where the workaround would otherwise go on
/// silently. The declarations also render the matrix in <c>docs/guide/module-behavior.md</c>
/// (<see cref="Unit.Docs.ModuleBehaviorDocsAreCurrentTests"/>).
/// </summary>
/// <remarks>
/// A declared <see langword="null"/> (or <see cref="Pbkdf2ParametersLayout.Detect"/>) is a fact the backend leaves
/// unresolved: it does not list the mechanism, or runs it only through the message API, which the fact does not
/// concern. <see cref="Pkcs11ModuleBehavior.GcmSendsIvBits"/> is always resolved, from the interface bound.
/// </remarks>
internal static class ModuleBehaviorTestCases
{
    /// <param name="backend">The backend, fresh enough that nothing has resolved a learned fact on it yet.</param>
    /// <param name="declared">What its fixture declares the library resolves on it.</param>
    /// <param name="aesGcmWorks">
    /// <see langword="false"/> for a module that advertises <c>CKM_AES_GCM</c> but cannot run it (NSS before 3.52), so the
    /// decrypt-buffer fact is left unexercised there; it must then not be declared.
    /// </param>
    internal static void Assert_ResolvesTheDeclaredBehavior(IPkcs11Backend backend, Pkcs11ModuleBehavior declared, bool aesGcmWorks = true)
    {
        Pkcs11Library library = backend.Library;
        ulong slot = (ulong)backend.SlotId;

        ResolveChaCha20Poly1305(backend, declared);
        ResolveMlKem(backend, declared);
        ResolveDecryptWantsInputSizedOutput(backend, declared, aesGcmWorks);
        ResolvePbkdf2(backend, declared);

        Pkcs11EffectiveModuleBehavior effective = library.EffectiveModuleBehavior;
        TestContext.Current.SendDiagnosticMessage(
            $"{backend.GetType().Name}: GcmSendsIvBits={effective.GcmSendsIvBits}; ChaCha20Poly1305NonceLengthInBits={effective.ChaCha20Poly1305NonceLengthInBits}; "
            + $"MlKemDecapsulateTemplateIncludesValueLen={effective.MlKemDecapsulateTemplateIncludesValueLen}; "
            + $"DecryptWantsInputSizedOutput(AES-GCM)={effective.GetDecryptWantsInputSizedOutput(slot, CKM.CKM_AES_GCM)}; "
            + $"Pbkdf2ParametersLayout={effective.GetPbkdf2ParametersLayout(slot)}");

        Assert.Equal(Pkcs11ModuleBehavior.Default, effective.Configured);
        Assert.Equal(new Pkcs11ModuleFact<bool>(Assert.IsType<bool>(declared.GcmSendsIvBits), Pkcs11ModuleBehaviorSource.Detected),
            effective.GcmSendsIvBits);
        Assert.Equal(Learned(declared.ChaCha20Poly1305NonceLengthInBits), effective.ChaCha20Poly1305NonceLengthInBits);
        Assert.Equal(Learned(declared.MlKemDecapsulateTemplateIncludesValueLen), effective.MlKemDecapsulateTemplateIncludesValueLen);
        Assert.Equal(Learned(declared.DecryptWantsInputSizedOutput), effective.GetDecryptWantsInputSizedOutput(slot, CKM.CKM_AES_GCM));
        Assert.Equal(
            declared.Pbkdf2ParametersLayout == Pbkdf2ParametersLayout.Detect
                ? default
                : new Pkcs11ModuleFact<Pbkdf2ParametersLayout>(declared.Pbkdf2ParametersLayout, Pkcs11ModuleBehaviorSource.Detected),
            effective.GetPbkdf2ParametersLayout(slot));
    }

    private static Pkcs11ModuleFact<bool> Learned(bool? declared)
        => declared is bool value ? new(value, Pkcs11ModuleBehaviorSource.Learned) : default;

    // A declared fact needs the mechanism that resolves it: one declared for a backend that does not list it is a
    // declaration that has gone stale, not a fact to skip.
    private static bool Exercisable(IPkcs11Backend backend, bool supported, bool declared, string fact)
    {
        Assert.True(supported || !declared, $"{fact} is declared for a backend that cannot resolve it.");
        return supported;
    }

    private static void ResolveChaCha20Poly1305(IPkcs11Backend backend, Pkcs11ModuleBehavior declared)
    {
        if (!Exercisable(backend, backend.Supports(CKM.CKM_CHACHA20_POLY1305) && backend.Supports(CKM.CKM_CHACHA20_KEY_GEN),
            declared.ChaCha20Poly1305NonceLengthInBits is not null, nameof(Pkcs11ModuleBehavior.ChaCha20Poly1305NonceLengthInBits)))
            return;

        using var session = backend.OpenSession();
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_CHACHA20).ValueLen(32).Encrypt().Decrypt().OnToken(false).Build();
        using var key = session.GenerateKey(new Mechanism(CKM.CKM_CHACHA20_KEY_GEN), template);
        using var chacha = new ChaCha20Poly1305Pkcs11(key);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        chacha.Encrypt(RandomNumberGenerator.GetBytes(12), plaintext, ciphertext, tag);
        key.Destroy();
    }

    private static void ResolveMlKem(IPkcs11Backend backend, Pkcs11ModuleBehavior declared)
    {
        if (!Exercisable(backend, backend.SupportsMlKem, declared.MlKemDecapsulateTemplateIncludesValueLen is not null,
            nameof(Pkcs11ModuleBehavior.MlKemDecapsulateTemplateIncludesValueLen)))
            return;

        using var session = backend.OpenSession();
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var pub = ObjectTemplate.ForPublicKey(CKK.CKK_ML_KEM).Attribute(CKA.CKA_ENCAPSULATE, true)
            .Attribute(CKA.CKA_PARAMETER_SET, (ulong)CkpMlKem.CKP_ML_KEM_768).OnToken(false).Build();
        using var priv = ObjectTemplate.ForPrivateKey(CKK.CKK_ML_KEM).Attribute(CKA.CKA_DECAPSULATE, true).OnToken(false).Build();
        using var key = session.GenerateKeyPair(new Mechanism(CKM.CKM_ML_KEM_KEY_PAIR_GEN), pub, priv);
        using var mlkem = new MLKemPkcs11(key);
        mlkem.Encapsulate(out byte[] ciphertext, out byte[] secret);
        Assert.Equal(secret, mlkem.Decapsulate(ciphertext));
        key.Destroy();
    }

    // An AES-GCM decryption into a buffer exactly the plaintext's length, shorter than the ciphertext and tag C_Decrypt
    // is given: a module that sizes its output from its input asks for more.
    private static void ResolveDecryptWantsInputSizedOutput(IPkcs11Backend backend, Pkcs11ModuleBehavior declared, bool aesGcmWorks)
    {
        if (!Exercisable(backend, aesGcmWorks && backend.Supports(CKM.CKM_AES_GCM) && backend.Supports(CKM.CKM_AES_KEY_GEN),
            declared.DecryptWantsInputSizedOutput is not null, nameof(Pkcs11ModuleBehavior.DecryptWantsInputSizedOutput)))
            return;

        using var session = backend.OpenSession();
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES).ValueLen(32).Encrypt().Decrypt().OnToken(false).Build();
        using var key = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template);
        using var gcm = new AesGcmPkcs11(key, 16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        gcm.Encrypt(nonce, plaintext, ciphertext, tag);
        byte[] decrypted = new byte[plaintext.Length];
        gcm.Decrypt(nonce, ciphertext, tag, decrypted);
        Assert.Equal(plaintext, decrypted);
        key.Destroy();
    }

    // The layout is detected while the parameter is built, before C_GenerateKey: a module that then refuses the PRF
    // or the iteration count has still had it decided.
    private static void ResolvePbkdf2(IPkcs11Backend backend, Pkcs11ModuleBehavior declared)
    {
        if (!Exercisable(backend, backend.Supports(CKM.CKM_PKCS5_PBKD2),
            declared.Pbkdf2ParametersLayout != Pbkdf2ParametersLayout.Detect, nameof(Pkcs11ModuleBehavior.Pbkdf2ParametersLayout)))
            return;

        using var session = backend.OpenSession();
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        try
        {
            _ = Rfc2898DeriveBytesPkcs11.Pbkdf2(session, "module-behaviour"u8.ToArray(), RandomNumberGenerator.GetBytes(16),
                1000, HashAlgorithmName.SHA256, 32);
        }
        catch (Pkcs11Exception ex) when (ex.Method == "C_GenerateKey")
        {
            TestContext.Current.SendDiagnosticMessage($"PBKDF2 refused after its layout was decided: {ex.ReturnValue}");
        }
    }
}
