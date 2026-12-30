using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

// This file builds the very mechanisms the secure-by-default policy gates: it sits on the
// enforcement side of the check (the session's crypto policy check rejects them at the point of
// use unless the session's crypto policy permits it), whereas KLPKCS11009 exists to warn a *caller* who selects one.
#pragma warning disable KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned <see cref="Aes"/> implementation backed by a PKCS#11 token's AES block-cipher
/// mechanisms (<c>CKM_AES_CBC</c> / <c>CKM_AES_CBC_PAD</c> / <c>CKM_AES_ECB</c>), analogous to the
/// framework's <c>AesCng</c> (which is backed by Windows CNG). The key never enters managed memory —
/// this wraps a token-resident <see cref="Pkcs11Key"/> and does NOT take ownership of it.
/// </summary>
/// <remarks>
/// <para>
/// CBC, ECB and CFB provide confidentiality only, not integrity — they are malleable and (for CBC)
/// padding-oracle prone. <b>All of them are gated by the secure-defaults policy</b>: every operation
/// throws <c>CryptoPolicyViolationException</c> unless the wrapped key's session's
/// <see cref="Pkcs11Session.Policy"/> permits it. Prefer authenticated encryption — <see cref="AesGcmPkcs11"/> or
/// <see cref="AesCcmPkcs11"/>; this type exists only for legacy/interop scenarios.
/// </para>
/// <para>
/// Supported modes (on the token, once permitted by the session's policy):
/// <list type="bullet">
/// <item>CBC — <see cref="SymmetricAlgorithm.EncryptCbc(byte[], byte[], PaddingMode)"/> / <c>DecryptCbc</c>
/// with <see cref="PaddingMode.PKCS7"/> (→ <c>CKM_AES_CBC_PAD</c>) or <see cref="PaddingMode.None"/>
/// (→ <c>CKM_AES_CBC</c>, block-aligned input).</item>
/// <item>ECB — <c>EncryptEcb</c> / <c>DecryptEcb</c> with <see cref="PaddingMode.None"/> (→ <c>CKM_AES_ECB</c>).</item>
/// <item>CFB — <c>EncryptCfb</c> / <c>DecryptCfb</c> with feedback size 128 (→ <c>CKM_AES_CFB128</c>) or
/// 8 (→ <c>CKM_AES_CFB8</c>), <see cref="PaddingMode.None"/>, input a whole number of feedback-size
/// segments (as the BCL requires; a partial CFB128 segment throws <see cref="CryptographicException"/>).
/// Requires a token that implements CFB (SoftHSM does not).</item>
/// </list>
/// Empty input that yields empty output (any decryption, or unpadded encryption) is a no-op returned
/// without touching the token; empty plaintext with PKCS7 must emit a padding block, so it is sent to
/// the token (which must support empty-input <c>CKM_AES_CBC_PAD</c> — SoftHSM, for example, does not).
/// </para>
/// <para>
/// NOT supported (a token key is not extractable, so the streaming/managed-key contract of
/// <see cref="SymmetricAlgorithm"/> does not apply): <see cref="CreateEncryptor(byte[], byte[])"/> /
/// <see cref="CreateDecryptor(byte[], byte[])"/> (no <see cref="ICryptoTransform"/>),
/// <see cref="GenerateKey"/> (generate via <c>Pkcs11Session</c> instead), the <see cref="Key"/>
/// property, OFB/CTS/CTR modes, CFB feedback sizes other than 8/128, and non-PKCS7/None padding.
/// These throw <see cref="NotSupportedException"/>.
/// </para>
/// </remarks>
public sealed class AesPkcs11 : Aes
{
    private readonly Pkcs11Key _key;

    /// <summary>
    /// Wraps a token-resident AES key. Borrowed — disposing this instance does not dispose the key.
    /// </summary>
    /// <param name="key">A PKCS#11 key whose <see cref="Pkcs11Key.KeyType"/> is <see cref="CKK.CKK_AES"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not an AES key.</exception>
    public AesPkcs11(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeyType != CKK.CKK_AES)
            throw new ArgumentException($"Expected an AES key, got {key.KeyType}.", nameof(key));
        _key = key;

        // The token key's size, and only that size, when the token reports it; otherwise the Aes base
        // constructor's 256 and AES range stay. BlockSize stays 128.
        if (SecretKeySize.TryReadBits(key, bytes => bytes is 16 or 24 or 32) is int bits)
        {
            KeySizeValue = bits;
            LegalKeySizesValue = SecretKeySize.Only(bits);
        }
    }


    /// <inheritdoc/>
    protected override bool TryEncryptCbcCore(
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> iv, Span<byte> destination, PaddingMode paddingMode, out int bytesWritten)
        => RunBlock(CbcMechanism(iv, paddingMode), encrypt: true, plaintext, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override bool TryDecryptCbcCore(
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> iv, Span<byte> destination, PaddingMode paddingMode, out int bytesWritten)
        => RunBlock(CbcMechanism(iv, paddingMode), encrypt: false, ciphertext, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override bool TryEncryptEcbCore(
        ReadOnlySpan<byte> plaintext, Span<byte> destination, PaddingMode paddingMode, out int bytesWritten)
        => RunBlock(EcbMechanism(paddingMode), encrypt: true, plaintext, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override bool TryDecryptEcbCore(
        ReadOnlySpan<byte> ciphertext, Span<byte> destination, PaddingMode paddingMode, out int bytesWritten)
        => RunBlock(EcbMechanism(paddingMode), encrypt: false, ciphertext, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override bool TryEncryptCfbCore(
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> iv, Span<byte> destination, PaddingMode paddingMode, int feedbackSizeInBits, out int bytesWritten)
        => RunBlock(CfbMechanism(iv, paddingMode, feedbackSizeInBits, plaintext.Length), encrypt: true, plaintext, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override bool TryDecryptCfbCore(
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> iv, Span<byte> destination, PaddingMode paddingMode, int feedbackSizeInBits, out int bytesWritten)
        => RunBlock(CfbMechanism(iv, paddingMode, feedbackSizeInBits, ciphertext.Length), encrypt: false, ciphertext, destination, out bytesWritten);

    // -----------------------------------------------------------------------
    // Key wrap with padding (RFC 5649): one CKM_AES_KEY_WRAP_KWP operation on the token
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <remarks>
    /// Wraps with the token's <c>CKM_AES_KEY_WRAP_KWP</c> in one encryption, which the built-in policies
    /// allow. The base class instead runs RFC 5649 in managed code over raw AES-ECB block operations,
    /// which the policy judges, and <c>Recommended</c> refuses, as ECB; that remains the path for a token
    /// that does not advertise the mechanism, or advertises it without <c>CKF_ENCRYPT</c> (for
    /// <c>C_WrapKey</c> only, as Craton HSM does).
    /// </remarks>
    protected override void EncryptKeyWrapPaddedCore(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (!_key.SupportsMechanism(CKM.CKM_AES_KEY_WRAP_KWP, CKF.CKF_ENCRYPT))
        {
            base.EncryptKeyWrapPaddedCore(source, destination);
            return;
        }

        byte[] wrapped = _key.Encrypt(new Mechanism(CKM.CKM_AES_KEY_WRAP_KWP), source);
        if (wrapped.Length != destination.Length)
            throw ModuleOutput.WrongLength("C_Encrypt", "AES key wrap", wrapped.Length, destination.Length);
        wrapped.CopyTo(destination);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// <para>
    /// Unwraps with the token's <c>CKM_AES_KEY_WRAP_KWP</c>, as <see cref="EncryptKeyWrapPaddedCore"/>
    /// wraps. A ciphertext whose integrity check fails throws <see cref="CryptographicException"/>, as the
    /// BCL does, with the token's error as the inner exception, when the token reports the failure as
    /// <see cref="CKR.CKR_ENCRYPTED_DATA_INVALID"/> or <see cref="CKR.CKR_ENCRYPTED_DATA_LEN_RANGE"/> (NSS
    /// does). A token whose mechanism lacks <c>CKF_DECRYPT</c> unwraps through the base class, judged as ECB.
    /// </para>
    /// <para>
    /// Kryoptic reports a failed integrity check as <see cref="CKR.CKR_DEVICE_ERROR"/>, the code it gives
    /// any failure of the unwrap underneath. That code is deliberately not mapped, as the AEAD adapters
    /// (<see cref="AesGcmPkcs11"/>, <see cref="AesCcmPkcs11"/>) do not map it for a failed tag check:
    /// nothing tells it apart from a
    /// genuine module fault, and reporting a fault as tampering would mislead the caller. On such a token
    /// the ciphertext is still refused, as the token's <see cref="Pkcs11Exception"/>, which is a
    /// <see cref="CryptographicException"/> too.
    /// </para>
    /// </remarks>
    protected override int DecryptKeyWrapPaddedCore(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (!_key.SupportsMechanism(CKM.CKM_AES_KEY_WRAP_KWP, CKF.CKF_DECRYPT))
            return base.DecryptKeyWrapPaddedCore(source, destination);

        byte[] unwrapped;
        try
        {
            unwrapped = _key.Decrypt(new Mechanism(CKM.CKM_AES_KEY_WRAP_KWP), source);
        }
        catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_ENCRYPTED_DATA_INVALID or CKR.CKR_ENCRYPTED_DATA_LEN_RANGE)
        {
            throw new CryptographicException("The key wrap's integrity check failed.", ex);
        }

        try
        {
            if (unwrapped.Length > destination.Length)
                throw ModuleOutput.Exceeds("C_Decrypt", "unwrapped key", unwrapped.Length, destination.Length);
            unwrapped.CopyTo(destination);
            return unwrapped.Length;
        }
        finally
        {
            // The unwrapped key material: the caller receives it through destination.
            CryptographicOperations.ZeroMemory(unwrapped);
        }
    }

    private bool RunBlock(Mechanism mechanism, bool encrypt, ReadOnlySpan<byte> input, Span<byte> destination, out int bytesWritten)
    {
        // Empty input skips the token where it can (some reject an empty C_Encrypt / C_Decrypt buffer). Tokens
        // disagree on padded decryption of nothing (NSS answers CKR_ENCRYPTED_DATA_LEN_RANGE), and returning empty
        // would accept a ciphertext with no padding, hence the refusal in EmptyInputNeedsNoToken.
        if (input.IsEmpty && EmptyInputNeedsNoToken(mechanism, encrypt))
        {
            bytesWritten = 0;
            return true;
        }

        byte[] output = encrypt ? _key.Encrypt(mechanism, input) : _key.Decrypt(mechanism, input);
        try
        {
            int length = OutputLength(mechanism, encrypt, output.Length, input.Length);
            if (length > destination.Length)
            {
                bytesWritten = 0;
                return false;
            }
            output.AsSpan(0, length).CopyTo(destination);
            bytesWritten = length;
            return true;
        }
        finally
        {
            // On decrypt, `output` is plaintext — zero this intermediate copy (the caller still
            // receives the plaintext via `destination`). Ciphertext on encrypt is not sensitive.
            if (!encrypt)
                CryptographicOperations.ZeroMemory(output);
        }
    }

    // Whether an empty input is answered here, with no output, rather than sent to the token. Only when the policy
    // permits the mechanism, so a refused one still throws from the session's policy check. Unpadded, it is a no-op.
    // Padded encryption must emit a full padding block, so it goes to the token (false). Padded decryption of nothing
    // is refused as the BCL refuses it: a padded ciphertext holds at least one block.
    private bool EmptyInputNeedsNoToken(Mechanism mechanism, bool encrypt)
    {
        if (!_key.Session.IsAllowedByPolicy(new MechanismUseRequest(mechanism, encrypt ? CryptoOperation.Encrypt : CryptoOperation.Decrypt)))
            return false;
        if (mechanism.Type != CKM.CKM_AES_CBC_PAD)
            return true;
        if (!encrypt)
            throw new CryptographicException("Padding is invalid and cannot be removed: the ciphertext is empty.");
        return false;
    }

    // The length of the token's output to keep. CFB's output is exactly as long as its input. Some tokens
    // (opencryptoki) leave the output length of a single-part CFB C_Encrypt as the caller passed it, the size of the
    // buffer, so a longer reported length counts only the input's; a shorter one is an output CFB cannot give.
    private static int OutputLength(Mechanism mechanism, bool encrypt, int reported, int inputLength)
    {
        if (mechanism.Type is not (CKM.CKM_AES_CFB8 or CKM.CKM_AES_CFB128))
            return reported;
        if (reported < inputLength)
            throw ModuleOutput.WrongLength(encrypt ? "C_Encrypt" : "C_Decrypt", "CFB output", reported, inputLength);
        return inputLength;
    }

    private static Mechanism CbcMechanism(ReadOnlySpan<byte> iv, PaddingMode paddingMode) => paddingMode switch
    {
        PaddingMode.PKCS7 => new Mechanism(CKM.CKM_AES_CBC_PAD, iv),
        PaddingMode.None => new Mechanism(CKM.CKM_AES_CBC, iv),
        _ => throw new NotSupportedException(
            $"AesPkcs11 supports PKCS7 or None padding for CBC (CKM_AES_CBC_PAD / CKM_AES_CBC); got {paddingMode}."),
    };

    private static Mechanism EcbMechanism(PaddingMode paddingMode) => paddingMode switch
    {
        PaddingMode.None => new Mechanism(CKM.CKM_AES_ECB),
        _ => throw new NotSupportedException(
            "AesPkcs11 supports only PaddingMode.None for ECB (PKCS#11 has no CKM_AES_ECB_PAD). " +
            "Pre-pad the input, or use CBC with PKCS7."),
    };

    private static Mechanism CfbMechanism(ReadOnlySpan<byte> iv, PaddingMode paddingMode, int feedbackSizeInBits, int inputLength)
    {
        if (paddingMode != PaddingMode.None)
            throw new NotSupportedException("AesPkcs11 CFB is a stream mode and supports only PaddingMode.None.");
        Mechanism mechanism = feedbackSizeInBits switch
        {
            128 => new Mechanism(CKM.CKM_AES_CFB128, iv),
            8 => new Mechanism(CKM.CKM_AES_CFB8, iv),
            _ => throw new NotSupportedException(
                $"AesPkcs11 CFB supports feedback size 128 (CKM_AES_CFB128) or 8 (CKM_AES_CFB8); got {feedbackSizeInBits} bits."),
        };

        // CKM_AES_CFB128 takes any length and ends in a partial segment; the BCL refuses unpadded input
        // that is not a whole number of feedback-size segments, so this does too, before the token sees it.
        if (inputLength % (feedbackSizeInBits / 8) != 0)
            throw new CryptographicException(
                $"The input data is not a complete block: CFB{feedbackSizeInBits} without padding takes a whole number of {feedbackSizeInBits / 8}-byte segments; got {inputLength} bytes.");
        return mechanism;
    }

    /// <summary>Generates a random initialization vector (16 bytes) for CBC mode.</summary>
    public override void GenerateIV() => IVValue = RandomNumberGenerator.GetBytes(BlockSize / 8);

    /// <summary>Not supported — the AES key is token-resident. Generate keys via <c>Pkcs11Session</c>.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void GenerateKey() =>
        throw new NotSupportedException("AesPkcs11 wraps a token-resident key; generate keys via Pkcs11Session.GenerateKey instead.");

    /// <summary>Not supported — there is no <see cref="ICryptoTransform"/> over a non-extractable token key. Use the one-shot EncryptCbc/DecryptCbc API.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? rgbIV) =>
        throw new NotSupportedException("AesPkcs11 does not expose an ICryptoTransform; use EncryptCbc / DecryptCbc / EncryptEcb / DecryptEcb.");

    /// <summary>Not supported — there is no <see cref="ICryptoTransform"/> over a non-extractable token key. Use the one-shot EncryptCbc/DecryptCbc API.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? rgbIV) =>
        throw new NotSupportedException("AesPkcs11 does not expose an ICryptoTransform; use EncryptCbc / DecryptCbc / EncryptEcb / DecryptEcb.");

    /// <summary>Not supported — the wrapped key is token-resident and not extractable.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override byte[] Key
    {
        get => throw new NotSupportedException("The AES key is token-resident and not extractable; AesPkcs11 wraps a Pkcs11Key handle.");
        set => throw new NotSupportedException("AesPkcs11 wraps a token key; setting raw key bytes is not supported.");
    }
}
