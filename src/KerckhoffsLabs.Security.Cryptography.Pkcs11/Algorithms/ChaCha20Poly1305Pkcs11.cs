using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>-shaped
/// wrapper over a PKCS#11 ChaCha20 key. ChaCha20Poly1305 is sealed in the BCL so
/// this is a wrapper, not a subclass. Method shapes mirror the BCL.
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters", Justification = "Mirrors ChaCha20Poly1305's byte[] and span Encrypt/Decrypt overloads one-for-one; arrays bind to the byte[] overload and spans to the span one, so no call site is ambiguous.")]
public sealed class ChaCha20Poly1305Pkcs11 : IDisposable
{
    // ChaCha20-Poly1305 mandates exactly 12-byte nonce and 16-byte tag per RFC 8439.
    // The BCL ChaCha20Poly1305 does not expose these as static KeySizes properties, so
    // we define the constants here to mirror the shape of AesGcm / AesCcm wrappers.
    /// <summary>Nonce size (in bytes): always exactly 12, per RFC 8439.</summary>
    public static System.Security.Cryptography.KeySizes NonceByteSizes
        => new(12, 12, 1);

    /// <summary>Authentication-tag size (in bytes): always exactly 16, per RFC 8439.</summary>
    public static System.Security.Cryptography.KeySizes TagByteSizes
        => new(16, 16, 1);

    private readonly Pkcs11Key _key;
    private bool _disposed;

    /// <summary>
    /// Wraps a PKCS#11 ChaCha20 key as a
    /// <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>-shaped AEAD provider.
    /// Does not take ownership — disposing this provider does not dispose <paramref name="key"/>.
    /// </summary>
    /// <param name="key">A token-resident PKCS#11 key whose <see cref="Pkcs11Key.KeyType"/>
    /// is <see cref="CKK.CKK_CHACHA20"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="key"/> is not a ChaCha20 key.</exception>
    public ChaCha20Poly1305Pkcs11(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeyType != CKK.CKK_CHACHA20)
            throw new ArgumentException(
                $"Expected a ChaCha20 key, got {key.KeyType}.", nameof(key));
        _key = key;
    }

    /// <summary>
    /// Does not dispose the underlying <see cref="Pkcs11Key"/> — the caller retains
    /// ownership. Provided for API symmetry with
    /// <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>.
    /// </summary>
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        GC.SuppressFinalize(this);
    }

    // A module that reads ulNonceLen in bits (SoftHSM2) refuses the 12 the library gives as an invalid length, at the
    // Init. Only that refusal sends the first call against a module to the bits form; any other answer is the module's.
    private static bool IsNonceLengthRefusal(Pkcs11Exception ex, string init)
        => ex.ReturnValue == CKR.CKR_MECHANISM_PARAM_INVALID && ex.Method == init;

    private void EncryptClassic(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext,
        Span<byte> tag, ReadOnlySpan<byte> associatedData, bool nonceLengthInBits)
    {
        var mechanism = new Mechanism(CKM.CKM_CHACHA20_POLY1305,
            new CkmSalsa20ChaCha20Poly1305Params(nonce, associatedData, nonceLengthInBits));
        AeadEncryption.EncryptConcatenated(_key, mechanism, plaintext, ciphertext, tag, "ChaCha20-Poly1305 encrypt");
    }

    private void DecryptClassic(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag,
        Span<byte> plaintext, ReadOnlySpan<byte> associatedData, bool nonceLengthInBits)
    {
        var mechanism = new Mechanism(CKM.CKM_CHACHA20_POLY1305,
            new CkmSalsa20ChaCha20Poly1305Params(nonce, associatedData, nonceLengthInBits));
        AeadDecryption.DecryptConcatenated(_key, mechanism, ciphertext, tag, plaintext, "ChaCha20-Poly1305 decrypt");
    }

    private static void ValidateNonceAndTag(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> tag)
    {
        AeadSizes.RequireLegal(NonceByteSizes, nonce.Length, "Nonce length", nameof(nonce));
        AeadSizes.RequireLegal(TagByteSizes, tag.Length, "Tag length", nameof(tag));
    }

    /// <inheritdoc cref="Encrypt(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte}, Span{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="nonce"/>, <paramref name="plaintext"/>, <paramref name="ciphertext"/> or <paramref name="tag"/> is <see langword="null"/>.</exception>
    public void Encrypt(byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(tag);

        Encrypt((ReadOnlySpan<byte>)nonce, plaintext, ciphertext, tag, associatedData);
    }

    /// <summary>
    /// Encrypts data and writes the authentication tag using the token-resident ChaCha20 key —
    /// one-shot ChaCha20-Poly1305 AEAD, mirroring <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this provider has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="nonce"/> or <paramref name="tag"/> has an invalid length, or <paramref name="ciphertext"/> length does not equal <paramref name="plaintext"/> length.</exception>
    /// <exception cref="Exceptions.Pkcs11Exception">Propagated from the underlying <c>C_Encrypt</c> / <c>C_EncryptMessage</c> call.</exception>
    public void Encrypt(
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ValidateNonceAndTag(nonce, tag);
        if (ciphertext.Length != plaintext.Length)
            throw new ArgumentException("ciphertext length must equal plaintext length.", nameof(ciphertext));

        // The v2.40 single-part path first: C_EncryptInit and one call, two round trips where
        // the v3.0 message API takes three, written straight into the caller's spans (#199). PKCS#11
        // expects ciphertext || tag concatenated.
        try
        {
            Pkcs11Library library = _key.Session.Library;
            if (ChaCha20Poly1305NonceLength.InBits(library) is bool known)
            {
                EncryptClassic(nonce, plaintext, ciphertext, tag, associatedData, nonceLengthInBits: known);
                return;
            }

            try
            {
                EncryptClassic(nonce, plaintext, ciphertext, tag, associatedData, nonceLengthInBits: false);
            }
            catch (Pkcs11Exception ex) when (IsNonceLengthRefusal(ex, "C_EncryptInit"))
            {
                // Refused at C_EncryptInit, so nothing was encrypted and the nonce is still unused: the same
                // nonce, its length given in bits, is a first use, not a reuse.
                try
                {
                    EncryptClassic(nonce, plaintext, ciphertext, tag, associatedData, nonceLengthInBits: true);
                }
                catch (Pkcs11Exception retry) when (retry.Method == "C_EncryptInit")
                {
                    // Neither form taken: the module's answer to the conventional one is the one to report.
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(ex);
                }
                ChaCha20Poly1305NonceLength.Record(library, inBits: true);
                return;
            }
            ChaCha20Poly1305NonceLength.Record(library, inBits: false);
            return;
        }
        catch (Pkcs11Exception ex) when (_key.SupportsMessageApi && Pkcs11MessageApiFallback.IsClassicUnsupported(ex))
        {
            // A module that implements ChaCha20-Poly1305 only through the v3.0 message API refuses the classic
            // mechanism at C_EncryptInit, before anything was written: take the message API instead.
        }

        var msgParams = CkmSalsa20ChaCha20Poly1305MsgParams.ForEncrypt(nonce);
        var mech = new Mechanism(CKM.CKM_CHACHA20_POLY1305);
        byte[] ct = _key.MessageEncrypt(mech, msgParams, associatedData, plaintext);
        if (ct.Length != plaintext.Length)
            throw new InvalidOperationException(
                $"ChaCha20-Poly1305 message encrypt returned {ct.Length} bytes; expected {plaintext.Length}.");
        ct.CopyTo(ciphertext);
        msgParams.CopyTagTo(tag);
    }

    /// <inheritdoc cref="Decrypt(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte}, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="nonce"/>, <paramref name="ciphertext"/>, <paramref name="tag"/> or <paramref name="plaintext"/> is <see langword="null"/>.</exception>
    public void Decrypt(byte[] nonce, byte[] ciphertext, byte[] tag, byte[] plaintext, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(tag);
        ArgumentNullException.ThrowIfNull(plaintext);

        Decrypt((ReadOnlySpan<byte>)nonce, ciphertext, tag, plaintext, associatedData);
    }

    /// <summary>
    /// Verifies the authentication tag and decrypts using the token-resident ChaCha20 key —
    /// one-shot ChaCha20-Poly1305 AEAD, mirroring <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this provider has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="nonce"/> or <paramref name="tag"/> has an invalid length, or <paramref name="plaintext"/> length does not equal <paramref name="ciphertext"/> length.</exception>
    /// <exception cref="System.Security.Cryptography.AuthenticationTagMismatchException">Thrown if the tag does not verify. <paramref name="plaintext"/> is cleared first, and the module's <see cref="Exceptions.Pkcs11Exception"/> (<see cref="CKR.CKR_AEAD_DECRYPT_FAILED"/>, <see cref="CKR.CKR_ENCRYPTED_DATA_INVALID"/> or <see cref="CKR.CKR_SIGNATURE_INVALID"/>) is the <see cref="Exception.InnerException"/>.</exception>
    /// <exception cref="Exceptions.Pkcs11Exception">Propagated from the underlying <c>C_Decrypt</c> / <c>C_DecryptMessage</c> call for any other failure. A module that reports a failed tag check with a generic code, such as <see cref="CKR.CKR_GENERAL_ERROR"/> or <see cref="CKR.CKR_DEVICE_ERROR"/>, also lands here: the data is still rejected, but the failure cannot be recognised as a tag mismatch.</exception>
    public void Decrypt(
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ValidateNonceAndTag(nonce, tag);
        if (plaintext.Length != ciphertext.Length)
            throw new ArgumentException("plaintext length must equal ciphertext length.", nameof(plaintext));

        // The v2.40 single-part path first: C_DecryptInit and one call, two round trips where
        // the v3.0 message API takes three, written straight into the caller's spans (#199). PKCS#11
        // expects ciphertext || tag concatenated.
        try
        {
            Pkcs11Library library = _key.Session.Library;
            if (ChaCha20Poly1305NonceLength.InBits(library) is bool known)
            {
                DecryptClassic(nonce, ciphertext, tag, plaintext, associatedData, nonceLengthInBits: known);
                return;
            }

            try
            {
                DecryptClassic(nonce, ciphertext, tag, plaintext, associatedData, nonceLengthInBits: false);
            }
            catch (Pkcs11Exception ex) when (IsNonceLengthRefusal(ex, "C_DecryptInit"))
            {
                try
                {
                    DecryptClassic(nonce, ciphertext, tag, plaintext, associatedData, nonceLengthInBits: true);
                }
                catch (Pkcs11Exception retry) when (retry.Method == "C_DecryptInit")
                {
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(ex);
                }
                ChaCha20Poly1305NonceLength.Record(library, inBits: true);
                return;
            }
            ChaCha20Poly1305NonceLength.Record(library, inBits: false);
            return;
        }
        catch (Pkcs11Exception ex) when (_key.SupportsMessageApi && Pkcs11MessageApiFallback.IsClassicUnsupported(ex))
        {
            // A module that implements ChaCha20-Poly1305 only through the v3.0 message API refuses the classic
            // mechanism at C_DecryptInit, before anything was written: take the message API instead.
        }

        var msgParams = CkmSalsa20ChaCha20Poly1305MsgParams.ForDecrypt(nonce, tag);
        var mech = new Mechanism(CKM.CKM_CHACHA20_POLY1305);
        byte[] pt = AeadDecryption.MessageDecrypt(_key, mech, msgParams, associatedData, ciphertext, plaintext);
        try
        {
            if (pt.Length != plaintext.Length)
                throw new InvalidOperationException(
                    $"ChaCha20-Poly1305 message decrypt returned {pt.Length} bytes; expected {plaintext.Length}.");
            pt.CopyTo(plaintext);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(pt);
        }
    }
}
