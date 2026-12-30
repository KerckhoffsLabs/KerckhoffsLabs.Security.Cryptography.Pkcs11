using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using System.Formats.Asn1;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned RSA provider backed by a PKCS#11 <c>Pkcs11Key</c>. Does NOT take ownership.
/// </summary>
/// <remarks>
/// <para>
/// Subclasses <see cref="RSA"/> so callers can pass this instance anywhere a BCL
/// <c>RSA</c> is accepted (e.g. <c>RSACertificateExtensions</c>, ASP.NET Core signing).
/// </para>
/// <para>
/// On .NET 10, the BCL splits its sign/verify dispatch by entry-point overload:
/// the <c>byte[]</c> path goes through <c>SignData(byte[], int, int, …)</c> /
/// <c>VerifyData(byte[], int, int, byte[], …)</c>, while the span path goes through
/// <c>TrySignData(ReadOnlySpan, …)</c> / <c>VerifyData(ReadOnlySpan, ReadOnlySpan, …)</c>.
/// Neither path routes through the other, so we override both. All overrides forward
/// the full data bytes to PKCS#11 via the combined hash+sign mechanism (e.g.
/// <c>CKM_SHA256_RSA_PKCS</c>) — the token hashes and signs in a single <c>C_Sign</c> call,
/// avoiding the gated <c>CKM_RSA_PKCS</c> raw-sign mechanism.
/// </para>
/// <para>
/// A private key with <c>CKA_ALWAYS_AUTHENTICATE</c> is re-authenticated for each signature and decryption with the PIN from its
/// session's <see cref="Pkcs11Session.ContextAuthentication"/> (see <see cref="Pkcs11.ContextAuthentication"/>). The
/// operations then also throw <see cref="Exceptions.Pkcs11ContextAuthenticationException"/> when the session has no
/// source, or the pinpad on a token without a protected authentication path, or the PIN callback returned no PIN or a
/// disposed one; and <see cref="Exceptions.Pkcs11AuthenticationException"/> when the token refuses the PIN, or refused
/// it before (<c>CKR_PIN_INCORRECT</c>, not sent again). <see cref="Exceptions.Pkcs11LoginEndedException"/> means the
/// login the key was found under has ended. All three are <see cref="System.Security.Cryptography.CryptographicException"/>s,
/// which code written against the BCL type catches, and are thrown as <see cref="Pkcs11Key"/>'s own methods throw them.
/// </para>
/// <para>
/// Made with a key alone, not safe for concurrent use: every operation runs on the key's one session, which refuses a
/// second operation while one is in progress on another thread with <see cref="System.InvalidOperationException"/>,
/// the BCL's exception for misuse of an object's state, not a <see cref="System.Security.Cryptography.CryptographicException"/>.
/// A host that signs from several threads at once (an ASP.NET Core singleton signing key) makes it with a
/// <see cref="Pkcs11SessionPool"/> instead (<see cref="RSAPkcs11(Pkcs11Key, Pkcs11SessionPool)"/>), which runs each operation
/// on a session rented for it, so one instance serves every thread.
/// </para>
/// </remarks>
public sealed class RSAPkcs11 : RSA
{
    private readonly AdapterKey _keys;

    /// <summary>
    /// Wraps a PKCS#11 RSA key as a BCL <see cref="RSA"/> instance. Does not take
    /// ownership — disposing this provider does not dispose <paramref name="key"/>.
    /// </summary>
    /// <param name="key">A token-resident PKCS#11 key whose <see cref="Pkcs11Key.KeyType"/>
    /// is <see cref="CKK.CKK_RSA"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="key"/> is not an RSA key.</exception>
    public RSAPkcs11(Pkcs11Key key)
        : this(AdapterKey.Fixed(RequireRsa(key)))
    {
    }

    /// <summary>
    /// Wraps a PKCS#11 RSA key as a BCL <see cref="RSA"/> instance that runs each operation on a session rented from
    /// <paramref name="pool"/>, and so is safe to share between threads, as the BCL's own <see cref="RSA"/> types are.
    /// Does not take ownership of either: disposing this provider disposes neither <paramref name="key"/> nor
    /// <paramref name="pool"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Rents a session once here, to read the key's other half and its <c>CKA_ALWAYS_AUTHENTICATE</c>, and then once
    /// per operation, for that operation alone, so concurrent operations run on as many sessions as the pool allows and
    /// wait for one beyond that (<see cref="Pkcs11SessionPool.WaitTimeout"/>, then <see cref="TimeoutException"/>). A
    /// key with <c>CKA_ALWAYS_AUTHENTICATE</c> is re-authenticated within each operation, on its own rented session.
    /// </para>
    /// <para>
    /// <paramref name="key"/> may come from any session of the pool's login, which it never uses again: its session
    /// stays the caller's. A session object (<c>CKA_TOKEN</c> false) dies with the session that made it: one made through
    /// a session the caller holds is refused with <see cref="ObjectDisposedException"/> once that session is closed, so
    /// keep it open while this provider is used; one made through a pooled session is refused here. The pool's sessions
    /// are under the library's policy (<see cref="Pkcs11Library.Policy"/>), not the policy of <paramref name="key"/>'s
    /// session.
    /// </para>
    /// </remarks>
    /// <param name="key">A token-resident PKCS#11 key whose <see cref="Pkcs11Key.KeyType"/> is <see cref="CKK.CKK_RSA"/>,
    /// on the token of <paramref name="pool"/>'s sessions.</param>
    /// <param name="pool">The pool whose sessions run the operations.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> or <paramref name="pool"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not an RSA key, is on another token than
    /// <paramref name="pool"/>'s sessions, or is a session object made through a pooled session.</exception>
    /// <exception cref="TimeoutException">Every session of <paramref name="pool"/> stayed rented for its wait timeout.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="key"/> or <paramref name="pool"/> is disposed.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the reads of the key, or from renting a session.</exception>
    public RSAPkcs11(Pkcs11Key key, Pkcs11SessionPool pool)
        : this(AdapterKey.Pooled(RequireRsa(key), RequirePool(pool)))
    {
    }

    private RSAPkcs11(AdapterKey keys)
    {
        _keys = keys;

        // Reflect the token key's real modulus size. Best-effort: the RSA base constructor leaves
        // KeySize=0 (via KeySizeValue), which we keep if the token exposes neither attribute —
        // callers relying on KeySize/LegalKeySizes would already be broken in that case.
        int? bits;
        using (AdapterKey.Use use = keys.Rent())
            bits = TryReadKeySizeBits(use.Key);
        if (bits is int b)
        {
            KeySizeValue = b;
            LegalKeySizesValue = [new KeySizes(b, b, 0)];
        }
    }

    private static Pkcs11Key RequireRsa(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeyType != CKK.CKK_RSA)
            throw new ArgumentException(
                $"Expected an RSA key, got {key.KeyType}.", nameof(key));
        return key;
    }

    private static Pkcs11SessionPool RequirePool(Pkcs11SessionPool pool)
    {
        ArgumentNullException.ThrowIfNull(pool);
        return pool;
    }

    // An RSA signature's length: the modulus in bytes, or 0 when the key's size could not be read.
    private int ModulusLength => (KeySizeValue + 7) / 8;

    // A token-resident key has exactly one size — it can't be resized — so LegalKeySizesValue
    // reports that single size rather than a generic range the token may not actually support.
    private static int? TryReadKeySizeBits(Pkcs11Key key)
    {
        try
        {
            return key.KeySize;
        }
        catch (Pkcs11Exception)
        {
            // C_GetAttributeValue failed — leave KeySize at the RSA base-class default.
            return null;
        }
    }

    // -----------------------------------------------------------------------
    // Signing — forward full data to PKCS#11 using combined hash+sign mechanism
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <remarks>
    /// Span entry-point — the .NET 10 BCL routes <c>SignData(ReadOnlySpan&lt;byte&gt;, …)</c>
    /// here. The full un-hashed data is forwarded to PKCS#11; the token hashes and signs
    /// in one <c>C_Sign</c> call.
    /// </remarks>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="padding"/> is an unsupported signature padding, or <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown for a broken-hash signature (e.g. SHA-1, which maps to <c>CKM_SHA1_RSA_PKCS</c> / <c>CKM_SHA1_RSA_PKCS_PSS</c>) or a SHA-224 one (no BCL constant, no benefit over SHA-256) unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it; strong-hash PKCS#1 v1.5 and PSS are allowed by default.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override bool TrySignData(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding,
        out int bytesWritten)
    {
        ArgumentNullException.ThrowIfNull(padding);
        Mechanism mech = SignMechanismFor(hashAlgorithm, padding);
        // An RSA signature is as long as the modulus: a shorter destination is refused before the token signs.
        if (SignatureSpan.CannotFit(ModulusLength, destination, out bytesWritten))
            return false;
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return SignatureSpan.TrySign(use.Key, mech, data, destination, out bytesWritten);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Byte-array entry-point — the .NET 10 BCL routes <c>SignData(byte[], …)</c> through
    /// here, NOT through <see cref="TrySignData"/>. Without this override the default
    /// implementation would hash in managed code and sign the digest with
    /// <see cref="SignHash(byte[], HashAlgorithmName, RSASignaturePadding)"/>, through the raw mechanisms
    /// rather than the combined one that hashes on the token.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> or <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="offset"/> or <paramref name="count"/> is negative or outside the bounds of <paramref name="data"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="padding"/> is an unsupported signature padding, or <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown for a broken-hash signature (e.g. SHA-1) or a SHA-224 one (no BCL constant, no benefit over SHA-256) unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] SignData(
        byte[] data,
        int offset,
        int count,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(padding);
        if (offset < 0 || count < 0 || offset > data.Length - count)
            throw new ArgumentOutOfRangeException(nameof(offset));

        var mech = SignMechanismFor(hashAlgorithm, padding);
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return SignatureSpan.Sign(use.Key, mech, data.AsSpan(offset, count), ModulusLength);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Hashes <paramref name="data"/> in managed code, as the BCL does, and signs the digest with
    /// <see cref="SignHash(byte[], HashAlgorithmName, RSASignaturePadding)"/>, under its policy.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> or <paramref name="padding"/> is <see langword="null"/>, or <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="NotSupportedException"><paramref name="padding"/> or <paramref name="hashAlgorithm"/> is not supported.</exception>
    /// <exception cref="PlatformNotSupportedException"><paramref name="hashAlgorithm"/> is a SHA-3 hash the platform cannot compute (<see cref="SHA3_256.IsSupported"/> and its siblings).</exception>
    /// <exception cref="CryptoPolicyViolationException">The session's policy refuses the hash or the mechanism.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] SignData(Stream data, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        ThrowIfNoHashName(hashAlgorithm);
        ArgumentNullException.ThrowIfNull(padding);

        GuardHash(hashAlgorithm, CryptoOperation.Sign);
        return SignHash(base.HashData(data, hashAlgorithm), hashAlgorithm, padding);
    }

    // -----------------------------------------------------------------------
    // Verification — forward full data to PKCS#11 using combined hash+verify mechanism
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <remarks>
    /// Span entry-point — the .NET 10 BCL routes <c>VerifyData(ReadOnlySpan, ReadOnlySpan, …)</c>
    /// here.
    /// </remarks>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="padding"/> is an unsupported signature padding, or <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown for a broken-hash signature (e.g. SHA-1) or a SHA-224 one (no BCL constant, no benefit over SHA-256) unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(padding);
        var mech = SignMechanismFor(hashAlgorithm, padding);
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return use.Key.Verify(mech, data, signature);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Byte-array entry-point — the .NET 10 BCL routes
    /// <c>VerifyData(byte[], byte[], …)</c> through here, NOT through the span overload.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/>, <paramref name="signature"/>, or <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="offset"/> or <paramref name="count"/> is negative or outside the bounds of <paramref name="data"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="padding"/> is an unsupported signature padding, or <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown for a broken-hash signature (e.g. SHA-1) or a SHA-224 one (no BCL constant, no benefit over SHA-256) unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifyData(
        byte[] data,
        int offset,
        int count,
        byte[] signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(padding);
        if (offset < 0 || count < 0 || offset > data.Length - count)
            throw new ArgumentOutOfRangeException(nameof(offset));

        var mech = SignMechanismFor(hashAlgorithm, padding);
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return use.Key.Verify(mech, data.AsSpan(offset, count), signature);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    // -----------------------------------------------------------------------
    // Signing a digest — RSASSA-PKCS1-v1_5 over a DigestInfo, or CKM_RSA_PKCS_PSS
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <remarks>
    /// Signs a digest the caller computed. PKCS#1 v1.5 is raw <c>CKM_RSA_PKCS</c> over the DER DigestInfo
    /// (RFC 8017 §9.2), which the session's policy judges as the combined mechanism for the hash
    /// (<c>CKM_SHA256_RSA_PKCS</c> for SHA-256): the verdict <c>SignData</c> gets for the same scheme. PSS is
    /// <c>CKM_RSA_PKCS_PSS</c> with the hash and a salt of its length in the parameters. The hash itself is
    /// put to the policy too. <see cref="RSA.TrySignHash"/> and the <see cref="Stream"/> overloads come here.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="hash"/> or <paramref name="padding"/> is <see langword="null"/>, or <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="CryptographicException"><paramref name="hash"/> is not the length of a <paramref name="hashAlgorithm"/> digest.</exception>
    /// <exception cref="NotSupportedException"><paramref name="padding"/> or <paramref name="hashAlgorithm"/> is not supported.</exception>
    /// <exception cref="CryptoPolicyViolationException">The session's policy refuses the hash or the mechanism.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(hash);
        ThrowIfNoHashName(hashAlgorithm);
        ArgumentNullException.ThrowIfNull(padding);

        using AdapterKey.Use use = _keys.Rent();
        try
        {
            GuardHash(use.Key, hashAlgorithm, CryptoOperation.Sign);
            if (hash.Length != DigestLength(hashAlgorithm))
                throw new CryptographicException($"The hash is {hash.Length} bytes; a {hashAlgorithm.Name} digest is {DigestLength(hashAlgorithm)}.");

            return padding == RSASignaturePadding.Pkcs1
                ? use.Key.SignPkcs1Digest(hashAlgorithm, hash)
                : SignatureSpan.Sign(use.Key, PssDigestMechanism(hashAlgorithm, padding), hash, ModulusLength);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// The counterpart of <see cref="SignHash(byte[], HashAlgorithmName, RSASignaturePadding)"/>, under
    /// the same policy. A <paramref name="hash"/> of another length than the algorithm's digest does not
    /// verify. <see cref="RSA.VerifyHash(ReadOnlySpan{byte}, ReadOnlySpan{byte}, HashAlgorithmName, RSASignaturePadding)"/>
    /// and <see cref="RSA.VerifyData(Stream, byte[], HashAlgorithmName, RSASignaturePadding)"/> come here too.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="hash"/>, <paramref name="signature"/> or <paramref name="padding"/> is <see langword="null"/>, or <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="NotSupportedException"><paramref name="padding"/> or <paramref name="hashAlgorithm"/> is not supported.</exception>
    /// <exception cref="CryptoPolicyViolationException">The session's policy refuses the hash or the mechanism.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(hash);
        ArgumentNullException.ThrowIfNull(signature);
        ThrowIfNoHashName(hashAlgorithm);
        ArgumentNullException.ThrowIfNull(padding);

        using AdapterKey.Use use = _keys.Rent();
        try
        {
            GuardHash(use.Key, hashAlgorithm, CryptoOperation.Verify);
            if (hash.Length != DigestLength(hashAlgorithm))
                return false;

            return padding == RSASignaturePadding.Pkcs1
                ? use.Key.VerifyPkcs1Digest(hashAlgorithm, hash, signature)
                : use.Key.Verify(PssDigestMechanism(hashAlgorithm, padding), hash, signature);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    // Reached only by the non-virtual VerifyData(Stream, ...): the Stream signing overload above hashes
    // itself, so this can name the operation.
    /// <inheritdoc/>
    protected override byte[] HashData(Stream data, HashAlgorithmName hashAlgorithm)
    {
        GuardHash(hashAlgorithm, CryptoOperation.Verify);
        return base.HashData(data, hashAlgorithm);
    }

    // -----------------------------------------------------------------------
    // Encryption / decryption
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> or <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="padding"/> is neither PKCS#1 v1.5 nor OAEP, or the OAEP hash is not one of SHA-1/224/256/384/512 or SHA3-256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown when <paramref name="padding"/> is PKCS#1 v1.5 (<c>CKM_RSA_PKCS</c>), or OAEP with a SHA-1 or SHA-224 hash, unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it; use OAEP with SHA-256 or stronger instead.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Encrypt</c> call.</exception>
    public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(padding);
        var mech = EncryptMechanismFor(padding);
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return use.Key.Encrypt(mech, data);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// <para>
    /// <see cref="RSA.TryDecrypt"/> and both <see cref="RSA.Decrypt(ReadOnlySpan{byte}, RSAEncryptionPadding)"/>
    /// overloads come here. As for the BCL's own RSA, a ciphertext must be exactly the modulus's length, and its
    /// big-endian value must be less than the modulus; one that is not never reaches the token, which might
    /// otherwise answer it with a plaintext. <see cref="Pkcs11Key.Decrypt"/> checks it.
    /// </para>
    /// <para>
    /// With PKCS#1 v1.5 padding, invalid padding does not necessarily throw. Tokens that implement
    /// <em>implicit rejection</em> (draft-irtf-cfrg-rsa-guidance), the Marvin-attack countermeasure,
    /// return a synthetic plaintext derived deterministically from the private key and the ciphertext,
    /// where the <see cref="RSA.Decrypt(byte[], RSAEncryptionPadding)"/> contract expects a
    /// <see cref="CryptographicException"/>. Which tokens do so is listed under
    /// <see href="https://kerckhoffslabs.github.io/KerckhoffsLabs.Security.Cryptography.Pkcs11/diagnostics.html#pkcs1-implicit-rejection">KLPKCS11008</see>.
    /// </para>
    /// <para>
    /// Never use the success or failure of PKCS#1 v1.5 decryption as a signal. A returned value is not
    /// evidence that the ciphertext was well formed, and where the token throws, any observable difference
    /// between the two outcomes is a Bleichenbacher padding oracle. Use OAEP
    /// (<see cref="RSAEncryptionPadding.OaepSHA256"/>), and answer its decoding failures uniformly too:
    /// the same response and timing for every failure, or the caller rebuilds a Manger oracle.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> or <paramref name="padding"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="padding"/> is neither PKCS#1 v1.5 nor OAEP, or the OAEP hash is not one of SHA-1/224/256/384/512 or SHA3-256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown when <paramref name="padding"/> is PKCS#1 v1.5 (<c>CKM_RSA_PKCS</c>), or OAEP with a SHA-1 or SHA-224 hash, unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it; use OAEP with SHA-256 or stronger instead.</exception>
    /// <exception cref="CryptographicException">Thrown if <paramref name="data"/> is not the length of the key's modulus, or its value is not less than the modulus.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from reading the key's <c>CKA_MODULUS</c> or from the underlying <c>C_Decrypt</c> call.</exception>
    public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(padding);
        var mech = EncryptMechanismFor(padding);
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return use.Key.Decrypt(mech, data);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    // -----------------------------------------------------------------------
    // Key material
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <exception cref="CryptoPolicyViolationException">
    /// Always thrown when <paramref name="includePrivateParameters"/> is <see langword="true"/>.
    /// PKCS#11 keys are non-extractable by design.
    /// </exception>
    /// <exception cref="Pkcs11Exception">Thrown when the public material (<c>CKA_MODULUS</c> / <c>CKA_PUBLIC_EXPONENT</c>) is sensitive or cannot be read from any available handle.</exception>
    public override RSAParameters ExportParameters(bool includePrivateParameters)
    {
        if (includePrivateParameters)
            throw new CryptoPolicyViolationException(
                "Refusing to export RSA private parameters. PKCS#11 keys are non-extractable " +
                "by design; export only public material via ExportParameters(false).");

        using AdapterKey.Use use = _keys.Rent();
        try
        {
            return ToRSAParameters(use.Key.Export(Pkcs11KeyBlobFormat.RawPublicKey));
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    // Parses the PKCS#1 RSAPublicKey Pkcs11Key.Export writes. Not through RSA.ImportRSAPublicKey: that
    // creates a platform key for a read that needs none. A DER INTEGER is two's complement, so a modulus
    // whose top bit is set carries one leading 0x00 byte, which RSAParameters does not want.
    private static RSAParameters ToRSAParameters(byte[] rsaPublicKey)
    {
        try
        {
            AsnReader sequence = new AsnReader(rsaPublicKey, AsnEncodingRules.DER).ReadSequence();
            return new RSAParameters
            {
                Modulus = Unsigned(sequence.ReadIntegerBytes()),
                Exponent = Unsigned(sequence.ReadIntegerBytes()),
            };
        }
        catch (AsnContentException ex)
        {
            // Pkcs11Key.Export writes this encoding itself, so reaching here is a library bug.
            throw new CryptographicException("Pkcs11Key.Export returned a malformed RSAPublicKey.", ex);
        }
    }

    private static byte[] Unsigned(ReadOnlyMemory<byte> integer)
        => (integer.Span is [0x00, _, ..] ? integer[1..] : integer).ToArray();

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">Always thrown.</exception>
    public override void ImportParameters(RSAParameters parameters)
        => throw new NotSupportedException(
            "RSAPkcs11 wraps a PKCS#11 key handle; importing managed parameters is not supported. " +
            "Use Pkcs11Session.ImportKey or GenerateKey instead.");

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    /// <summary>
    /// Maps a BCL hash + signature padding to a PKCS#11 mechanism that hashes and signs
    /// in one shot on the token. This avoids using the insecure-by-default
    /// <c>CKM_RSA_PKCS</c> raw-sign mechanism.
    /// </summary>
    private static Mechanism SignMechanismFor(HashAlgorithmName hash, RSASignaturePadding padding)
    {
        // Policy (see the session's crypto policy check and docs/guide/security-model.md):
        // strong-hash (SHA-2/SHA-3) RSASSA-PKCS1-v1_5 *signatures* are allowed by default. The
        // policy gate targets broken *hashes* (MD2/MD5/SHA-1/RIPEMD — rejected in every
        // context, RsaPkcs1Sign won't map them) and PKCS#1 v1.5 *encryption* / raw RSA, not v1.5
        // signing with a strong hash. The latter remains FIPS 186-5-approved and is mandated by
        // ubiquitous interop (JWT RS256, TLS 1.2 CertificateVerify, X.509, code signing). Prefer
        // PSS for new code, but do not require an insecure opt-in for a secure, standard scheme.
        if (padding == RSASignaturePadding.Pkcs1)
            return Pkcs11MechanismMap.RsaPkcs1Sign(hash);
        if (padding.Mode == RSASignaturePaddingMode.Pss)
            return Pkcs11MechanismMap.RsaPssSign(hash, saltLength: -1);
        throw new NotSupportedException($"Unsupported RSA signature padding: {padding}.");
    }

    // As the BCL: a missing name is an ArgumentNullException and an empty one an ArgumentException, both
    // naming hashAlgorithm rather than its Name.
    private static void ThrowIfNoHashName(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm.Name is null)
            throw new ArgumentNullException(nameof(hashAlgorithm));
        if (hashAlgorithm.Name.Length == 0)
            throw new ArgumentException("The value cannot be an empty string.", nameof(hashAlgorithm));
    }

    // The combined mechanisms carry the hash, so the policy judges it there; a digest the caller computed
    // reaches the token through a raw mechanism, so the hash is put to the policy on its own.
    // The caller's own key is used through its session; a pool-bound one rents a session for the check alone.
    private void GuardHash(HashAlgorithmName hashAlgorithm, CryptoOperation operation)
    {
        using AdapterKey.Use use = _keys.Rent();
        GuardHash(use.Key, hashAlgorithm, operation);
    }

    private static void GuardHash(Pkcs11Key key, HashAlgorithmName hashAlgorithm, CryptoOperation operation)
        => key.Session.EnforcePolicy(new HashUseRequest(hashAlgorithm, operation));

    private static int DigestLength(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => 20,
        "SHA224" => 28,
        "SHA256" => 32,
        "SHA384" => 48,
        "SHA512" => 64,
        "SHA3-256" => 32,
        "SHA3-384" => 48,
        "SHA3-512" => 64,
        _ => throw new NotSupportedException($"RSA does not support hash {hash.Name}."),
    };

    // CKM_RSA_PKCS_PSS over a digest, with the parameters the combined PSS mechanism would carry: the
    // hash, its MGF1, and a salt of the hash's length, as the BCL's Pss uses.
    private static Mechanism PssDigestMechanism(HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
        => padding.Mode == RSASignaturePaddingMode.Pss
            ? Pkcs11MechanismMap.RsaPssOverDigest(hashAlgorithm)
            : throw new NotSupportedException($"Unsupported RSA signature padding: {padding}.");

    private static Mechanism EncryptMechanismFor(RSAEncryptionPadding padding)
    {
        // CKM_RSA_PKCS is gated by the session's crypto policy check — Encrypt/Decrypt will throw
        // CryptoPolicyViolationException unless the caller's policy permits it. This is the
        // mapper that hands the mechanism to that gate, so KLPKCS11008 (which exists to warn a
        // *caller* who selects v1.5 padding) fires on the wrong side of the check here.
#pragma warning disable KLPKCS11008 // the runtime gate below is the enforcement point
        if (padding == RSAEncryptionPadding.Pkcs1)
            return new Mechanism(CKM.CKM_RSA_PKCS);
#pragma warning restore KLPKCS11008
        if (padding.Mode == RSAEncryptionPaddingMode.Oaep)
            return Pkcs11MechanismMap.RsaOaep(padding.OaepHashAlgorithm);
        throw new NotSupportedException($"Unsupported RSA encryption padding: {padding}.");
    }
}
