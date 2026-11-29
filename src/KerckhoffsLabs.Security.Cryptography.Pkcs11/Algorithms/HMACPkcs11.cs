using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned <see cref="HMAC"/> provider backed by a PKCS#11 secret key (typically
/// <see cref="CKK.CKK_GENERIC_SECRET"/>). Does NOT take ownership of the underlying key.
/// </summary>
/// <remarks>
/// <para>
/// PKCS#11 exposes HMAC as a one-shot <c>C_Sign</c> operation; there is no streaming
/// multi-part HMAC API in the spec. This class bridges the BCL's streaming
/// <c>HashCore</c>/<c>HashFinal</c> contract by buffering all data written
/// via <c>HashCore</c>, zeroing it once used, and issuing
/// a single <see cref="Pkcs11Key.Sign(Mechanism, ReadOnlySpan{byte})"/> on
/// <c>HashFinal</c>.
/// </para>
/// <para>
/// Memory usage grows linearly with accumulated input. This is acceptable for the typical
/// HMAC use cases (token signing, cookie sealing, small message authentication codes).
/// For multi-gigabyte inputs, prefer a software HMAC implementation.
/// </para>
/// <para>
/// The key is borrowed — this class does NOT dispose the supplied <see cref="Pkcs11Key"/>.
/// </para>
/// </remarks>
public sealed class HMACPkcs11 : HMAC
{
    private readonly Pkcs11Key _key;
    private readonly HashAlgorithmName _hashAlgorithm;
    private readonly TokenInputBuffer _input = new();

    /// <summary>
    /// Initialises a new PKCS#11-backed HMAC instance.
    /// </summary>
    /// <param name="key">
    /// The secret key to use for the HMAC operation. Must carry a sign-capable handle.
    /// This instance does NOT take ownership.
    /// </param>
    /// <param name="hashAlgorithm">
    /// The hash algorithm (SHA1, SHA224, SHA256, SHA384, SHA512, SHA3-256, SHA3-384, or SHA3-512).
    /// The corresponding <c>CKM_*_HMAC</c> mechanism will be selected automatically.
    /// </param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">
    /// Thrown when <paramref name="hashAlgorithm"/> is not one of the eight supported algorithms.
    /// </exception>
    /// <remarks>
    /// SHA-224 is accepted here (it merely determines the HMAC output size); the
    /// session's crypto policy gate for it fires later, at the actual
    /// <c>CKM_SHA224_HMAC</c> sign call inside <see cref="HashFinal"/> — see
    /// <c>CryptoPolicy.Recommended</c>. The token applies the HMAC key schedule itself, including hashing a key
    /// longer than the hash's block size (136, 104 and 72 bytes for SHA3-256, SHA3-384 and SHA3-512).
    /// </remarks>
    public HMACPkcs11(Pkcs11Key key, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(key);
        _key = key;
        _hashAlgorithm = hashAlgorithm;
        HashName = hashAlgorithm.Name
            ?? throw new NotSupportedException(
                "HMAC requires a named hash algorithm (SHA1, SHA224, SHA256, SHA384, SHA512, SHA3-256, SHA3-384, or SHA3-512).");
        HashSizeValue = HashSizeFromName(hashAlgorithm) * 8;
    }

    /// <summary>
    /// Zeroes and empties the internal buffer so the instance can be reused for a new computation.
    /// Called automatically by <see cref="HashAlgorithm.ComputeHash(byte[])"/> before
    /// each new computation.
    /// </summary>
    public override void Initialize() => _input.Reset();

    /// <inheritdoc/>
    protected override void HashCore(byte[] rgb, int ib, int cb)
        => _input.Append(rgb.AsSpan(ib, cb));

    /// <inheritdoc/>
    protected override void HashCore(ReadOnlySpan<byte> source)
        => _input.Append(source);

    /// <inheritdoc/>
    protected override byte[] HashFinal()
    {
        var mech = Pkcs11MechanismMap.Hmac(_hashAlgorithm);
        try
        {
            return _key.Sign(mech, _input.Written);
        }
        finally
        {
            _input.Reset();
        }
    }

    /// <inheritdoc/>
    /// <remarks>
    /// <see cref="HMAC"/>'s own implementation throws <see cref="PlatformNotSupportedException"/>, which
    /// would make <see cref="HashAlgorithm.TryComputeHash"/> fail where
    /// <see cref="HashAlgorithm.ComputeHash(byte[])"/> works. This restores <see cref="HashAlgorithm"/>'s
    /// contract over <see cref="HashFinal"/>.
    /// </remarks>
    protected override bool TryHashFinal(Span<byte> destination, out int bytesWritten)
    {
        int hashSizeInBytes = HashSizeValue / 8;
        if (destination.Length < hashSizeInBytes)
        {
            bytesWritten = 0;
            return false;
        }

        byte[] mac = HashFinal();
        if (mac.Length != hashSizeInBytes)
            throw new CryptographicException(
                $"The token returned a {mac.Length}-byte HMAC; expected {hashSizeInBytes} bytes.");

        mac.CopyTo(destination);
        bytesWritten = mac.Length;
        return true;
    }

    /// <summary>Not supported: the HMAC key is token-resident, and the MAC is always computed with it.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override byte[] Key
    {
        get => throw new NotSupportedException("The HMAC key is token-resident and not extractable; HMACPkcs11 wraps a Pkcs11Key handle.");
        set => throw new NotSupportedException("HMACPkcs11 wraps a token key; setting raw key bytes is not supported.");
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing) _input.Dispose();
        base.Dispose(disposing);
    }

    private static int HashSizeFromName(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => 20,
        "SHA224" => 28,
        "SHA256" => 32,
        "SHA384" => 48,
        "SHA512" => 64,
        "SHA3-256" => 32,
        "SHA3-384" => 48,
        "SHA3-512" => 64,
        _ => throw new NotSupportedException($"Unsupported hash: {hash.Name}."),
    };
}
