using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The on-token signing path <see cref="ECDsaPkcs11"/> and <see cref="DSAPkcs11"/> send every array and span
/// <c>SignData</c>, <c>TrySignData</c> and <c>VerifyData</c> overload through. The message goes to the token whole,
/// to the combined hash-and-sign mechanism (<c>CKM_ECDSA_SHA256</c>, <c>CKM_DSA_SHA256</c>, ...) when the token lists it
/// for the operation; otherwise its digest, computed on the host, goes to the raw mechanism (<c>CKM_ECDSA</c>,
/// <c>CKM_DSA</c>). The token signs in IEEE P1363 (r‖s), converted to DER here when the format asks for it.
/// </summary>
/// <param name="key">The adapter's key.</param>
/// <param name="combined">The combined mechanism for a hash; throws <see cref="NotSupportedException"/> for a hash the algorithm has none for.</param>
/// <param name="raw">The raw mechanism, which signs a digest.</param>
/// <param name="signatureLength">The r‖s length the key fixes (twice the ECDSA group order's length on a known curve), or 0 when the token is to size it.</param>
/// <param name="hashOnHost">The adapter's host hasher, for a token without the combined mechanism.</param>
internal sealed class DssDataSigner(
    Pkcs11Key key, Func<HashAlgorithmName, Mechanism> combined, CKM raw, int signatureLength, DssDataSigner.HostHasher hashOnHost)
{
    /// <summary>Hashes a message on the host.</summary>
    internal delegate byte[] HostHasher(HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data);

    /// <summary>Signs <paramref name="data"/> into a new array, in <paramref name="signatureFormat"/>.</summary>
    internal byte[] Sign(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = Choose(hashAlgorithm, data, CKF.CKF_SIGN, CryptoOperation.Sign, out byte[]? hash);
        // With a fixed length, one C_Sign and no length query.
        byte[] ieee = SignatureSpan.Sign(key, mechanism, hash is null ? data : hash, signatureLength);
        return signatureFormat == DSASignatureFormat.Rfc3279DerSequence ? DssSignatureEncoding.IeeeP1363ToDer(ieee) : ieee;
    }

    /// <summary>
    /// Signs <paramref name="data"/> into <paramref name="destination"/>, in <paramref name="signatureFormat"/>;
    /// <see langword="false"/>, with <paramref name="bytesWritten"/> 0, when it does not fit.
    /// </summary>
    internal bool TrySign(
        ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat, out int bytesWritten)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = Choose(hashAlgorithm, data, CKF.CKF_SIGN, CryptoOperation.Sign, out byte[]? hash);
        ReadOnlySpan<byte> input = hash is null ? data : hash;
        if (signatureFormat == DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        {
            // A destination shorter than a fixed length is refused before the token signs.
            if (SignatureSpan.CannotFit(signatureLength, destination, out bytesWritten))
                return false;
            return SignatureSpan.TrySign(key, mechanism, input, destination, out bytesWritten);
        }

        // A DER signature's length depends on r and s, so it is known only once the token has signed.
        byte[] ieee = SignatureSpan.Sign(key, mechanism, input, signatureLength);
        return DssSignatureEncoding.TryIeeeP1363ToDer(ieee, destination, out bytesWritten);
    }

    /// <summary>
    /// Chooses the mechanism for a message: the combined one when the token lists it for
    /// <paramref name="operationFlag"/> (<c>CKF_SIGN</c> or <c>CKF_VERIFY</c>), with the message as its input; otherwise
    /// the raw one, with the message's digest, returned in <paramref name="hash"/>, as its input. The hash goes to the
    /// session's policy first on either branch, so whether the token has the combined mechanism does not decide whether
    /// the call is allowed; the mechanism itself is put to the policy by <see cref="Pkcs11Key"/>.
    /// </summary>
    internal Mechanism Choose(
        HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data, ulong operationFlag, CryptoOperation operation, out byte[]? hash)
    {
        Mechanism mechanism = combined(hashAlgorithm);
        key.Session.EnforcePolicy(new HashUseRequest(hashAlgorithm, operation));
        if (key.SupportsMechanism(mechanism.Type, operationFlag))
        {
            hash = null;
            return mechanism;
        }
        hash = hashOnHost(hashAlgorithm, data);
        return new Mechanism(raw);
    }

    /// <summary>
    /// The public overloads refuse an unknown format before an adapter's Core methods are reached; as ECDsaOpenSsl
    /// and DSAOpenSsl.
    /// </summary>
    internal static void ThrowIfUnknown(DSASignatureFormat signatureFormat)
    {
        if (signatureFormat is not (DSASignatureFormat.IeeeP1363FixedFieldConcatenation or DSASignatureFormat.Rfc3279DerSequence))
            throw new CryptographicException($"Unknown signature format '{signatureFormat}'.");
    }

    /// <summary>
    /// Refuses a hash algorithm with no name as the BCL does, naming the <paramref name="hashAlgorithm"/> parameter:
    /// <see cref="ArgumentNullException"/> for a <see langword="null"/> name, <see cref="ArgumentException"/> for an
    /// empty one.
    /// </summary>
    internal static void ThrowIfNoHashName(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm.Name is null)
            throw new ArgumentNullException(nameof(hashAlgorithm));
        if (hashAlgorithm.Name.Length == 0)
            throw new ArgumentException("The value cannot be an empty string.", nameof(hashAlgorithm));
    }

    /// <summary>
    /// Checks the arguments of a <c>SignData(byte[], int, int, HashAlgorithmName)</c> overload as the BCL does, in
    /// its order, and returns the part of <paramref name="data"/> they name.
    /// </summary>
    internal static ReadOnlySpan<byte> Slice(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
    {
        ThrowIfOutOfRange(data, offset, count);
        ThrowIfNoHashName(hashAlgorithm);
        return data.AsSpan(offset, count);
    }

    /// <summary>
    /// Checks the arguments of a <c>VerifyData(byte[], int, int, byte[], HashAlgorithmName)</c> overload as the BCL
    /// does, in its order, and returns the part of <paramref name="data"/> they name.
    /// </summary>
    internal static ReadOnlySpan<byte> Slice(byte[] data, int offset, int count, byte[] signature, HashAlgorithmName hashAlgorithm)
    {
        ThrowIfOutOfRange(data, offset, count);
        ArgumentNullException.ThrowIfNull(signature);
        ThrowIfNoHashName(hashAlgorithm);
        return data.AsSpan(offset, count);
    }

    private static void ThrowIfOutOfRange(byte[] data, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, data.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, data.Length - offset);
    }
}
