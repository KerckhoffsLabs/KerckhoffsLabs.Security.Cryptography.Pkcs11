namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The BCL <c>TrySignData</c> contract over <see cref="Pkcs11Key.TrySign"/>: the signature goes straight into the
/// caller's span, except where the BCL allows what <see cref="Pkcs11Key.TrySign"/> refuses.
/// </summary>
internal static class SignatureSpan
{
    /// <summary>
    /// Signs <paramref name="input"/> into <paramref name="destination"/>. The BCL lets the signature overwrite the data
    /// it signs; <see cref="Pkcs11Key.TrySign"/> does not, as the token reads one while it writes the other, so an
    /// overlapping destination is signed into an array and copied.
    /// </summary>
    /// <returns><see langword="false"/>, with <paramref name="bytesWritten"/> 0, when the signature does not fit.</returns>
    internal static bool TrySign(Pkcs11Key key, Mechanism mechanism, ReadOnlySpan<byte> input, Span<byte> destination, out int bytesWritten)
    {
        if (!input.Overlaps(destination))
            return key.TrySign(mechanism, input, destination, out bytesWritten);

        byte[] signature = key.Sign(mechanism, input);
        if (signature.Length > destination.Length)
        {
            bytesWritten = 0;
            return false;
        }

        signature.CopyTo(destination);
        bytesWritten = signature.Length;
        return true;
    }

    /// <summary>
    /// Whether a signature of <paramref name="signatureLength"/> bytes, when the key fixes it (non-zero), cannot fit
    /// <paramref name="destination"/>: then the token is not asked to sign at all.
    /// </summary>
    internal static bool CannotFit(int signatureLength, Span<byte> destination, out int bytesWritten)
    {
        bytesWritten = 0;
        return signatureLength > 0 && destination.Length < signatureLength;
    }
}
