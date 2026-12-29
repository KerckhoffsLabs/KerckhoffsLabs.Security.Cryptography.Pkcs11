using System.Formats.Asn1;
using System.Security.Cryptography;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The RFC 3279 DER encoding of a DSA or ECDSA signature, converted to and from the r‖s form the token's
/// <c>CKM_DSA</c> and <c>CKM_ECDSA</c> mechanisms (and their combined-hash variants) take and return, as the
/// BCL's own conversion does.
/// </summary>
internal static class DssSignatureEncoding
{
    /// <summary>
    /// Converts a DER <c>Dss-Sig-Value { r, s }</c> to r‖s, each left-padded to <paramref name="fieldLength"/>
    /// bytes. Returns <see langword="null"/> when the encoding is malformed or a value does not fit, where the
    /// BCL's conversion throws and its caller returns false.
    /// </summary>
    public static byte[]? DerToIeeeP1363(ReadOnlySpan<byte> signature, int fieldLength)
    {
        try
        {
            AsnDecoder.ReadSequence(signature, AsnEncodingRules.DER, out int offset, out int length, out int consumed);
            if (consumed != signature.Length)
                return null;
            ReadOnlySpan<byte> sequence = signature.Slice(offset, length);
            ReadOnlySpan<byte> r = AsnDecoder.ReadIntegerBytes(sequence, AsnEncodingRules.DER, out consumed);
            sequence = sequence[consumed..];
            ReadOnlySpan<byte> s = AsnDecoder.ReadIntegerBytes(sequence, AsnEncodingRules.DER, out consumed);
            if (consumed != sequence.Length)
                return null;

            byte[] ieee = new byte[2 * fieldLength];
            return TryCopyField(r, ieee.AsSpan(0, fieldLength)) && TryCopyField(s, ieee.AsSpan(fieldLength))
                ? ieee
                : null;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    // A DER INTEGER is one byte longer than the field only for the zero that keeps a set high bit positive.
    private static bool TryCopyField(ReadOnlySpan<byte> field, Span<byte> destination)
    {
        if (field.Length > destination.Length)
        {
            if (field.Length != destination.Length + 1 || field is not [0, > 0x7F, ..])
                return false;
            field = field[1..];
        }
        field.CopyTo(destination[(destination.Length - field.Length)..]);
        return true;
    }

    /// <summary>
    /// Writes the r‖s signature a token returned, r and s each half of it, as a DER <c>Dss-Sig-Value { r, s }</c>
    /// into <paramref name="destination"/>: each value as a non-negative INTEGER, its leading zeros dropped.
    /// </summary>
    /// <returns><see langword="false"/>, with <paramref name="bytesWritten"/> 0, when the encoding does not fit.</returns>
    /// <exception cref="CryptographicException">Thrown when <paramref name="signature"/> is empty or of odd length,
    /// which no conforming token returns.</exception>
    public static bool TryIeeeP1363ToDer(ReadOnlySpan<byte> signature, Span<byte> destination, out int bytesWritten)
        => WriteDer(signature).TryEncode(destination, out bytesWritten);

    /// <summary>As <see cref="TryIeeeP1363ToDer"/>, into a new array.</summary>
    /// <exception cref="CryptographicException">Thrown when <paramref name="signature"/> is empty or of odd length.</exception>
    public static byte[] IeeeP1363ToDer(ReadOnlySpan<byte> signature) => WriteDer(signature).Encode();

    private static AsnWriter WriteDer(ReadOnlySpan<byte> signature)
    {
        if (signature.IsEmpty || signature.Length % 2 != 0)
            throw new CryptographicException($"The token returned an r‖s signature of {signature.Length} bytes, which is not two equal halves.");

        int half = signature.Length / 2;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteIntegerUnsigned(WithoutLeadingZeros(signature[..half]));
            writer.WriteIntegerUnsigned(WithoutLeadingZeros(signature[half..]));
        }
        return writer;
    }

    // WriteIntegerUnsigned takes the minimal big-endian magnitude (it adds the zero a set high bit needs itself);
    // a value that is all zeros keeps one.
    private static ReadOnlySpan<byte> WithoutLeadingZeros(ReadOnlySpan<byte> value)
    {
        int start = 0;
        while (start < value.Length - 1 && value[start] == 0)
            start++;
        return value[start..];
    }
}
