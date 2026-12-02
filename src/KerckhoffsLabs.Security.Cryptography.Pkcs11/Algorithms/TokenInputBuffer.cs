using System.Buffers;
using System.Security.Cryptography;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The input a one-shot token call (<c>C_Digest</c>, <c>C_Sign</c>) is given at the end of a BCL streaming
/// contract, collected in one pooled array that is never left holding it: hash and HMAC input can be secret.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="Written"/> is the collected input itself, not a copy, so it can go straight to a span overload.
/// Every byte written is zeroed before the array that holds it is let go: when the buffer grows (the old array
/// is zeroed before it goes back to the pool), on <see cref="Reset"/>, and on <see cref="Dispose"/>. A
/// <see cref="System.IO.MemoryStream"/> does none of this: <c>SetLength(0)</c> leaves the bytes in place, and
/// each array it outgrows is dropped as it is.
/// </para>
/// <para>Not thread-safe, as the <see cref="HashAlgorithm"/> instances that own one are not.</para>
/// </remarks>
internal sealed class TokenInputBuffer : IDisposable
{
    // The first array rented; each growth at least doubles it.
    private const int MinimumCapacity = 256;

    private readonly ArrayPool<byte> _pool;
    private byte[] _array = [];
    private int _length;

    /// <summary>A buffer over the shared array pool.</summary>
    public TokenInputBuffer()
        : this(ArrayPool<byte>.Shared)
    {
    }

    /// <summary>A buffer over <paramref name="pool"/>, so a test can see every array it rents and returns.</summary>
    /// <param name="pool">Where the buffer's arrays come from and go back to.</param>
    public TokenInputBuffer(ArrayPool<byte> pool) => _pool = pool;

    /// <summary>The input collected since the last <see cref="Reset"/>; valid until the next write.</summary>
    public ReadOnlySpan<byte> Written => _array.AsSpan(0, _length);

    /// <summary>Appends <paramref name="data"/>.</summary>
    /// <param name="data">The bytes to collect.</param>
    public void Append(ReadOnlySpan<byte> data)
    {
        EnsureFree(data.Length);
        data.CopyTo(_array.AsSpan(_length));
        _length += data.Length;
    }

    /// <summary>Appends what is left of <paramref name="stream"/>, read straight into the buffer.</summary>
    /// <param name="stream">The stream to read to its end.</param>
    public void AppendFrom(Stream stream)
    {
        int read;
        do
        {
            EnsureFree(1);
            Span<byte> free = _array.AsSpan(_length);
            try
            {
                read = stream.Read(free);
            }
            catch
            {
                // A read that fails may have written part of what it read.
                CryptographicOperations.ZeroMemory(free);
                throw;
            }
            _length += read;
        }
        while (read > 0);
    }

    /// <summary>
    /// Digests the collected input on the token straight into <paramref name="destination"/> (no result array), then
    /// resets: <see cref="HashAlgorithm.TryHashFinal"/> for a hash whose digest is <paramref name="digestSize"/> bytes.
    /// </summary>
    /// <returns><see langword="false"/>, with the input kept, when <paramref name="destination"/> is shorter than <paramref name="digestSize"/>.</returns>
    /// <exception cref="CryptographicException">The token's digest is not <paramref name="digestSize"/> bytes long.</exception>
    public bool TryDigestInto(Pkcs11Session session, Mechanism mechanism, int digestSize, Span<byte> destination, out int bytesWritten)
    {
        if (destination.Length < digestSize)
        {
            bytesWritten = 0;
            return false;
        }

        try
        {
            bool fits = session.TryDigest(mechanism, Written, destination[..digestSize], out bytesWritten);
            return ExactLength(fits, bytesWritten, digestSize, destination, "digest");
        }
        finally
        {
            Reset();
        }
    }

    /// <summary>
    /// Signs the collected input on the token straight into <paramref name="destination"/> (no result array), then
    /// resets: <see cref="HashAlgorithm.TryHashFinal"/> for an HMAC whose MAC is <paramref name="macSize"/> bytes.
    /// </summary>
    /// <returns><see langword="false"/>, with the input kept, when <paramref name="destination"/> is shorter than <paramref name="macSize"/>.</returns>
    /// <exception cref="CryptographicException">The token's MAC is not <paramref name="macSize"/> bytes long.</exception>
    public bool TrySignInto(Pkcs11Key key, Mechanism mechanism, int macSize, Span<byte> destination, out int bytesWritten)
    {
        if (destination.Length < macSize)
        {
            bytesWritten = 0;
            return false;
        }

        try
        {
            bool fits = key.TrySign(mechanism, Written, destination[..macSize], out bytesWritten);
            return ExactLength(fits, bytesWritten, macSize, destination, "HMAC");
        }
        finally
        {
            Reset();
        }
    }

    // The hash's size is fixed, and a destination of that size was given: anything else from the token is its error,
    // not a "too small" for the caller to retry. Nothing it wrote is left behind.
    private static bool ExactLength(bool fits, int written, int expected, Span<byte> destination, string what)
    {
        if (fits && written == expected)
            return true;

        CryptographicOperations.ZeroMemory(destination);
        throw new CryptographicException(fits
            ? $"The token returned a {written}-byte {what}; expected {expected} bytes."
            : $"The token returned a {what} longer than {expected} bytes.");
    }

    /// <summary>Zeroes the collected input and empties the buffer; the array is kept for the next input.</summary>
    public void Reset()
    {
        CryptographicOperations.ZeroMemory(_array.AsSpan(0, _length));
        _length = 0;
    }

    /// <summary>Zeroes the collected input and returns the array to the pool.</summary>
    public void Dispose()
    {
        ReturnArray();
        _length = 0;
    }

    private void EnsureFree(int count)
    {
        if (_array.Length - _length >= count)
            return;

        int required = checked(_length + count);
        int doubled = (int)Math.Min(2L * _array.Length, Array.MaxLength);
        byte[] grown = _pool.Rent(Math.Max(required, Math.Max(doubled, MinimumCapacity)));
        Written.CopyTo(grown);
        ReturnArray();
        _array = grown;
    }

    // Zeroes what the array holds of the input, then gives it back; _length is the caller's to set.
    private void ReturnArray()
    {
        CryptographicOperations.ZeroMemory(_array.AsSpan(0, _length));
        if (_array.Length > 0)
            _pool.Return(_array);
        _array = [];
    }
}
