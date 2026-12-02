using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned <see cref="SHA256"/> implementation backed by a PKCS#11 token's digest mechanism
/// (<c>CKM_SHA256</c>), analogous to the framework's <c>SHA256Cng</c> (which is backed by Windows
/// CNG). Hashing happens on the token rather than in managed code. Does NOT take ownership of the
/// supplied <see cref="Pkcs11Session"/>.
/// </summary>
/// <remarks>
/// <para>
/// PKCS#11 single-part digest is one-shot (<c>C_DigestInit</c> + <c>C_Digest</c>); there is no
/// portable streaming digest in the BCL-mappable surface here. This class bridges the BCL's
/// streaming <see cref="HashAlgorithm.HashCore(byte[], int, int)"/> / <see cref="HashAlgorithm.HashFinal"/>
/// contract by buffering everything written and issuing a single <see cref="Pkcs11Session.Digest"/>
/// on finalization. The buffered input is zeroed after the digest, on <see cref="Initialize"/> and on
/// dispose, and whenever the buffer outgrows an array.
/// </para>
/// <para>
/// Memory usage grows linearly with accumulated input — fine for typical message hashing; for
/// multi-gigabyte streams prefer a software SHA-256. The session is borrowed and not disposed.
/// </para>
/// </remarks>
public sealed class SHA256Pkcs11 : SHA256
{
    private readonly Pkcs11Session _session;
    private readonly TokenInputBuffer _input = new();

    /// <summary>
    /// Initialises a new PKCS#11-backed SHA-256 instance over <paramref name="session"/>.
    /// </summary>
    /// <param name="session">An open session whose token supports <c>CKM_SHA256</c>. Borrowed,
    /// not owned — the caller remains responsible for disposing it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="session"/> is null.</exception>
    public SHA256Pkcs11(Pkcs11Session session)
    {
        ArgumentNullException.ThrowIfNull(session);
        _session = session;
        // SHA256's base constructor already fixes HashSizeValue at 256.
    }

    /// <summary>Zeroes and empties the internal buffer so the instance can be reused for a new computation.</summary>
    public override void Initialize() => _input.Reset();

    /// <inheritdoc/>
    protected override void HashCore(byte[] array, int ibStart, int cbSize)
        => _input.Append(array.AsSpan(ibStart, cbSize));

    /// <inheritdoc/>
    protected override void HashCore(ReadOnlySpan<byte> source)
        => _input.Append(source);

    /// <inheritdoc/>
    protected override byte[] HashFinal()
    {
        var mech = new Mechanism(CKM.CKM_SHA256);
        try
        {
            return _session.Digest(mech, _input.Written);
        }
        finally
        {
            _input.Reset();
        }
    }

    /// <inheritdoc/>
    /// <remarks>The digest goes straight into <paramref name="destination"/>, with no result array.</remarks>
    protected override bool TryHashFinal(Span<byte> destination, out int bytesWritten)
        => _input.TryDigestInto(_session, new Mechanism(CKM.CKM_SHA256), HashSizeValue / 8, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing) _input.Dispose();
        base.Dispose(disposing);
    }
}
