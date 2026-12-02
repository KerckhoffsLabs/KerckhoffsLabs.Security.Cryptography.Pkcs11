using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned <see cref="SHA3_512"/> implementation backed by a PKCS#11 token's digest mechanism
/// (<c>CKM_SHA3_512</c>). Hashing happens on the token rather than in managed code. Does NOT take
/// ownership of the supplied <see cref="Pkcs11Session"/>.
/// </summary>
/// <remarks>
/// <para>
/// PKCS#11 single-part digest is one-shot (<c>C_DigestInit</c> + <c>C_Digest</c>); this class bridges
/// the BCL's streaming <see cref="HashAlgorithm.HashCore(byte[], int, int)"/> / <see cref="HashAlgorithm.HashFinal"/>
/// contract by buffering everything written and issuing a single <see cref="Pkcs11Session.Digest"/>
/// on finalization (mirrors <see cref="SHA3_256Pkcs11"/>).
/// </para>
/// <para>
/// SHA3-512 (FIPS 202) is a secure hash and is not gated by the secure-defaults policy. The token must
/// implement <c>CKM_SHA3_512</c> — not all do (SoftHSM, for example, does not). Memory usage grows
/// linearly with accumulated input; the session is borrowed and not disposed.
/// </para>
/// </remarks>
public sealed class SHA3_512Pkcs11 : SHA3_512
{
    private readonly Pkcs11Session _session;
    private readonly TokenInputBuffer _input = new();

    /// <summary>
    /// Initialises a new PKCS#11-backed SHA3-512 instance over <paramref name="session"/>.
    /// </summary>
    /// <param name="session">An open session whose token supports <c>CKM_SHA3_512</c>. Borrowed,
    /// not owned — the caller remains responsible for disposing it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="session"/> is null.</exception>
    public SHA3_512Pkcs11(Pkcs11Session session)
    {
        ArgumentNullException.ThrowIfNull(session);
        _session = session;
        // SHA3_512's base constructor already fixes HashSizeValue at 512.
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
        var mech = new Mechanism(CKM.CKM_SHA3_512);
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
        => _input.TryDigestInto(_session, new Mechanism(CKM.CKM_SHA3_512), HashSizeValue / 8, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing) _input.Dispose();
        base.Dispose(disposing);
    }
}
