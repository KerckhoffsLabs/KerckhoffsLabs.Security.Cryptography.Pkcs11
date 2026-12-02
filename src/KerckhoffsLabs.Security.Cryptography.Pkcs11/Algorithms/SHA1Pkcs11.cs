using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

// This file builds the very mechanisms the secure-by-default policy gates: it sits on the
// enforcement side of the check (the session's crypto policy check rejects them at the point of
// use unless the session's crypto policy permits it), whereas KLPKCS11009 exists to warn a *caller* who selects one.
#pragma warning disable KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned <see cref="SHA1"/> implementation backed by a PKCS#11 token's digest mechanism
/// (<c>CKM_SHA_1</c>), analogous to the framework's <c>SHA1Cng</c>. Does NOT take ownership of the
/// supplied <see cref="Pkcs11Session"/>.
/// </summary>
/// <remarks>
/// <para>
/// SHA-1 is broken (SHAttered demonstrated practical collisions); it is provided only for interop
/// with legacy systems. Just as <c>SHA1Cng</c> throws <see cref="CryptographicException"/> when the
/// Windows FIPS policy is enabled, this type is gated by the library's secure-defaults policy:
/// computing a hash throws <see cref="CryptoPolicyViolationException"/> unless the supplied
/// session's <see cref="Pkcs11Session.Policy"/> permits it (see <see cref="Pkcs11Session.UsePolicy"/>
/// to opt in for a single operation). Prefer <see cref="SHA256Pkcs11"/> or stronger.
/// </para>
/// <para>
/// PKCS#11 single-part digest is one-shot; this class buffers input written via
/// <c>HashCore</c> and issues a single <see cref="Pkcs11Session.Digest"/> on finalization
/// (see <see cref="SHA256Pkcs11"/>). The session is borrowed and not disposed.
/// </para>
/// </remarks>
[Obsolete("SHA-1 is broken (SHAttered demonstrated practical collisions). Use SHA256Pkcs11 or stronger. " +
          "SHA1Pkcs11 throws CryptoPolicyViolationException unless a policy that permits it (e.g. Pkcs11Session.UsePolicy(CryptoPolicy.AllowInsecure)) is in effect.",
    DiagnosticId = DiagnosticIds.Sha1,
    UrlFormat = DiagnosticIds.UrlFormat)]
public sealed class SHA1Pkcs11 : SHA1
{
    private readonly Pkcs11Session _session;
    private readonly TokenInputBuffer _input = new();

    /// <summary>
    /// Initialises a new PKCS#11-backed SHA-1 instance over <paramref name="session"/>.
    /// </summary>
    /// <param name="session">An open session whose token supports <c>CKM_SHA_1</c>. Borrowed,
    /// not owned — the caller remains responsible for disposing it. Computing a hash requires
    /// the session's <see cref="Pkcs11Session.Policy"/> to permit it, otherwise the
    /// secure-defaults gate throws <see cref="CryptoPolicyViolationException"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="session"/> is null.</exception>
    public SHA1Pkcs11(Pkcs11Session session)
    {
        ArgumentNullException.ThrowIfNull(session);
        _session = session;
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
        var mech = new Mechanism(CKM.CKM_SHA_1);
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
        => _input.TryDigestInto(_session, new Mechanism(CKM.CKM_SHA_1), HashSizeValue / 8, destination, out bytesWritten);

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing) _input.Dispose();
        base.Dispose(disposing);
    }
}
