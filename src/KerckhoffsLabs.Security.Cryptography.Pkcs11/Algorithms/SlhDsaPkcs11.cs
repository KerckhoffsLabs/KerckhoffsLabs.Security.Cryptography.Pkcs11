using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.KeyMaterial;

// SlhDsa (FIPS 205) is an evaluation-only BCL type in .NET 10 (SYSLIB5006), so this adapter is itself
// marked [Experimental("SYSLIB5006")] (see the class) to propagate that status to its consumers —
// exactly as the BCL marks SlhDsa. (MLDsa and MLKem were stabilized in .NET 10, so MLDsaPkcs11 /
// MLKemPkcs11 are not marked.) The file-scoped pragma below suppresses the diagnostic for this
// adapter's own internal use of the experimental SlhDsa type.
#pragma warning disable SYSLIB5006

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned SLH-DSA (FIPS 205) provider backed by a PKCS#11 <see cref="Pkcs11Key"/>.
/// Does NOT take ownership of the underlying key.
/// </summary>
/// <remarks>
/// <para>
/// Subclasses <see cref="SlhDsa"/> so callers can pass this instance anywhere a BCL
/// <c>SlhDsa</c> is accepted. The parameter set (one of the twelve SLH-DSA-SHA2 / SHAKE,
/// 128/192/256, s/f variants) is discovered from the token by reading
/// <c>CKA_PARAMETER_SET</c> on a reachable handle.
/// </para>
/// <para>
/// Signing forwards to <c>CKM_SLH_DSA</c>; the token performs the actual signature operation
/// on the non-extractable private key. Pre-hash mode (<c>HashSLH-DSA</c>) is not supported
/// because PKCS#11 v3.2's <c>CKM_HASH_SLH_DSA_*</c> mechanisms hash their own input rather than
/// accepting a caller-supplied digest.
/// </para>
/// <para>
/// Private-key export (raw key bytes, PKCS#8) is refused: PKCS#11 keys are non-extractable by
/// design. Public-key export reads <c>CKA_VALUE</c> from the public handle, which holds the
/// FIPS 205 standard public-key encoding.
/// </para>
/// <para>
/// A private key with <c>CKA_ALWAYS_AUTHENTICATE</c> is re-authenticated for each signature with the PIN from its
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
/// <see cref="Pkcs11SessionPool"/> instead (<see cref="SlhDsaPkcs11(Pkcs11Key, Pkcs11SessionPool)"/>), which runs each operation
/// on a session rented for it, so one instance serves every thread.
/// </para>
/// </remarks>
[Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
public sealed class SlhDsaPkcs11 : SlhDsa
{
    private readonly AdapterKey _keys;

    /// <summary>
    /// Wraps a PKCS#11 SLH-DSA key as a BCL <see cref="SlhDsa"/> instance. Does not take ownership — disposing this
    /// provider does not dispose <paramref name="key"/>.
    /// </summary>
    /// <param name="key">A token-resident SLH-DSA key (<see cref="CKK.CKK_SLH_DSA"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not an SLH-DSA key, or its parameter set is unrecognized / unreadable.</exception>
    public SlhDsaPkcs11(Pkcs11Key key)
        : this(AdapterKey.Fixed(Require(key)))
    {
    }

    /// <summary>
    /// Wraps a PKCS#11 SLH-DSA key as a BCL <see cref="SlhDsa"/> instance that runs each operation on a session rented
    /// from <paramref name="pool"/>, and so is safe to share between threads, as the BCL's own <see cref="SlhDsa"/>
    /// types are. Does not take ownership of either: disposing this provider disposes neither <paramref name="key"/> nor
    /// <paramref name="pool"/>.
    /// </summary>
    /// <remarks>
    /// As <see cref="RSAPkcs11(Pkcs11Key, Pkcs11SessionPool)"/>: a session is rented here to read the key, then once per
    /// operation; <paramref name="key"/> must be on the token of the pool's sessions, and its own session is never used,
    /// except that a session object (<c>CKA_TOKEN</c> false) needs it kept open.
    /// </remarks>
    /// <param name="key">A token-resident SLH-DSA key (<see cref="CKK.CKK_SLH_DSA"/>), on the token of <paramref name="pool"/>'s sessions.</param>
    /// <param name="pool">The pool whose sessions run the operations.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> or <paramref name="pool"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not an SLH-DSA key, or its parameter set is
    /// unrecognized / unreadable; or it is on another token than <paramref name="pool"/>'s sessions, or is a session
    /// object made through a pooled session.</exception>
    /// <exception cref="TimeoutException">Every session of <paramref name="pool"/> stayed rented for its wait timeout.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="key"/> or <paramref name="pool"/> is disposed.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the reads of the key, or from renting a session.</exception>
    public SlhDsaPkcs11(Pkcs11Key key, Pkcs11SessionPool pool)
        : this(AdapterKey.Pooled(Require(key), RequirePool(pool)))
    {
    }

    private SlhDsaPkcs11(AdapterKey keys)
        : base(ResolveAlgorithm(keys))
    {
        _keys = keys;
    }

    private static Pkcs11Key Require(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeyType != CKK.CKK_SLH_DSA)
            throw new ArgumentException(
                $"Expected an SLH-DSA key, got {key.KeyType}.", nameof(key));
        return key;
    }

    private static Pkcs11SessionPool RequirePool(Pkcs11SessionPool pool)
    {
        ArgumentNullException.ThrowIfNull(pool);
        return pool;
    }

    // -----------------------------------------------------------------------
    // Sign / verify — pure SLH-DSA (CKM_SLH_DSA)
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    protected override void SignDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        Span<byte> destination)
    {
        if (context.Length > 255)
            throw new ArgumentException("SLH-DSA context must be at most 255 bytes.", nameof(context));

        var mech = Pkcs11MechanismMap.SlhDsaSign(context: context);
        byte[] sig;
        using (AdapterKey.Use use = _keys.Rent())
        {
            try
            {
                sig = use.Key.Sign(mech, data);
            }
            catch (Exception ex) when (use.Observe(ex))
            {
                throw;
            }
        }
        CopyExact(sig, destination, Algorithm.SignatureSizeInBytes);
    }

    /// <inheritdoc/>
    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> signature)
    {
        if (context.Length > 255)
            throw new ArgumentException("SLH-DSA context must be at most 255 bytes.", nameof(context));

        var mech = Pkcs11MechanismMap.SlhDsaSign(context: context);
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

    // -----------------------------------------------------------------------
    // Sign / verify — HashSLH-DSA — not implementable on PKCS#11 v3.2
    // -----------------------------------------------------------------------
    //
    // The BCL SignPreHash / VerifyPreHash contracts pass the pre-computed digest of the
    // message; the implementation is expected to produce / verify a HashSLH-DSA signature
    // (FIPS 205 §10.2.2) over that digest. PKCS#11 v3.2's CKM_HASH_SLH_DSA_<H> takes the
    // MESSAGE and hashes it internally, so feeding it the caller's pre-computed hash would
    // sign H(H(M)) and interoperate with nothing; CKM_SLH_DSA uses the 0x00 (pure) domain
    // prefix, never 0x01 (HashSLH-DSA). No mechanism accepts a caller-supplied pre-hash, so
    // throw rather than silently produce non-interoperable signatures.

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">
    /// Always thrown. PKCS#11 v3.2 has no mechanism that accepts a caller-supplied
    /// pre-hash for HashSLH-DSA; <c>CKM_HASH_SLH_DSA_*</c> hashes its own input.
    /// </exception>
    protected override void SignPreHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> context,
        string hashAlgorithmOid,
        Span<byte> destination)
        => throw new NotSupportedException(
            "HashSLH-DSA pre-hash signing is not supported by PKCS#11 v3.2: " +
            "CKM_HASH_SLH_DSA_* hashes its own input, and CKM_SLH_DSA uses the 0x00 (pure) " +
            "domain prefix rather than 0x01 (HashSLH-DSA). " +
            "Use SignData(message, context) with CKM_SLH_DSA instead, or sign the digest " +
            "with another HashSLH-DSA implementation.");

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">Always thrown. See <see cref="SignPreHashCore"/>.</exception>
    protected override bool VerifyPreHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> context,
        string hashAlgorithmOid,
        ReadOnlySpan<byte> signature)
        => throw new NotSupportedException(
            "HashSLH-DSA pre-hash verification is not supported by PKCS#11 v3.2. " +
            "See SignPreHashCore for details.");

    // -----------------------------------------------------------------------
    // Key material
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <remarks>Reads <c>CKA_VALUE</c> from the public-key handle (FIPS 205 standard public-key encoding).</remarks>
    /// <exception cref="Pkcs11Exception">No public-key object, <c>CKA_VALUE</c> is sensitive, or the token returned a length other than the parameter set's.</exception>
    protected override void ExportSlhDsaPublicKeyCore(Span<byte> destination)
    {
        // Read from the public-key object only, and length-checked against the parameter set: see
        // Pkcs11Key.Export.
        using AdapterKey.Use use = _keys.Rent();
        try
        {
            use.Key.Export(Pkcs11KeyBlobFormat.RawPublicKey).CopyTo(destination);
        }
        catch (Exception ex) when (use.Observe(ex))
        {
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="CryptoPolicyViolationException">Always thrown. PKCS#11 keys are non-extractable.</exception>
    protected override void ExportSlhDsaPrivateKeyCore(Span<byte> destination)
        => throw new CryptoPolicyViolationException(
            "Refusing to export SLH-DSA private key bytes. PKCS#11 keys are non-extractable by design.");

    /// <inheritdoc/>
    /// <exception cref="CryptoPolicyViolationException">Always thrown.</exception>
    protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten)
        => throw new CryptoPolicyViolationException(
            "Refusing to export SLH-DSA private key as PKCS#8. PKCS#11 keys are non-extractable by design.");

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private static SlhDsaAlgorithm ResolveAlgorithm(AdapterKey keys)
    {
        using AdapterKey.Use use = keys.Rent();
        using var attrs = use.Key.GetAttributeValue(CKA.CKA_PARAMETER_SET);
        if (attrs[0].CannotBeRead)
            throw new ArgumentException(
                "SLH-DSA key's CKA_PARAMETER_SET is not readable.", "key");

        ulong parameterSet = attrs[0].GetValueAsUlong();
        return PostQuantumParameterSets.AlgorithmOf<SlhDsaAlgorithm>(CKK.CKK_SLH_DSA, parameterSet)
            ?? throw new ArgumentException($"Unrecognized SLH-DSA parameter set 0x{parameterSet:X}.", "key");
    }

    private static void CopyExact(byte[] source, Span<byte> destination, int expectedLength)
    {
        if (source.Length != expectedLength)
            throw ModuleOutput.WrongLength("C_Sign", "SLH-DSA signature", source.Length, expectedLength);
        source.CopyTo(destination);
    }
}
