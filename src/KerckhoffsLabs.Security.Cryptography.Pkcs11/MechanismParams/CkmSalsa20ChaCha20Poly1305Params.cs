using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

/// <summary>
/// High-level wrapper for <see cref="CK_SALSA20_CHACHA20_POLY1305_PARAMS"/>. A managed descriptor:
/// it holds the nonce and AAD as managed arrays and is rebuilt into each call's own scope, so one instance may safely
/// back several mechanisms.
/// </summary>
/// <remarks>
/// <c>ulNonceLen</c> is written in bytes, as NSS, Kryoptic and FreeHSM read it. The v3.2 text gives it in bits, and
/// SoftHSM2 reads it so: pass <c>nonceLengthInBits</c> for such a module, or set
/// <see cref="Pkcs11ModuleBehavior.ChaCha20Poly1305NonceLengthInBits"/>. <see cref="Algorithms.ChaCha20Poly1305Pkcs11"/>
/// probes for the form a module takes the first time it is used against it, and a completed single-part
/// <c>CKM_CHACHA20_POLY1305</c> call teaches the library the form it was given in.
/// </remarks>
public sealed class CkmSalsa20ChaCha20Poly1305Params : MechanismParameters
{
    private readonly byte[] _nonceBytes;
    private readonly byte[] _aadBytes;
    private readonly bool _nonceLengthInBits;

    /// <summary>
    /// Initializes the ChaCha20-Poly1305 / Salsa20-Poly1305 parameters.
    /// </summary>
    /// <param name="nonce">Nonce (typically 12 bytes / 96 bits for ChaCha20-Poly1305).</param>
    /// <param name="aad">Additional authenticated data; pass <see langword="default"/> for none.</param>
    /// <exception cref="ArgumentException">Thrown if <paramref name="nonce"/> is empty.</exception>
    public CkmSalsa20ChaCha20Poly1305Params(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad)
        : this(nonce, aad, nonceLengthInBits: false)
    {
    }

    /// <summary>
    /// Initializes the ChaCha20-Poly1305 / Salsa20-Poly1305 parameters, with <c>ulNonceLen</c> in the unit the module reads.
    /// </summary>
    /// <param name="nonce">Nonce (typically 12 bytes / 96 bits for ChaCha20-Poly1305).</param>
    /// <param name="aad">Additional authenticated data; pass <see langword="default"/> for none.</param>
    /// <param name="nonceLengthInBits">
    /// <see langword="true"/> to write <c>ulNonceLen</c> as the nonce's length in bits (96 for a 12-byte nonce), as the
    /// v3.2 text has it and SoftHSM2 reads it; <see langword="false"/> for bytes, as NSS, Kryoptic and FreeHSM read it.
    /// </param>
    /// <exception cref="ArgumentException">Thrown if <paramref name="nonce"/> is empty.</exception>
    public CkmSalsa20ChaCha20Poly1305Params(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, bool nonceLengthInBits)
    {
        if (nonce.IsEmpty) throw new ArgumentException("Nonce must not be empty.", nameof(nonce));

        _nonceBytes = nonce.ToArray();
        _aadBytes = aad.IsEmpty ? [] : aad.ToArray();
        _nonceLengthInBits = nonceLengthInBits;
    }

    /// <summary>Whether <c>ulNonceLen</c> is written in bits.</summary>
    internal bool NonceLengthInBits => _nonceLengthInBits;

    /// <inheritdoc/>
    internal override Pkcs11ParameterBlock BuildMarshalable(MechanismParameterScope scope)
    {
        return scope.WriteParameter(new CK_SALSA20_CHACHA20_POLY1305_PARAMS
        {
            Nonce = scope.Write(_nonceBytes),
            NonceLen = (NativeCULong)(_nonceLengthInBits ? _nonceBytes.Length * 8 : _nonceBytes.Length),
            AAD = scope.Write(_aadBytes),
            AADLen = (NativeCULong)_aadBytes.Length,
        });
    }
}
