using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

// This file builds the very mechanisms the secure-by-default policy gates: it sits on the
// enforcement side of the check (the session's crypto policy check rejects them at the point of
// use unless the session's crypto policy permits it), whereas KLPKCS11009 exists to warn a *caller* who selects one.
#pragma warning disable KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned ECDsa provider backed by a PKCS#11 <c>Pkcs11Key</c>. Does NOT take ownership.
/// </summary>
/// <remarks>
/// <para>
/// Subclasses <see cref="ECDsa"/> so callers can pass this instance anywhere a BCL
/// <c>ECDsa</c> is accepted (e.g. <c>ECDsaCertificateExtensions</c>, ASP.NET Core signing).
/// </para>
/// <para>
/// Every <c>SignData</c>, <c>TrySignData</c> and <c>VerifyData</c> overload that takes the message as an array or
/// a span, in either <see cref="DSASignatureFormat"/>, sends the message to the token: the combined mechanism
/// (e.g. <c>CKM_ECDSA_SHA256</c>) hashes and signs it there when the token lists it for <c>CKF_SIGN</c> or
/// <c>CKF_VERIFY</c>; otherwise the message is hashed here and the digest goes to raw <c>CKM_ECDSA</c>. So a key
/// whose <c>CKA_ALLOWED_MECHANISMS</c> names only the combined mechanism signs and verifies whichever overload a
/// caller or a framework picks. The choice follows the token's mechanism list, not the key's
/// <c>CKA_ALLOWED_MECHANISMS</c>: a key that allows raw <c>CKM_ECDSA</c> only, on a token that lists the combined
/// mechanism, signs through <see cref="SignHash(byte[])"/>. The <see cref="Stream"/> overloads hash on the host
/// and use raw <c>CKM_ECDSA</c>, as <c>C_Sign</c> takes the message in one part. A DER signature is converted
/// from and to the token's r‖s here. SHA-224, which has no <see cref="HashAlgorithmName"/> constant and which
/// the BCL cannot compute, signs through every array and span overload where the token has
/// <c>CKM_ECDSA_SHA224</c> or the <c>CKM_SHA224</c> digest.
/// </para>
/// <para>
/// Signature sizes come from the library's <see cref="Pkcs11LibraryOptions.CurveCatalog"/>.
/// <see cref="AsymmetricAlgorithm.KeySize"/> is the curve's field size, as the BCL reports it. The r‖s
/// (IEEE P1363) form is the token's: r and s each take the length of the group order n, as PKCS#11 defines
/// them. On secp160k1, secp160r1, secp160r2 and secp224k1, n is one bit longer than the field, so an r‖s
/// signature is two bytes longer than the BCL's own for the curve, and than
/// <see cref="ECDsa.GetMaxSignatureSize(DSASignatureFormat)"/>, which is not virtual and sizes from
/// <c>KeySize</c>. The DER form is the same on both sides.
/// </para>
/// <para>
/// On a curve the catalog doesn't list, <c>KeySize</c> stays 0 and a DER signature can't be converted
/// for the token, so it does not verify; describe the curve with <see cref="Pkcs11CurveCatalog.With(Pkcs11CurveInfo)"/>.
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
/// Not safe for concurrent use: every operation runs on the key's one session, which refuses a second operation while
/// one is in progress on another thread with <see cref="System.InvalidOperationException"/>, the BCL's exception for
/// misuse of an object's state, not a <see cref="System.Security.Cryptography.CryptographicException"/>. A host that
/// signs from several threads at once (an ASP.NET Core singleton signing key) gives each thread its own session and
/// key, or serializes its calls.
/// </para>
/// </remarks>
public sealed class ECDsaPkcs11 : ECDsa
{
    private readonly Pkcs11Key _key;

    // The length of r and of s in the token's r‖s signature, (order bits + 7) / 8; 0 for a curve the
    // library's catalog doesn't list.
    private readonly int _signatureFieldSize;

    /// <summary>
    /// Wraps a PKCS#11 EC key as a BCL <see cref="ECDsa"/> instance. Does not take
    /// ownership — disposing this provider does not dispose <paramref name="key"/>.
    /// </summary>
    /// <param name="key">A token-resident PKCS#11 key whose <see cref="Pkcs11Key.KeyType"/>
    /// is <see cref="CKK.CKK_EC"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="key"/> is not an EC key.</exception>
    public ECDsaPkcs11(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeyType != CKK.CKK_EC)
            throw new ArgumentException(
                $"Expected an EC key, got {key.KeyType}.", nameof(key));
        _key = key;

        // Reflect the token key's real curve: KeySize is its field size, and r and s are each as long as
        // its group order. Best-effort: the ECDsa base constructor leaves KeySize=0 (via KeySizeValue),
        // which we keep if the curve can't be identified. Neither size can be derived from the key itself:
        // CKA_EC_PARAMS is only the curve's OID, and CKA_EC_POINT gives the field's byte length, which the
        // order's can exceed by one (secp224k1).
        if (AsymmetricKeySize.TryReadEcCurve(key) is { } curve)
        {
            KeySizeValue = curve.FieldSizeBits;
            LegalKeySizesValue = AsymmetricKeySize.Only(curve.FieldSizeBits);
            _signatureFieldSize = (curve.OrderSizeBits + 7) / 8;
        }
    }

    // -----------------------------------------------------------------------
    // Signing and verifying data — every overload goes through one on-token path
    // -----------------------------------------------------------------------
    //
    // The BCL routes its SignData, TrySignData and VerifyData overloads through four virtuals per direction:
    // SignData(byte[], int, int, …) (which SignData(byte[], …) calls), TrySignData(ReadOnlySpan, …),
    // SignDataCore(ReadOnlySpan, …) and TrySignDataCore (every DSASignatureFormat overload, and the span
    // SignData overloads); VerifyData(byte[], int, int, …) (which VerifyData(byte[], byte[], …) calls),
    // VerifyData(ReadOnlySpan, …) and VerifyDataCore(ReadOnlySpan, …). Left to the base class, each hashes in
    // managed code and signs the digest with raw CKM_ECDSA. Overriding all of them sends the message to the
    // token whichever overload a caller, or a framework, picks.

    /// <inheritdoc/>
    /// <remarks>Signs on the token as <see cref="TrySignData(ReadOnlySpan{byte}, Span{byte}, HashAlgorithmName, out int)"/> does.</remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> is <see langword="null"/>, or <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="offset"/> or <paramref name="count"/> is negative or outside the bounds of <paramref name="data"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512, or is SHA-224 on a token with neither <c>CKM_ECDSA_SHA224</c> nor the <c>CKM_SHA224</c> digest.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is SHA-3, the token lacks the combined <c>CKM_ECDSA_SHA3_*</c> mechanism, and the platform has no SHA-3.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown when the wrapped key's session's <see cref="Pkcs11Session.Policy"/> refuses <paramref name="hashAlgorithm"/> or the mechanism for signing: SHA-1 and SHA-224 unless it permits them.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] SignData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, data.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, data.Length - offset);
        ArgumentException.ThrowIfNullOrEmpty(hashAlgorithm.Name, nameof(hashAlgorithm));

        return SignDataOnToken(data.AsSpan(offset, count), hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// The message goes to the token whole, to be hashed and signed by the combined mechanism (e.g.
    /// <c>CKM_ECDSA_SHA256</c> for SHA-256) when the token lists it for signing; otherwise it is hashed here and
    /// the digest signed with raw <c>CKM_ECDSA</c>. Every <c>SignData</c> and <c>TrySignData</c> overload that
    /// takes the message as an array or a span signs this way.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512, or is SHA-224 on a token with neither <c>CKM_ECDSA_SHA224</c> nor the <c>CKM_SHA224</c> digest.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is SHA-3, the token lacks the combined <c>CKM_ECDSA_SHA3_*</c> mechanism, and the platform has no SHA-3.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown when the wrapped key's session's <see cref="Pkcs11Session.Policy"/> refuses <paramref name="hashAlgorithm"/> or the mechanism for signing: SHA-1 and SHA-224 unless it permits them.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override bool TrySignData(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten)
    {
        ArgumentException.ThrowIfNullOrEmpty(hashAlgorithm.Name, nameof(hashAlgorithm));
        return TrySignDataOnToken(data, destination, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out bytesWritten);
    }

    /// <inheritdoc/>
    /// <remarks>Signs on the token as <see cref="TrySignData(ReadOnlySpan{byte}, Span{byte}, HashAlgorithmName, out int)"/> does.</remarks>
    protected override byte[] SignDataCore(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
        => SignDataOnToken(data, hashAlgorithm, signatureFormat);

    /// <inheritdoc/>
    /// <remarks>Signs on the token as <see cref="TrySignData(ReadOnlySpan{byte}, Span{byte}, HashAlgorithmName, out int)"/> does.</remarks>
    protected override bool TrySignDataCore(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        HashAlgorithmName hashAlgorithm,
        DSASignatureFormat signatureFormat,
        out int bytesWritten)
        => TrySignDataOnToken(data, destination, hashAlgorithm, signatureFormat, out bytesWritten);

    // The signing path every data overload but the Stream ones takes. The base class's own SignDataCore sizes
    // its buffer from GetMaxSignatureSize, which is not virtual and sizes r‖s from the field rather than the
    // order: on secp160r1 and secp224k1 it is two bytes short. This signs into an array the token's size.
    private byte[] SignDataOnToken(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = SigningMechanism(hashAlgorithm, data, CKF.CKF_SIGN, CryptoOperation.Sign, out byte[]? hash);
        // r‖s, exactly twice the group order's length on a known curve: one C_Sign, no length query.
        byte[] ieee = SignatureSpan.Sign(_key, mechanism, hash is null ? data : hash, 2 * _signatureFieldSize);
        return signatureFormat == DSASignatureFormat.Rfc3279DerSequence ? DssSignatureEncoding.IeeeP1363ToDer(ieee) : ieee;
    }

    private bool TrySignDataOnToken(
        ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat, out int bytesWritten)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = SigningMechanism(hashAlgorithm, data, CKF.CKF_SIGN, CryptoOperation.Sign, out byte[]? hash);
        ReadOnlySpan<byte> input = hash is null ? data : hash;
        if (signatureFormat == DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        {
            // Exactly twice the group order's length when the curve is known: a shorter destination is
            // refused before the token signs.
            if (SignatureSpan.CannotFit(2 * _signatureFieldSize, destination, out bytesWritten))
                return false;
            return SignatureSpan.TrySign(_key, mechanism, input, destination, out bytesWritten);
        }

        // A DER signature's length depends on r and s, so it is known only once the token has signed.
        byte[] ieee = SignatureSpan.Sign(_key, mechanism, input, 2 * _signatureFieldSize);
        return DssSignatureEncoding.TryIeeeP1363ToDer(ieee, destination, out bytesWritten);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// The message goes to the token whole, to be hashed and verified by the combined mechanism (e.g.
    /// <c>CKM_ECDSA_SHA256</c>) when the token lists it for verification; otherwise it is hashed here and the
    /// digest verified with raw <c>CKM_ECDSA</c>. Every <c>VerifyData</c> overload that takes the message as an
    /// array or a span verifies this way.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512 or SHA3-256/384/512, or is SHA-224 on a token with neither <c>CKM_ECDSA_SHA224</c> nor the <c>CKM_SHA224</c> digest.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is SHA-3, the token lacks the combined <c>CKM_ECDSA_SHA3_*</c> mechanism, and the platform has no SHA-3.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown when the wrapped key's session's <see cref="Pkcs11Session.Policy"/> refuses <paramref name="hashAlgorithm"/> or the mechanism for verification.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm)
    {
        ArgumentException.ThrowIfNullOrEmpty(hashAlgorithm.Name, nameof(hashAlgorithm));
        return VerifyDataOnToken(data, signature, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    /// <remarks>Verifies on the token as <see cref="VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, HashAlgorithmName)"/> does.</remarks>
    /// <exception cref="CryptoPolicyViolationException">Thrown when the wrapped key's session's <see cref="Pkcs11Session.Policy"/> refuses <paramref name="hashAlgorithm"/> or the mechanism for verification.</exception>
    public override bool VerifyData(byte[] data, int offset, int count, byte[] signature, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, data.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, data.Length - offset);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentException.ThrowIfNullOrEmpty(hashAlgorithm.Name, nameof(hashAlgorithm));

        return VerifyDataOnToken(data.AsSpan(offset, count), signature, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Verifies on the token as <see cref="VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, HashAlgorithmName)"/>
    /// does. A DER signature is converted to r‖s with r and s each as long as the curve's group order; one that is
    /// malformed, has a value too long for the curve, or is on a curve the library's catalog doesn't list does not
    /// verify, as for the BCL's own conversion.
    /// </remarks>
    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        DSASignatureFormat signatureFormat)
        => VerifyDataOnToken(data, signature, hashAlgorithm, signatureFormat);

    // The verification path every data overload but the Stream ones takes.
    private bool VerifyDataOnToken(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = SigningMechanism(hashAlgorithm, data, CKF.CKF_VERIFY, CryptoOperation.Verify, out byte[]? hash);
        ReadOnlySpan<byte> input = hash is null ? data : hash;
        if (signatureFormat == DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            return HasSignatureLength(signature) && _key.Verify(mechanism, input, signature);

        byte[]? ieee = _signatureFieldSize == 0 ? null : DssSignatureEncoding.DerToIeeeP1363(signature, _signatureFieldSize);
        return ieee is not null && _key.Verify(mechanism, input, ieee);
    }

    // Chooses the mechanism for a message: the combined CKM_ECDSA_<hash> when the token lists it for the
    // operation (CKF_SIGN or CKF_VERIFY), with the message as its input; otherwise raw CKM_ECDSA, with the
    // message's digest, returned in hash, as its input. The hash goes to the session's policy first on either
    // branch, so whether the token has the combined mechanism does not decide whether the call is allowed; the
    // mechanism itself is put to the policy by Pkcs11Key.
    private Mechanism SigningMechanism(
        HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data, ulong operationFlag, CryptoOperation operation, out byte[]? hash)
    {
        Mechanism combined = Pkcs11MechanismMap.EcdsaSign(hashAlgorithm);
        GuardWeakHash(hashAlgorithm, operation);
        if (_key.SupportsMechanism(combined.Type, operationFlag))
        {
            hash = null;
            return combined;
        }
        hash = HashOnHost(hashAlgorithm, data);
        return new Mechanism(CKM.CKM_ECDSA);
    }

    // The public overloads refuse an unknown format before the Core methods are reached; as ECDsaOpenSsl.
    private static void ThrowIfUnknown(DSASignatureFormat signatureFormat)
    {
        if (signatureFormat is not (DSASignatureFormat.IeeeP1363FixedFieldConcatenation or DSASignatureFormat.Rfc3279DerSequence))
            throw new CryptographicException($"Unknown signature format '{signatureFormat}'.");
    }

    // The Stream overloads hash on the host, since the token's C_Sign takes the message in one part, and sign
    // the digest with raw CKM_ECDSA. They hash here, with the direction, so that the protected HashData(Stream)
    // override below is reached only by the non-virtual VerifyData(Stream, byte[], HashAlgorithmName), which
    // cannot be overridden and goes straight to it — that override can then report Verify.

    /// <inheritdoc/>
    /// <remarks>Also reached by the non-virtual <c>VerifyData(Stream, byte[], HashAlgorithmName)</c>.</remarks>
    protected override bool VerifyDataCore(
        Stream data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        DSASignatureFormat signatureFormat)
    {
        GuardWeakHash(hashAlgorithm, CryptoOperation.Verify);
        return VerifyHashCore(base.HashData(data, hashAlgorithm), signature, signatureFormat);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Hashes the stream on the host and signs the digest with raw <c>CKM_ECDSA</c>: <c>C_Sign</c> takes the
    /// message in one part, so it is not sent to the token. Use an array or span overload to hash on the token.
    /// </remarks>
    /// <exception cref="CryptoPolicyViolationException">Thrown when the wrapped key's session's <see cref="Pkcs11Session.Policy"/> refuses <paramref name="hashAlgorithm"/> for signing.</exception>
    public override byte[] SignData(Stream data, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (string.IsNullOrEmpty(hashAlgorithm.Name))
            throw new ArgumentException("Hash algorithm must be specified.", nameof(hashAlgorithm));

        GuardWeakHash(hashAlgorithm, CryptoOperation.Sign);
        return SignHash(base.HashData(data, hashAlgorithm));
    }

    /// <inheritdoc/>
    /// <remarks>Hashes on the host, as <see cref="SignData(Stream, HashAlgorithmName)"/> does.</remarks>
    protected override byte[] SignDataCore(Stream data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        GuardWeakHash(hashAlgorithm, CryptoOperation.Sign);
        return SignHashCore(base.HashData(data, hashAlgorithm), signatureFormat);
    }

    // -----------------------------------------------------------------------
    // Sign/verify hash — raw ECDSA (no on-token hashing)
    // The BCL declares the byte-array SignHash and VerifyHash overloads abstract, so
    // they must be implemented directly here.
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <remarks>
    /// Signs the caller-supplied digest with raw <c>CKM_ECDSA</c>. The hash algorithm is not
    /// conveyed on this path, so the SHA-1 secure-defaults gate does not apply here.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="hash"/> is <see langword="null"/>.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] SignHash(byte[] hash)
    {
        ArgumentNullException.ThrowIfNull(hash);
        // r‖s, exactly twice the group order's length on a known curve: one C_Sign, no length query.
        return SignatureSpan.Sign(_key, new Mechanism(CKM.CKM_ECDSA), hash, 2 * _signatureFieldSize);
    }

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="hash"/> or <paramref name="signature"/> is <see langword="null"/>.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifyHash(byte[] hash, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(hash);
        ArgumentNullException.ThrowIfNull(signature);
        var mech = new Mechanism(CKM.CKM_ECDSA);
        return HasSignatureLength(signature) && _key.Verify(mech, hash, signature);
    }

    // An IEEE P1363 signature is r || s, each as long as the curve's group order (PKCS#11's r and s): any
    // other length is invalid, and the BCL's ECDsa returns false for it. The order's length, not KeySize:
    // on secp160k1, secp160r1, secp160r2 and secp224k1 the order is one bit longer than the field, and a
    // valid r || s two bytes longer than twice the field's size. Checked here because modules report it
    // inconsistently: SoftHSM2 and Kryoptic with CKR_SIGNATURE_LEN_RANGE, NSS 3.51 with CKR_DATA_LEN_RANGE.
    // On a curve the catalog doesn't list (size 0) the module decides.
    private bool HasSignatureLength(ReadOnlySpan<byte> signature)
        => _signatureFieldSize == 0 || signature.Length == 2 * _signatureFieldSize;

    // VerifyHash with a DSASignatureFormat, and the Stream verification overloads, end here. The base class converts a DER signature to
    // r‖s sized from KeySize, the field size, which is one byte short of r and s on a curve whose order is
    // longer than its field; on a curve the catalog doesn't list it sizes to zero, and a zero r or s then
    // threw IndexOutOfRangeException. This sizes from the order instead.

    /// <inheritdoc/>
    /// <remarks>
    /// A DER signature is converted to r‖s with r and s each as long as the curve's group order, the form
    /// the token verifies. One that is malformed, has a value too long for the curve, or is on a curve the
    /// library's catalog doesn't list does not verify, as for the BCL's own conversion.
    /// </remarks>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Verify</c> call.</exception>
    protected override bool VerifyHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> signature,
        DSASignatureFormat signatureFormat)
    {
        if (signatureFormat != DSASignatureFormat.Rfc3279DerSequence)
            return base.VerifyHashCore(hash, signature, signatureFormat);

        byte[]? ieee = _signatureFieldSize == 0 ? null : DssSignatureEncoding.DerToIeeeP1363(signature, _signatureFieldSize);
        return ieee is not null && VerifyHash(hash.ToArray(), ieee);
    }

    // Submits the hash choice to the wrapped key's session policy, mirroring CryptoPolicy.Recommended's
    // rejection of the combined CKM_ECDSA_SHA1 mechanism, so that a token without the combined mechanism,
    // where the hash is computed here, is refused what one with it would be. Every entry point that knows the
    // hash algorithm is gated with its own direction: the array and span overloads in SigningMechanism, the
    // Stream overloads above, and the Stream HashData override (reached only by the non-virtual Stream
    // verification overload) with Verify. SignHash / VerifyHash(byte[]) take caller-supplied digest bytes and
    // cannot know the algorithm, so they are outside this gate.
    private void GuardWeakHash(HashAlgorithmName hashAlgorithm, CryptoOperation operation)
        => _key.Session.EnforcePolicy(new HashUseRequest(hashAlgorithm, operation));

    /// <inheritdoc/>
    /// <remarks>
    /// The base class no longer reaches this: every array overload that hashed through it is overridden above
    /// and signs on the token. It still puts the hash to the session's policy, as a signature's.
    /// </remarks>
    protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
    {
        GuardWeakHash(hashAlgorithm, CryptoOperation.Sign);
        return base.HashData(data, offset, count, hashAlgorithm);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Reached only by the non-virtual <c>VerifyData(Stream, byte[], HashAlgorithmName)</c>: the Stream
    /// signing overloads and <c>VerifyDataCore(Stream, …)</c> are overridden above and hash without
    /// coming here, so the hash choice is reported as a verification.
    /// </remarks>
    protected override byte[] HashData(Stream data, HashAlgorithmName hashAlgorithm)
    {
        GuardWeakHash(hashAlgorithm, CryptoOperation.Verify);
        return base.HashData(data, hashAlgorithm);
    }

    // The array and span overloads' hasher, for a token without the combined CKM_ECDSA_* mechanism; the caller
    // has put the hash to the session's policy. SHA-3 is the
    // BCL's, which throws PlatformNotSupportedException where the platform has no SHA-3, as the BCL's own
    // ECDsa does. .NET has no SHA-224 through any API, so a SHA-224 digest is the token's CKM_SHA224; a
    // token with neither falls through to the NotSupportedException below rather than to a hand-rolled
    // SHA-224 that this adapter has no business owning.
    private byte[] HashOnHost(HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data)
        => hashAlgorithm.Name switch
        {
            "SHA1" => SHA1.HashData(data),
            "SHA224" when _key.SupportsMechanism(CKM.CKM_SHA224, CKF.CKF_DIGEST) => _key.Session.Digest(new Mechanism(CKM.CKM_SHA224), data),
            "SHA256" => SHA256.HashData(data),
            "SHA384" => SHA384.HashData(data),
            "SHA512" => SHA512.HashData(data),
            "SHA3-256" => SHA3_256.HashData(data),
            "SHA3-384" => SHA3_384.HashData(data),
            "SHA3-512" => SHA3_512.HashData(data),
            _ => throw new NotSupportedException($"ECDSA does not support hash {hashAlgorithm.Name}.")
        };

    // -----------------------------------------------------------------------
    // Key material
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <exception cref="CryptoPolicyViolationException">
    /// Always thrown when <paramref name="includePrivateParameters"/> is <see langword="true"/>.
    /// PKCS#11 keys are non-extractable by design.
    /// </exception>
    /// <exception cref="Pkcs11Exception">Thrown when the public point (<c>CKA_EC_POINT</c> / <c>CKA_EC_PARAMS</c>) is sensitive, cannot be read from any available handle, or cannot be parsed as a named-curve uncompressed point.</exception>
    public override ECParameters ExportParameters(bool includePrivateParameters)
    {
        if (includePrivateParameters)
            throw new CryptoPolicyViolationException(
                "Refusing to export EC private parameters. PKCS#11 keys are non-extractable.");

        return EcSubjectPublicKeyInfo.ToECParameters(_key);
    }

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">Always thrown.</exception>
    public override ECParameters ExportExplicitParameters(bool includePrivateParameters)
        => throw new NotSupportedException(
            "Explicit (non-named-curve) parameter export is not supported. " +
            "Use ExportParameters(false) for named-curve parameters.");

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">Always thrown.</exception>
    public override void ImportParameters(ECParameters parameters)
        => throw new NotSupportedException(
            "ECDsaPkcs11 wraps a PKCS#11 key handle; importing managed parameters is not supported. " +
            "Use Pkcs11Session.ImportKey or GenerateKey instead.");

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">Always thrown.</exception>
    public override void GenerateKey(ECCurve curve)
        => throw new NotSupportedException(
            "Use Pkcs11Session.GenerateKey to generate keys on the token.");
}
