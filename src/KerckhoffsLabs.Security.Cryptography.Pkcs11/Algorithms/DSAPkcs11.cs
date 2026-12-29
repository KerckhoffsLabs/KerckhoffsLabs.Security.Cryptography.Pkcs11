using System.Formats.Asn1;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

// This file builds the very mechanisms the secure-by-default policy gates: it sits on the
// enforcement side of the check (the session's crypto policy check rejects them at the point of
// use unless the session's crypto policy permits it), whereas KLPKCS11009 exists to warn a *caller* who selects one.
#pragma warning disable KLPKCS11009

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// BCL-aligned DSA provider backed by a PKCS#11 <see cref="Pkcs11Key"/>. Does NOT take ownership.
/// </summary>
/// <remarks>
/// <para>
/// Subclasses <see cref="DSA"/> so callers can pass this instance anywhere a BCL <c>DSA</c> is
/// accepted. Every <c>SignData</c>, <c>TrySignData</c> and <c>VerifyData</c> overload that takes the message as
/// an array or a span, in either <see cref="DSASignatureFormat"/>, forwards the full message to the combined
/// <c>CKM_DSA_SHA*</c> mechanism, so the token hashes and signs it in one <c>C_Sign</c> call, when the token lists
/// it for <c>CKF_SIGN</c> or <c>CKF_VERIFY</c>; otherwise the message is hashed on the managed side and the digest
/// signed with raw <c>CKM_DSA</c>. The <see cref="Stream"/> overloads always hash on the managed side, as
/// <c>C_Sign</c> takes the message in one part. The token signs in IEEE P1363 (r‖s), the BCL default; a DER
/// signature is converted from and to it here, sizing r and s from the key's <c>CKA_SUBPRIME</c> when verifying.
/// The BCL has no SHA-224, so wherever a message is hashed before raw <c>CKM_DSA</c>, a SHA-224 digest is computed
/// on the token with <c>CKM_SHA224</c> when the token offers it; without it, SHA-224 fails there as it does for
/// the BCL's DSA.
/// </para>
/// <para>
/// Note: NIST FIPS 186-5 (2023) disallows DSA for signature generation; this adapter is for interop
/// with existing DSA keys. Private-key parameter export is refused (PKCS#11 keys are non-extractable);
/// <see cref="ExportParameters(bool)"/> with <see langword="false"/> reads the domain parameters and public value
/// (<c>CKA_PRIME</c> / <c>CKA_SUBPRIME</c> / <c>CKA_BASE</c> / <c>CKA_VALUE</c>) from the public handle.
/// </para>
/// <para>
/// <see cref="DSA.GetMaxSignatureSize(DSASignatureFormat)"/> is not virtual and reads q through
/// <see cref="ExportParameters(bool)"/>, so like it, it needs the key's public-key object: on a key
/// with only a private-key object it throws <see cref="Pkcs11Exception"/>
/// (<see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/>), although that key can sign. The public value Y is not
/// on the private-key object, whose <c>CKA_VALUE</c> is the private value, and <c>DSAParameters</c>
/// without Y is not a public key. Verification needs that object too, and on such a key every verify
/// overload throws the same error, whatever the signature's length or encoding.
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
[Obsolete("DSA is disallowed for signature generation by NIST FIPS 186-5 (2023) and is removed from modern " +
          "deployments. Use ECDsaPkcs11 (ECDSA) or MLDsaPkcs11 (ML-DSA). DSAPkcs11 remains only for interop " +
          "with existing DSA keys; SHA-1 hashing additionally requires a policy that permits it (e.g. Pkcs11Session.UsePolicy(CryptoPolicy.AllowInsecure)) on the wrapped key's session.",
    DiagnosticId = DiagnosticIds.Dsa,
    UrlFormat = DiagnosticIds.UrlFormat)]
public sealed class DSAPkcs11 : DSA
{
    private readonly Pkcs11Key _key;

    // q's length in bytes, read from the public-key object on first use; 0 until then, which no key's q is.
    // Read and written with Volatile, so a thread racing the first write sees either 0 or the whole length.
    private int _subprimeLength;

    /// <summary>
    /// Wraps a PKCS#11 DSA key as a BCL <see cref="DSA"/> instance. Does not take ownership —
    /// disposing this provider does not dispose <paramref name="key"/>.
    /// </summary>
    /// <param name="key">A token-resident PKCS#11 key whose <see cref="Pkcs11Key.KeyType"/> is <see cref="CKK.CKK_DSA"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="key"/> is not a DSA key.</exception>
    public DSAPkcs11(Pkcs11Key key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeyType != CKK.CKK_DSA)
            throw new ArgumentException($"Expected a DSA key, got {key.KeyType}.", nameof(key));
        _key = key;

        // Reflect the token key's real prime-modulus size. Best-effort: the DSA base constructor
        // leaves KeySize=0 (via KeySizeValue), which we keep if the token doesn't expose CKA_PRIME —
        // callers relying on KeySize/LegalKeySizes would already be broken in that case.
        int? bits = TryReadKeySizeBits(key);
        if (bits is int b)
        {
            KeySizeValue = b;
            LegalKeySizesValue = [new KeySizes(b, b, 0)];
        }
    }

    // A token-resident key has exactly one size — it can't be resized — so LegalKeySizesValue
    // reports that single size rather than a generic range the token may not actually support.
    private static int? TryReadKeySizeBits(Pkcs11Key key)
    {
        try
        {
            return key.KeySize;
        }
        catch (Pkcs11Exception)
        {
            // C_GetAttributeValue failed — leave KeySize at the DSA base-class default.
            return null;
        }
    }

    // -----------------------------------------------------------------------
    // Sign / verify a hash — raw CKM_DSA (P1363 r‖s)
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="rgbHash"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it: every <c>CKM_DSA</c> mechanism is gated because FIPS 186-5 disallows DSA signature generation.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] CreateSignature(byte[] rgbHash)
    {
        ArgumentNullException.ThrowIfNull(rgbHash);
        var mech = new Mechanism(CKM.CKM_DSA);
        return _key.Sign(mech, rgbHash);
    }

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="rgbHash"/> or <paramref name="rgbSignature"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it: every <c>CKM_DSA</c> mechanism is gated.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key has no public-key object; <see cref="CKR.CKR_ATTRIBUTE_VALUE_INVALID"/> when its q is zero; otherwise propagated from reading the public key, as <see cref="ExportParameters(bool)"/> does, or from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature)
    {
        ArgumentNullException.ThrowIfNull(rgbHash);
        ArgumentNullException.ThrowIfNull(rgbSignature);
        var mech = new Mechanism(CKM.CKM_DSA);
        return VerifyIeeeP1363(mech, rgbHash, rgbSignature);
    }

    // Every verification with a DSASignatureFormat ends in VerifyFormatted, through here for a digest. The base class sizes q through
    // ExportParameters(false) inside a catch of CryptographicException, which would turn a token error
    // (Pkcs11Exception) into false without ever reaching C_Verify; this reads q the same way and lets the
    // token's errors through.

    /// <inheritdoc/>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it: every <c>CKM_DSA</c> mechanism is gated.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key has no public-key object; <see cref="CKR.CKR_ATTRIBUTE_VALUE_INVALID"/> when its q is zero; otherwise propagated from reading the public key, as <see cref="ExportParameters(bool)"/> does, or from the underlying <c>C_Verify</c> call.</exception>
    protected override bool VerifySignatureCore(
        ReadOnlySpan<byte> hash, ReadOnlySpan<byte> signature, DSASignatureFormat signatureFormat)
        => VerifyFormatted(new Mechanism(CKM.CKM_DSA), hash, signature, signatureFormat);

    // Verifies a signature in either format with the mechanism, over its input: a digest for raw CKM_DSA, the
    // message for a combined CKM_DSA_SHA* one.
    private bool VerifyFormatted(Mechanism mechanism, ReadOnlySpan<byte> input, ReadOnlySpan<byte> signature, DSASignatureFormat signatureFormat)
    {
        switch (signatureFormat)
        {
            case DSASignatureFormat.IeeeP1363FixedFieldConcatenation:
                return VerifyIeeeP1363(mechanism, input, signature);
            case DSASignatureFormat.Rfc3279DerSequence:
                // A malformed signature does not verify, as for the BCL's own conversion.
                _key.Session.EnforcePolicy(new MechanismUseRequest(mechanism, CryptoOperation.Verify));
                byte[]? ieee = DssSignatureEncoding.DerToIeeeP1363(signature, GetSubprimeLength());
                return ieee is not null ? _key.Verify(mechanism, input, ieee) : DoesNotVerify();
            default:
                // The public overloads reject an unknown format before reaching here; as DSAOpenSsl.
                throw new CryptographicException($"Unknown signature format '{signatureFormat}'.");
        }
    }

    // An r‖s signature is twice q's length, and one of another length does not verify, as for the BCL's own
    // DSA. It is not passed to the token, which may not say so: NSS answers it with CKR_ARGUMENTS_BAD rather
    // than a verdict, which the session core rightly does not take as one. The session's policy is asked
    // first, as the token path asks it, so a refused mechanism is refused before the token is read.
    private bool VerifyIeeeP1363(Mechanism mechanism, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        _key.Session.EnforcePolicy(new MechanismUseRequest(mechanism, CryptoOperation.Verify));
        return signature.Length == 2 * GetSubprimeLength() ? _key.Verify(mechanism, data, signature) : DoesNotVerify();
    }

    // A signature answered without C_Verify. q is read from the public-key object again first, so a key that
    // could not have verified it throws as the token path would: one without a public-key object, a disposed
    // one, or one whose session has closed. Otherwise the signature, not the key, would choose between that
    // error and false.
    private bool DoesNotVerify()
    {
        ReadSubprimeLength();
        return false;
    }

    // q's length in bytes, read once: a key object's domain parameters cannot be modified.
    private int GetSubprimeLength()
    {
        int length = Volatile.Read(ref _subprimeLength);
        return length != 0 ? length : ReadSubprimeLength();
    }

    // q's length in bytes as ExportParameters(false) reports it, from the public-key object: a key without
    // one throws CKR_OBJECT_HANDLE_INVALID, as Pkcs11Key.Verify does, since DSA has no managed fallback. A q
    // that is empty or zero never gets here: Pkcs11Key.Export refuses it with CKR_ATTRIBUTE_VALUE_INVALID.
    private int ReadSubprimeLength()
    {
        byte[] q = ExportParameters(includePrivateParameters: false).Q!;
        Volatile.Write(ref _subprimeLength, q.Length);
        return q.Length;
    }

    // -----------------------------------------------------------------------
    // Sign / verify data — every overload goes through one on-token path
    // -----------------------------------------------------------------------
    //
    // The BCL routes its SignData, TrySignData and VerifyData overloads through SignData(byte[], int, int, …)
    // (which SignData(byte[], …) calls), TrySignData(ReadOnlySpan, …), SignDataCore(ReadOnlySpan, …) and
    // TrySignDataCore (every DSASignatureFormat overload); VerifyData(byte[], int, int, …) (which
    // VerifyData(byte[], byte[], …) calls), VerifyData(ReadOnlySpan, …) and VerifyDataCore(ReadOnlySpan, …).
    // Left to the base class, each hashes on the host and signs the digest with raw CKM_DSA. Overriding all of
    // them sends the message to the token whichever overload a caller picks.

    /// <inheritdoc/>
    /// <remarks>Signs on the token as <see cref="TrySignData(ReadOnlySpan{byte}, Span{byte}, HashAlgorithmName, out int)"/> does.</remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="data"/> is <see langword="null"/>, or <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="offset"/> or <paramref name="count"/> is negative or outside the bounds of <paramref name="data"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512, or is SHA-224 on a token with neither <c>CKM_DSA_SHA224</c> nor the <c>CKM_SHA224</c> digest.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it: every <c>CKM_DSA</c> mechanism is gated.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override byte[] SignData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, data.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, data.Length - offset);
        ThrowIfNoHashName(hashAlgorithm);

        return SignDataOnToken(data.AsSpan(offset, count), hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// The message goes to the token whole, to be hashed and signed by the combined <c>CKM_DSA_SHA*</c>
    /// mechanism when the token lists it for signing; otherwise it is hashed here and the digest signed with raw
    /// <c>CKM_DSA</c>. Every <c>SignData</c> and <c>TrySignData</c> overload that takes the message as an array
    /// or a span signs this way.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512, or is SHA-224 on a token with neither <c>CKM_DSA_SHA224</c> nor the <c>CKM_SHA224</c> digest.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it: every <c>CKM_DSA</c> mechanism is gated.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from the underlying <c>C_Sign</c> call.</exception>
    public override bool TrySignData(
        ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm, out int bytesWritten)
    {
        ThrowIfNoHashName(hashAlgorithm);
        return TrySignDataOnToken(data, destination, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out bytesWritten);
    }

    /// <inheritdoc/>
    /// <remarks>Signs on the token as <see cref="TrySignData(ReadOnlySpan{byte}, Span{byte}, HashAlgorithmName, out int)"/> does.</remarks>
    protected override byte[] SignDataCore(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
        => SignDataOnToken(data, hashAlgorithm, signatureFormat);

    /// <inheritdoc/>
    /// <remarks>Signs on the token as <see cref="TrySignData(ReadOnlySpan{byte}, Span{byte}, HashAlgorithmName, out int)"/> does.</remarks>
    protected override bool TrySignDataCore(
        ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat, out int bytesWritten)
        => TrySignDataOnToken(data, destination, hashAlgorithm, signatureFormat, out bytesWritten);

    private byte[] SignDataOnToken(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = SigningMechanism(hashAlgorithm, data, CKF.CKF_SIGN, CryptoOperation.Sign, out byte[]? hash);
        byte[] ieee = _key.Sign(mechanism, hash is null ? data : hash);
        return signatureFormat == DSASignatureFormat.Rfc3279DerSequence ? DssSignatureEncoding.IeeeP1363ToDer(ieee) : ieee;
    }

    private bool TrySignDataOnToken(
        ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat, out int bytesWritten)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = SigningMechanism(hashAlgorithm, data, CKF.CKF_SIGN, CryptoOperation.Sign, out byte[]? hash);
        ReadOnlySpan<byte> input = hash is null ? data : hash;
        // No size check before signing: r‖s is twice q's length, and q is read from the token.
        if (signatureFormat == DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            return SignatureSpan.TrySign(_key, mechanism, input, destination, out bytesWritten);

        // A DER signature's length depends on r and s, so it is known only once the token has signed.
        return DssSignatureEncoding.TryIeeeP1363ToDer(_key.Sign(mechanism, input), destination, out bytesWritten);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// The message goes to the token whole, to be hashed and verified by the combined <c>CKM_DSA_SHA*</c>
    /// mechanism when the token lists it for verification; otherwise it is hashed here and the digest verified
    /// with raw <c>CKM_DSA</c>. Every <c>VerifyData</c> overload that takes the message as an array or a span
    /// verifies this way.
    /// </remarks>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="hashAlgorithm"/> has no name.</exception>
    /// <exception cref="NotSupportedException">Thrown if <paramref name="hashAlgorithm"/> is not one of SHA-1/224/256/384/512.</exception>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits it: every <c>CKM_DSA</c> mechanism is gated.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_OBJECT_HANDLE_INVALID"/> when the key has no public-key object; <see cref="CKR.CKR_ATTRIBUTE_VALUE_INVALID"/> when its q is zero; otherwise propagated from reading the public key, as <see cref="ExportParameters(bool)"/> does, or from the underlying <c>C_Verify</c> call.</exception>
    public override bool VerifyData(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm)
    {
        ThrowIfNoHashName(hashAlgorithm);
        return VerifyDataOnToken(data, signature, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    /// <remarks>Verifies on the token as <see cref="VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, HashAlgorithmName)"/> does.</remarks>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits <paramref name="hashAlgorithm"/> and the mechanism for verification.</exception>
    public override bool VerifyData(byte[] data, int offset, int count, byte[] signature, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, data.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, data.Length - offset);
        ArgumentNullException.ThrowIfNull(signature);
        ThrowIfNoHashName(hashAlgorithm);

        return VerifyDataOnToken(data.AsSpan(offset, count), signature, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc/>
    /// <remarks>Verifies on the token as <see cref="VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, HashAlgorithmName)"/> does; a DER signature is converted to r‖s as <see cref="VerifySignatureCore"/> converts it.</remarks>
    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
        => VerifyDataOnToken(data, signature, hashAlgorithm, signatureFormat);

    private bool VerifyDataOnToken(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        ThrowIfUnknown(signatureFormat);
        Mechanism mechanism = SigningMechanism(hashAlgorithm, data, CKF.CKF_VERIFY, CryptoOperation.Verify, out byte[]? hash);
        return VerifyFormatted(mechanism, hash is null ? data : hash, signature, signatureFormat);
    }

    // Chooses the mechanism for a message: the combined CKM_DSA_<hash> when the token lists it for the
    // operation (CKF_SIGN or CKF_VERIFY), with the message as its input; otherwise raw CKM_DSA, with the
    // message's digest, returned in hash, as its input. The hash goes to the session's policy first on either
    // branch, as GuardHash explains; the mechanism itself is put to it by Pkcs11Key.
    private Mechanism SigningMechanism(
        HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data, ulong operationFlag, CryptoOperation operation, out byte[]? hash)
    {
        Mechanism combined = Pkcs11MechanismMap.DsaSign(hashAlgorithm);
        GuardHash(hashAlgorithm, operation);
        if (_key.SupportsMechanism(combined.Type, operationFlag))
        {
            hash = null;
            return combined;
        }
        hash = HashOnHost(hashAlgorithm, data);
        return new Mechanism(CKM.CKM_DSA);
    }

    // The public overloads refuse an unknown format before the Core methods are reached; as DSAOpenSsl.
    private static void ThrowIfUnknown(DSASignatureFormat signatureFormat)
    {
        if (signatureFormat is not (DSASignatureFormat.IeeeP1363FixedFieldConcatenation or DSASignatureFormat.Rfc3279DerSequence))
            throw new CryptographicException($"Unknown signature format '{signatureFormat}'.");
    }

    // The Stream overloads hash on the host, since the token's C_Sign takes the message in one part, and sign
    // or verify the digest with raw CKM_DSA. Verification hashes here, so that the hash is judged as a
    // verification; the protected HashData overrides below are shared with signing and cannot tell which
    // direction called them.

    /// <inheritdoc/>
    /// <remarks>Hashes the stream on the host and verifies the digest with raw <c>CKM_DSA</c>.</remarks>
    /// <exception cref="CryptoPolicyViolationException">Thrown unless the wrapped key's session's <see cref="Pkcs11Session.Policy"/> permits <paramref name="hashAlgorithm"/> and <c>CKM_DSA</c> for verification.</exception>
    public override bool VerifyData(Stream data, byte[] signature, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);
        ThrowIfNoHashName(hashAlgorithm);

        GuardHash(hashAlgorithm, CryptoOperation.Verify);
        return VerifySignature(HashStream(data, hashAlgorithm), signature);
    }

    /// <inheritdoc/>
    protected override bool VerifyDataCore(
        Stream data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        GuardHash(hashAlgorithm, CryptoOperation.Verify);
        return VerifySignatureCore(HashStream(data, hashAlgorithm), signature, signatureFormat);
    }

    // With every array and span overload above signing on its own, and the Stream verification overloads
    // hashing on their own, the base class reaches HashData(Stream) only from its Stream signing overloads
    // (SignData(Stream, …), with or without a format), and HashData(byte[], …) not at all; it still puts the
    // hash to the session's policy, as a signature's.

    /// <inheritdoc/>
    protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
    {
        GuardHash(hashAlgorithm, CryptoOperation.Sign);
        return HashArray(data, offset, count, hashAlgorithm);
    }

    /// <inheritdoc/>
    protected override byte[] HashData(Stream data, HashAlgorithmName hashAlgorithm)
    {
        GuardHash(hashAlgorithm, CryptoOperation.Sign);
        return HashStream(data, hashAlgorithm);
    }

    // The BCL has no SHA-224: its HashData throws CryptographicException ("not a known hash algorithm"),
    // as it does for the BCL's own DSA. A token that offers the CKM_SHA224 digest computes it instead,
    // under the session's policy; every other hash, and SHA-224 on a token without it, is the base class's.
    private byte[] HashArray(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
        => CanDigestOnToken(hashAlgorithm)
            ? DigestOnToken(data.AsSpan(offset, count))
            : base.HashData(data, offset, count, hashAlgorithm);

    // C_Digest is single-part, so the stream is read to its end first, as SHA256Pkcs11 buffers its input;
    // disposing the buffer zeroes it, and it zeroes each array it outgrows on the way.
    private byte[] HashStream(Stream data, HashAlgorithmName hashAlgorithm)
    {
        if (!CanDigestOnToken(hashAlgorithm))
            return base.HashData(data, hashAlgorithm);

        using var buffer = new TokenInputBuffer();
        buffer.AppendFrom(data);
        return DigestOnToken(buffer.Written);
    }

    private bool CanDigestOnToken(HashAlgorithmName hashAlgorithm)
        => hashAlgorithm.Name == "SHA224" && _key.SupportsMechanism(CKM.CKM_SHA224, CKF.CKF_DIGEST);

    private byte[] DigestOnToken(ReadOnlySpan<byte> data) => _key.Session.Digest(new Mechanism(CKM.CKM_SHA224), data);

    // Every path that hashes on the managed side puts the hash to the session's policy, in the direction
    // of the operation: a combined CKM_DSA_SHA* mechanism carries its hash to the policy, but raw CKM_DSA
    // over a managed digest does not, and a policy may permit CKM_DSA yet refuse a hash (SHA-1). The
    // built-in policies already refuse or allow the two together; a custom one need not.
    // CreateSignature and VerifySignature take a caller's digest and cannot know the hash, so they are
    // outside this check, as ECDsaPkcs11's SignHash and VerifyHash are.
    private void GuardHash(HashAlgorithmName hashAlgorithm, CryptoOperation operation)
        => _key.Session.EnforcePolicy(new HashUseRequest(hashAlgorithm, operation));

    // As the BCL: a missing name is an ArgumentNullException and an empty one an ArgumentException, both
    // naming hashAlgorithm rather than its Name.
    private static void ThrowIfNoHashName(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm.Name is null)
            throw new ArgumentNullException(nameof(hashAlgorithm));
        if (hashAlgorithm.Name.Length == 0)
            throw new ArgumentException("The value cannot be an empty string.", nameof(hashAlgorithm));
    }

    // The array and span overloads' hasher, for a token without the combined CKM_DSA_SHA* mechanism; the
    // caller has put the hash to the session's policy. .NET has no SHA-224 through any API, so without the
    // combined CKM_DSA_SHA224 mechanism a SHA-224 digest is the token's CKM_SHA224, as for the Stream overloads
    // above. A token with neither falls through to the NotSupportedException below rather than to a hand-rolled
    // SHA-224 (same compression function as SHA-256, different IV, truncated output) that this adapter has no
    // business owning.
    private byte[] HashOnHost(HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data)
        => hashAlgorithm.Name switch
        {
            "SHA1" => SHA1.HashData(data),
            "SHA224" when CanDigestOnToken(hashAlgorithm) => DigestOnToken(data),
            "SHA256" => SHA256.HashData(data),
            "SHA384" => SHA384.HashData(data),
            "SHA512" => SHA512.HashData(data),
            _ => throw new NotSupportedException($"DSA does not support hash {hashAlgorithm.Name}."),
        };

    // -----------------------------------------------------------------------
    // Key material
    // -----------------------------------------------------------------------

    /// <inheritdoc/>
    /// <exception cref="CryptoPolicyViolationException">
    /// Always thrown when <paramref name="includePrivateParameters"/> is <see langword="true"/>.
    /// PKCS#11 keys are non-extractable by design.
    /// </exception>
    /// <exception cref="Pkcs11Exception">Thrown when the domain parameters or public value (<c>CKA_PRIME</c> / <c>CKA_SUBPRIME</c> / <c>CKA_BASE</c> / <c>CKA_VALUE</c>) are sensitive or cannot be read, or the key has no public-key object to read <c>CKA_VALUE</c> from.</exception>
    public override DSAParameters ExportParameters(bool includePrivateParameters)
    {
        if (includePrivateParameters)
            throw new CryptoPolicyViolationException(
                "Refusing to export DSA private key (X). PKCS#11 keys are non-extractable by design; " +
                "export only public material via ExportParameters(false).");

        // Y is read from the public-key object only; see Pkcs11Key.Export.
        return ToDSAParameters(_key.Export(Pkcs11KeyBlobFormat.SubjectPublicKeyInfo));
    }

    // Parses the RFC 3279 SubjectPublicKeyInfo Pkcs11Key.Export writes: Dss-Parms { p, q, g } and
    // INTEGER y. Not through DSA.ImportSubjectPublicKeyInfo: macOS's BCL cannot hold every DSA key.
    private static DSAParameters ToDSAParameters(byte[] spki)
    {
        try
        {
            AsnReader info = new AsnReader(spki, AsnEncodingRules.DER).ReadSequence();
            AsnReader algorithm = info.ReadSequence();
            algorithm.ReadObjectIdentifier();
            AsnReader domain = algorithm.ReadSequence();
            byte[] p = TrimLeadingZeros(domain.ReadIntegerBytes().ToArray());
            byte[] q = TrimLeadingZeros(domain.ReadIntegerBytes().ToArray());
            byte[] g = domain.ReadIntegerBytes().ToArray();
            byte[] y = new AsnReader(info.ReadBitString(out _), AsnEncodingRules.DER).ReadIntegerBytes().ToArray();
            return new DSAParameters
            {
                P = p,
                Q = q,
                // DSAParameters requires G and Y to share the prime length; left-pad to P.
                G = LeftPad(g, p.Length),
                Y = LeftPad(y, p.Length),
            };
        }
        catch (AsnContentException ex)
        {
            // Pkcs11Key.Export writes this encoding itself, so reaching here is a library bug.
            throw new CryptographicException("Pkcs11Key.Export returned a malformed DSA SubjectPublicKeyInfo.", ex);
        }
    }

    private static byte[] TrimLeadingZeros(byte[] value)
    {
        int start = 0;
        while (start < value.Length - 1 && value[start] == 0) start++;
        return start == 0 ? value : value[start..];
    }

    private static byte[] LeftPad(byte[] value, int length)
    {
        value = TrimLeadingZeros(value);
        if (value.Length == length) return value;
        if (value.Length > length) return value[^length..];
        byte[] result = new byte[length];
        value.CopyTo(result, length - value.Length);
        return result;
    }

    /// <inheritdoc/>
    /// <exception cref="NotSupportedException">Always thrown.</exception>
    public override void ImportParameters(DSAParameters parameters)
        => throw new NotSupportedException(
            "DSAPkcs11 wraps a PKCS#11 key handle; importing managed parameters is not supported. " +
            "Use Pkcs11Session.ImportKey or GenerateKey instead.");
}
