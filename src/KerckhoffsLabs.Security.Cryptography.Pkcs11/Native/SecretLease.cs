namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

/// <summary>
/// A counted use of the bytes of a <see cref="SecurePin"/> or <see cref="SecurePassword"/>: the only way the library
/// reaches them. While it lasts, a disposal of the secret on another thread zeroes nothing; the bytes are zeroed and
/// freed once the last lease ends.
/// </summary>
/// <remarks>
/// <para>
/// A class, not a struct, so that it ends exactly once: a copy of a struct disposed twice would release the buffer's
/// reference twice and free it under another use still in progress. Being a class also lets one use span a PIN's
/// refusal check, its send and the record of the answer, which run inside a lambda (<c>RefusedPins.Serialized</c>).
/// </para>
/// <para>
/// <see cref="Bytes"/> throws once the lease has ended rather than returning an empty span. An empty PIN span reaches
/// the module as a NULL <c>pPin</c>, which PKCS#11 reads as "use the protected authentication path" (v3.2
/// <c>C_Login</c>), so a secret that is gone must never look like one that is empty.
/// </para>
/// </remarks>
internal sealed class SecretLease : IDisposable
{
    private readonly object _owner;
    private SafeNativeBuffer? _buffer;

    /// <summary>Takes a use of <paramref name="buffer"/>.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the secret was disposed.</exception>
    internal SecretLease(SafeNativeBuffer buffer, object owner)
    {
        buffer.AddRef(owner);
        _buffer = buffer;
        _owner = owner;
    }

    /// <summary>The secret's bytes, valid until this lease is disposed.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if this lease has ended.</exception>
    internal ReadOnlySpan<byte> Bytes
    {
        get
        {
            SafeNativeBuffer? buffer = Volatile.Read(ref _buffer);
            ObjectDisposedException.ThrowIf(buffer is null, _owner);
            return buffer.DangerousSpan;
        }
    }

    /// <summary>Ends the use; frees the secret if it was disposed meanwhile and this was its last use. Idempotent.</summary>
    public void Dispose() => Interlocked.Exchange(ref _buffer, null)?.Release();
}
