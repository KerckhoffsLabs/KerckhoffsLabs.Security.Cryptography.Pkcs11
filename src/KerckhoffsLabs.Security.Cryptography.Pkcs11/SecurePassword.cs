using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// Holds a password — the input to a password-based key derivation such as PBKDF2 — in unmanaged
/// memory that is zeroed on disposal. The counterpart of <see cref="SecurePin"/>, which holds
/// the PIN that logs in to a token.
/// </summary>
/// <remarks>
/// <para>
/// The password lives outside the garbage-collected heap, so the collector cannot move it and leave
/// stale copies of it scattered in memory. Always dispose this instance as soon as the
/// password is no longer needed; finalization is a safety net, not a substitute for deterministic
/// disposal. The library reads it only inside a counted use, so a disposal on another thread while a
/// derivation marshals it zeroes it once that use ends, never half way through.
/// </para>
/// <para>
/// It differs from <see cref="SecurePin"/> where a password differs from a PIN: it may be empty, which
/// PBKDF2 accepts, and text is encoded the way the <see cref="Rfc2898DeriveBytes"/> constructors encode it
/// (<see cref="Encoding.UTF8"/>, where an unpaired surrogate becomes U+FFFD), so the same password
/// derives the same key on the token as in the BCL.
/// </para>
/// </remarks>
public sealed class SecurePassword : IDisposable
{
    // The password bytes, reachable only through a counted use (Acquire). Its critical finalizer is the safety net
    // for an instance nobody disposed.
    private readonly SafeNativeBuffer _secret;

    /// <summary>Initializes a new <see cref="SecurePassword"/> from password bytes. The bytes are copied.</summary>
    /// <param name="password">The password bytes, typically UTF-8. May be empty.</param>
    public SecurePassword(ReadOnlySpan<byte> password)
    {
        _secret = SafeNativeBuffer.CopyOf(password);
    }

    /// <summary>Initializes a new <see cref="SecurePassword"/> from characters, encoded as UTF-8.</summary>
    /// <remarks>
    /// The preferred input when the password is typed or read into a <c>char[]</c> or
    /// <see langword="stackalloc"/> buffer: it is encoded straight into this instance's unmanaged buffer, so no
    /// string and no intermediate byte array ever holds the password. Zero your own character buffer
    /// once this returns.
    /// </remarks>
    /// <param name="password">The password characters. May be empty.</param>
    public SecurePassword(ReadOnlySpan<char> password)
        : this(password, Encoding.UTF8)
    {
    }

    /// <summary>Initializes a new <see cref="SecurePassword"/> from characters, encoded with <paramref name="encoding"/>.</summary>
    /// <remarks>
    /// The encoding's fallback decides what a character it cannot encode becomes. Pass
    /// <c>new UTF8Encoding(false, throwOnInvalidBytes: true)</c> to refuse an unpaired surrogate instead of encoding it
    /// as U+FFFD: it throws while the length is counted, before the buffer exists, so nothing is left to zero.
    /// The characters are encoded straight into the unmanaged buffer; zero your own character buffer once this returns.
    /// </remarks>
    /// <param name="password">The password characters. May be empty.</param>
    /// <param name="encoding">The encoding the token should see the password in.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="encoding"/> is <see langword="null"/>.</exception>
    /// <exception cref="EncoderFallbackException">Thrown if <paramref name="encoding"/> throws on a character it cannot encode.</exception>
    public SecurePassword(ReadOnlySpan<char> password, Encoding encoding)
    {
        ArgumentNullException.ThrowIfNull(encoding);
        _secret = SafeNativeBuffer.Allocate(encoding.GetByteCount(password));
        try
        {
            // Still the only reference: no use can be in progress, so the bytes are written without one.
            encoding.GetBytes(password, _secret.DangerousSpan);
        }
        catch
        {
            _secret.Dispose();
            throw;
        }
    }

    /// <summary>Initializes a new <see cref="SecurePassword"/> from a string, encoded as UTF-8.</summary>
    /// <remarks>
    /// The string itself remains in managed memory and cannot be reliably zeroed — strings are
    /// immutable and may be interned. Prefer the <see cref="SecurePassword(ReadOnlySpan{char})"/>
    /// overload if you can avoid putting the password in a string at all.
    /// </remarks>
    /// <param name="password">The password string. May be empty.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="password"/> is null.</exception>
    public SecurePassword(string password)
        : this(password is null ? throw new ArgumentNullException(nameof(password)) : password.AsSpan())
    {
    }

    /// <summary>Whether <see cref="Dispose"/> was called.</summary>
    internal bool IsDisposed => _secret.IsDisposeRequested;

    /// <summary>The length of the password in bytes.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the password has been disposed.</exception>
    public int Length
    {
        get
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return _secret.Length;
        }
    }

    /// <summary>
    /// Starts a use of the password by the library: a disposal meanwhile zeroes it once the use ends. The lease is the
    /// only way to the password's bytes.
    /// </summary>
    /// <remarks>
    /// Internal on purpose: a container for a secret offers no public way to read it back, so the
    /// password cannot be logged or copied out through this type.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the password has been disposed.</exception>
    internal SecretLease Acquire() => new(_secret, this);

    /// <summary>Zeroes and frees the password, at once or, while the library uses it, once it is done.</summary>
    public void Dispose() => _secret.Dispose();

    /// <summary>
    /// Returns a non-revealing marker, so that accidentally formatting a <see cref="SecurePassword"/>
    /// into a log message cannot leak the password. Length and contents are never disclosed.
    /// </summary>
    public override string ToString() => "SecurePassword{redacted}";
}
