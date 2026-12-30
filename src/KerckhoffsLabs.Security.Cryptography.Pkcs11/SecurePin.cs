using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// Holds a PIN value in unmanaged memory that is zeroed on disposal.
/// Prefer this over raw <c>byte[]</c> or <see langword="string"/> when passing PINs to PKCS#11.
/// For the password of a password-based key derivation, use <see cref="SecurePassword"/>.
/// </summary>
/// <remarks>
/// The PIN lives outside the garbage-collected heap, so the collector never moves it and cannot leave stale
/// copies of it scattered in memory.
/// Always dispose this instance as soon as the PIN is no longer needed; finalization is a
/// safety net, not a substitute for deterministic disposal.
/// </remarks>
public sealed class SecurePin : IDisposable
{
    // The PIN bytes. The library reaches them only through a counted use (Acquire): a disposal during one zeroes and
    // frees them once the use ends, so a module is never sent a PIN zeroed half way, which would cost a retry. Its
    // critical finalizer is the safety net for an instance nobody disposed.
    private readonly SafeNativeBuffer _secret;

    // Strict UTF-8: a lone surrogate in a PIN is refused instead of being silently replaced with
    // U+FFFD, which would log in with different bytes from the ones the user typed.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Initializes a new <see cref="SecurePin"/> from a PIN already encoded as UTF-8. The bytes are copied.</summary>
    /// <remarks>
    /// The bytes are sent to the token as given. PKCS#11 PINs are <c>CK_UTF8CHAR</c> strings and tokens
    /// compare them byte for byte, so no Unicode normalization is applied.
    /// </remarks>
    /// <param name="utf8Pin">The UTF-8 PIN bytes. Must not be empty.</param>
    /// <exception cref="ArgumentException">Thrown if <paramref name="utf8Pin"/> is empty.</exception>
    public SecurePin(ReadOnlySpan<byte> utf8Pin)
    {
        if (utf8Pin.IsEmpty) throw new ArgumentException("PIN must not be empty.", nameof(utf8Pin));
        _secret = SafeNativeBuffer.CopyOf(utf8Pin);
    }

    /// <summary>Initializes a new <see cref="SecurePin"/> from characters, encoded as UTF-8.</summary>
    /// <remarks>
    /// <para>
    /// The preferred input when the PIN is typed or read into a <c>char[]</c> or <see langword="stackalloc"/>
    /// buffer: it is encoded straight into this instance's unmanaged buffer, so no string and no
    /// intermediate byte array ever holds the PIN. Zero your own character buffer once this returns.
    /// </para>
    /// <para>No Unicode normalization is applied; tokens compare PIN bytes exactly.</para>
    /// </remarks>
    /// <param name="pin">The PIN characters. Must not be empty.</param>
    /// <exception cref="ArgumentException">Thrown if <paramref name="pin"/> is empty, or contains an
    /// unpaired surrogate and so has no UTF-8 encoding.</exception>
    public SecurePin(ReadOnlySpan<char> pin)
    {
        if (pin.IsEmpty) throw new ArgumentException("PIN must not be empty.", nameof(pin));
        int byteCount;
        try
        {
            byteCount = StrictUtf8.GetByteCount(pin);
        }
        catch (EncoderFallbackException ex)
        {
            throw new ArgumentException("PIN is not valid UTF-16 text (unpaired surrogate).", nameof(pin), ex);
        }

        // Still the only reference: no use can be in progress, so the bytes are written without one.
        _secret = SafeNativeBuffer.Allocate(byteCount);
        StrictUtf8.GetBytes(pin, _secret.DangerousSpan);
    }

    /// <summary>Initializes a new <see cref="SecurePin"/> from a string, encoded as UTF-8.</summary>
    /// <remarks>
    /// The string itself remains in managed memory and cannot be reliably zeroed — strings are
    /// immutable and may be interned. Prefer the <see cref="SecurePin(ReadOnlySpan{char})"/> overload
    /// if you can avoid putting the PIN in a string at all.
    /// </remarks>
    /// <param name="pin">The PIN string. Must not be null.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="pin"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="pin"/> is empty, or contains an
    /// unpaired surrogate.</exception>
    public SecurePin(string pin)
        : this(pin is null ? throw new ArgumentNullException(nameof(pin)) : pin.AsSpan())
    {
    }

    /// <summary>Whether <see cref="Dispose"/> was called.</summary>
    internal bool IsDisposed => _secret.IsDisposeRequested;

    /// <summary>The length of the PIN in bytes.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if the pin has been disposed.</exception>
    public int Length
    {
        get
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return _secret.Length;
        }
    }

    /// <summary>
    /// Starts a use of the PIN by the library (a check against refused PINs, a send, the record of its answer), which
    /// its caller may dispose meanwhile on another thread: the PIN is then zeroed once the use ends, so the module is
    /// never sent a PIN zeroed half way, which would cost a retry. The lease is the only way to the PIN's bytes.
    /// </summary>
    /// <remarks>
    /// Internal on purpose: a container for a secret offers no public way to read it back, so the PIN cannot be logged
    /// or copied out through this type. The interop layer takes <see cref="SecretLease.Bytes"/> straight to the native
    /// call, so the PIN is never duplicated into a transient array that a caller must remember to zero.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">Thrown if the pin has been disposed.</exception>
    internal SecretLease Acquire() => new(_secret, this);

    /// <summary>Zeroes and frees the PIN, at once or, while the library uses it, once it is done.</summary>
    public void Dispose() => _secret.Dispose();

    /// <summary>
    /// Returns a non-revealing marker. Overridden so that accidentally formatting
    /// a <see cref="SecurePin"/> into a log message (or any string template) cannot
    /// leak the PIN bytes. Length and contents are never disclosed.
    /// </summary>
    public override string ToString() => "SecurePin{redacted}";
}
