using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// <see cref="SecurePassword"/> is <see cref="SecurePin"/>'s counterpart for key-derivation passwords:
/// the same no-read-back, zero-on-dispose contract, but empty values are allowed and text is encoded
/// the way <see cref="Rfc2898DeriveBytes"/> encodes it.
/// </summary>
public sealed class SecurePasswordTests
{
    [Fact]
    public void Constructor_FromSpan_CopiesBytes()
    {
        byte[] source = "hunter2"u8.ToArray();
        using var password = new SecurePassword(source);

        source.AsSpan().Clear();

        Assert.Equal("hunter2"u8.ToArray(), SecretBytes.Of(password));
    }

    [Fact]
    public void Constructor_FromStringAndChars_EncodeUtf8()
    {
        using var fromString = new SecurePassword("pässwörd");
        using var fromChars = new SecurePassword("pässwörd".AsSpan());

        Assert.Equal("pässwörd"u8.ToArray(), SecretBytes.Of(fromString));
        Assert.Equal("pässwörd"u8.ToArray(), SecretBytes.Of(fromChars));
    }

    [Fact]
    public void Constructor_EncodesAnUnpairedSurrogateAsRfc2898DeriveBytesDoes()
    {
        // Rfc2898DeriveBytes encodes with Encoding.UTF8, which substitutes U+FFFD; refusing instead,
        // as SecurePin does, would derive a different key from the same password.
        using var password = new SecurePassword("1\uD8002");

        Assert.Equal(Encoding.UTF8.GetBytes("1\uD8002"), SecretBytes.Of(password));
    }

    [Fact]
    public void EmptyPassword_IsAccepted()
    {
        using var fromString = new SecurePassword("");
        using var fromSpan = new SecurePassword(ReadOnlySpan<byte>.Empty);

        Assert.Equal(0, fromString.Length);
        Assert.Equal(0, fromSpan.Length);
    }

    [Fact]
    public void Constructor_WithEncoding_EncodesWithIt()
    {
        using var password = new SecurePassword("pässwörd".AsSpan(), Encoding.Latin1);

        Assert.Equal(Encoding.Latin1.GetBytes("pässwörd"), SecretBytes.Of(password));
    }

    // A throwing encoding refuses an unpaired surrogate while counting, before the pinned buffer exists.
    [Fact]
    public void Constructor_WithThrowingEncoding_RefusesAnUnpairedSurrogate() =>
        Assert.Throws<EncoderFallbackException>(() =>
            new SecurePassword("1\uD8002".AsSpan(), new UTF8Encoding(false, throwOnInvalidBytes: true)));

    [Fact]
    public void Constructor_RejectsNullEncoding() =>
        Assert.Throws<ArgumentNullException>(() => new SecurePassword("x".AsSpan(), null!));

    [Fact]
    public void Constructor_RejectsNullString() =>
        Assert.Throws<ArgumentNullException>(() => new SecurePassword((string)null!));

    /// <summary>
    /// A secret container offers no read-back outside a counted use, public or internal: the lease is the only way to the
    /// bytes, so a derivation marshalling the password cannot read one its caller is disposing.
    /// </summary>
    [Fact]
    public void PasswordBytes_AreReachableOnlyThroughALease()
        => Assert.Empty(SecretBytes.UnleasedByteAccessors(typeof(SecurePassword)));

    [Fact]
    public void AfterDispose_AcquireAndLengthThrow_AndDisposeIsIdempotent()
    {
        var password = new SecurePassword("hunter2");
        password.Dispose();

        Assert.Throws<ObjectDisposedException>(() => password.Acquire());
        Assert.Throws<ObjectDisposedException>(() => _ = password.Length);
        Assert.Null(Record.Exception(password.Dispose));
    }

    [Fact]
    public void ToString_IsRedacted()
    {
        using var password = new SecurePassword("hunter2");

        Assert.Equal("SecurePassword{redacted}", password.ToString());
    }

    [Fact]
    public unsafe void Lease_IsTheOwnedBuffer_NotACopy()
    {
        using var password = new SecurePassword("hunter2");

        IntPtr first, second;
        using (SecretLease lease = password.Acquire())
            fixed (byte* p = lease.Bytes) first = (IntPtr)p;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        using (SecretLease lease = password.Acquire())
            fixed (byte* p = lease.Bytes) second = (IntPtr)p;

        Assert.Equal(first, second);
    }

    // Disposed during a use (a derivation marshalling it on another thread), the password stays whole for that use and
    // is released as it ends; a new use is refused at once.
    [Fact]
    public void DisposedDuringALease_StaysWholeUntilTheLeaseEnds()
    {
        var password = new SecurePassword("hunter2");
        SecretLease lease = password.Acquire();

        password.Dispose();

        Assert.Equal("hunter2"u8.ToArray(), lease.Bytes.ToArray());
        Assert.Throws<ObjectDisposedException>(() => password.Acquire());
        Assert.False(SecretBytes.BufferOf(password).IsClosed);

        lease.Dispose();

        Assert.True(SecretBytes.BufferOf(password).IsClosed);
    }

    // An empty password is a valid, empty lease (PBKDF2 accepts it): not a disposed one.
    [Fact]
    public void EmptyPassword_LeasesAnEmptySpan()
    {
        using var password = new SecurePassword(ReadOnlySpan<byte>.Empty);
        using SecretLease lease = password.Acquire();

        Assert.True(lease.Bytes.IsEmpty);
    }

    [Fact]
    public void Dispose_ReleasesTheBuffer()
    {
        var password = new SecurePassword("hunter2");
        SafeNativeBuffer buffer = SecretBytes.BufferOf(password);

        password.Dispose();

        Assert.True(buffer.IsClosed);
    }
}
