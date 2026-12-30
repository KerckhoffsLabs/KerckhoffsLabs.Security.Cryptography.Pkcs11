using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

public sealed class SecurePinTests
{
    [Fact]
    public void Constructor_FromSpan_CopiesBytes()
    {
        byte[] source = Encoding.UTF8.GetBytes("hunter2");
        using var pin = new SecurePin(source);
        Assert.Equal(source.Length, pin.Length);
        Assert.Equal(source, SecretBytes.Of(pin));
    }

    [Fact]
    public void Constructor_FromString_EncodesUtf8()
    {
        using var pin = new SecurePin("hunter2");
        byte[] expected = Encoding.UTF8.GetBytes("hunter2");
        Assert.Equal(expected, SecretBytes.Of(pin));
    }

    [Fact]
    public void Constructor_RejectsNullString()
        => Assert.Throws<ArgumentNullException>(() => new SecurePin((string)null!));

    /// <summary>
    /// The string overload throws before the constructor it chains to runs its field initializers, so the instance is
    /// half built, yet registered for finalization: its finalizer must not lock on, or zero, fields never assigned. An
    /// exception on the finalizer thread ends the process, so the test host would die here.
    /// </summary>
    [Fact]
    public void Constructor_RejectsNullString_FinalizerOfTheHalfBuiltInstanceIsSafe()
    {
        for (int i = 0; i < 16; i++)
            ThrowOnNull();

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static void ThrowOnNull() => Assert.Throws<ArgumentNullException>(() => new SecurePin((string)null!));
    }

    /// <summary>
    /// An undisposed instance is collected without a throw on the finalizer thread: its buffer's critical finalizer
    /// zeroes and frees the PIN.
    /// </summary>
    [Fact]
    public void Finalizer_OfAnUndisposedInstance_DoesNotThrow()
    {
        for (int i = 0; i < 16; i++)
            Abandon();

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static void Abandon() => _ = new SecurePin("1234");
    }

    /// <summary>
    /// A lease ends once: disposing it again must not end another lease in progress, so the PIN stays readable for that
    /// one and is still released as it ends.
    /// </summary>
    [Fact]
    public void Lease_DisposedTwice_EndsOnlyOnce()
    {
        var pin = new SecurePin("1234");
        SecretLease first = pin.Acquire();
        SecretLease second = pin.Acquire();
        pin.Dispose();

        first.Dispose();
        first.Dispose();

        Assert.Equal("1234"u8.ToArray(), second.Bytes.ToArray());
        Assert.False(SecretBytes.BufferOf(pin).IsClosed);

        second.Dispose();

        Assert.True(SecretBytes.BufferOf(pin).IsClosed);
        Assert.Throws<ObjectDisposedException>(() => pin.Acquire());
    }

    /// <summary>
    /// A lease that has ended refuses its bytes rather than handing back an empty span, which would reach the module as
    /// a NULL pPin: the protected authentication path, not the PIN.
    /// </summary>
    [Fact]
    public void Lease_AfterItEnds_RefusesItsBytes()
    {
        using var pin = new SecurePin("1234");
        SecretLease lease = pin.Acquire();
        lease.Dispose();

        Assert.Throws<ObjectDisposedException>(() => lease.Bytes.Length);
    }

    [Fact]
    public void Constructor_FromSpan_RejectsEmpty()
        => Assert.Throws<ArgumentException>(() => new SecurePin(ReadOnlySpan<byte>.Empty));

    [Fact]
    public void Constructor_FromChars_EncodesUtf8()
    {
        char[] typed = ['h', 'u', 'n', 't', 'e', 'r', '2', 'é'];
        using var pin = new SecurePin(typed);
        Assert.Equal(Encoding.UTF8.GetBytes("hunter2é"), SecretBytes.Of(pin));
    }

    [Fact]
    public void Constructor_FromChars_RejectsEmpty()
        => Assert.Throws<ArgumentException>(() => new SecurePin(ReadOnlySpan<char>.Empty));

    /// <summary>
    /// A lone surrogate has no UTF-8 encoding. A replacing encoder would turn it into U+FFFD and log
    /// in with bytes the user never typed, so both character-based constructors refuse it.
    /// </summary>
    [Fact]
    public void Constructor_RefusesAnUnpairedSurrogate()
    {
        Assert.Throws<ArgumentException>(() => new SecurePin(['1', '\uD800', '2']));
        Assert.Throws<ArgumentException>(() => new SecurePin("1\uD8002"));
    }

    /// <summary>
    /// A secret container offers no read-back outside a counted use, public or internal: the lease is the only way to the
    /// bytes, so no code in the library can read a PIN its caller is disposing.
    /// </summary>
    [Fact]
    public void PinBytes_AreReachableOnlyThroughALease()
        => Assert.Empty(SecretBytes.UnleasedByteAccessors(typeof(SecurePin)));

    [Fact]
    public void Constructor_FromString_RejectsEmpty()
        => Assert.Throws<ArgumentException>(() => new SecurePin(""));

    [Fact]
    public void Acquire_AfterDispose_ThrowsObjectDisposed()
    {
        var pin = new SecurePin("hunter2");
        pin.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pin.Acquire());
    }

    [Fact]
    public void Length_AfterDispose_ThrowsObjectDisposed()
    {
        var pin = new SecurePin("hunter2");
        pin.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = pin.Length);
    }

    [Fact]
    public void Dispose_IsIdempotent()
    {
        var pin = new SecurePin("hunter2");
        pin.Dispose();
        Assert.Null(Record.Exception(pin.Dispose)); // idempotent — must not throw
    }

    [Fact]
    public void ToString_IsRedacted_AndLeaksNoPinBytes()
    {
        using var pin = new SecurePin("hunter2");
        Assert.Equal("SecurePin{redacted}", pin.ToString());
        Assert.DoesNotContain("hunter2", pin.ToString());
    }

    [Fact]
    public unsafe void Lease_IsTheOwnedBuffer_NotACopy()
    {
        byte[] source = Encoding.UTF8.GetBytes("hunter2");
        using var pin = new SecurePin(source);

        Assert.Equal(source, SecretBytes.Of(pin));

        // The interop layer takes the lease's span straight to the native call, so it must be a view over the
        // unmanaged buffer rather than a transient copy — two leases see the same address, even with a compacting
        // collection between them.
        IntPtr first, second;
        using (SecretLease lease = pin.Acquire())
            fixed (byte* p = lease.Bytes) first = (IntPtr)p;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        using (SecretLease lease = pin.Acquire())
            fixed (byte* p = lease.Bytes) second = (IntPtr)p;
        Assert.Equal(first, second);
    }

    // The buffer is released (zeroed and freed, by UnmanagedMemory.Free) as the PIN is disposed.
    [Fact]
    public void Dispose_ReleasesTheBuffer()
    {
        var pin = new SecurePin("hunter2");
        SafeNativeBuffer buffer = SecretBytes.BufferOf(pin);
        Assert.False(buffer.IsClosed);

        pin.Dispose();

        Assert.True(buffer.IsClosed);
    }
}
