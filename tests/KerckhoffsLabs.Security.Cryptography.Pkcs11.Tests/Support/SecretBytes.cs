using System.Reflection;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests;

/// <summary>
/// Reads a secret container back for an assertion, through a counted use as the library does: the lease is the only
/// way to the bytes (<see cref="SecurePin.Acquire"/>, <see cref="SecurePassword.Acquire"/>).
/// </summary>
internal static class SecretBytes
{
    /// <summary>A copy of the PIN's bytes.</summary>
    internal static byte[] Of(SecurePin pin)
    {
        using SecretLease lease = pin.Acquire();
        return lease.Bytes.ToArray();
    }

    /// <summary>A copy of the password's bytes.</summary>
    internal static byte[] Of(SecurePassword password)
    {
        using SecretLease lease = password.Acquire();
        return lease.Bytes.ToArray();
    }

    /// <summary>The buffer a secret container keeps its bytes in, to watch its release.</summary>
    internal static SafeNativeBuffer BufferOf(object secret)
        => (SafeNativeBuffer)secret.GetType().GetField("_secret", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(secret)!;

    /// <summary>
    /// The members of <paramref name="type"/>, public or not, that hand out bytes without a lease: a property or a
    /// method returning a span, a memory, an array of bytes or a pointer. A secret container has none.
    /// </summary>
    internal static string[] UnleasedByteAccessors(Type type)
    {
        const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static;
        static bool HandsOutBytes(Type t)
            => t == typeof(ReadOnlySpan<byte>) || t == typeof(Span<byte>) || t == typeof(ReadOnlyMemory<byte>)
                || t == typeof(Memory<byte>) || t == typeof(byte[]) || t == typeof(IntPtr) || t.IsPointer;
        return
        [
            .. type.GetProperties(All).Where(p => HandsOutBytes(p.PropertyType)).Select(p => $"property {p.Name}"),
            .. type.GetMethods(All).Where(m => !m.IsSpecialName && HandsOutBytes(m.ReturnType)).Select(m => $"method {m.Name}"),
            .. type.GetFields(All).Where(f => f.FieldType == typeof(byte[])).Select(f => $"field {f.Name}"),
        ];
    }
}
