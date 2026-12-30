using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

/// <summary>
/// A template lent to one native call: the <c>CK_ATTRIBUTE[]</c> built from managed attributes, holding a use of every
/// attribute's value buffer until disposed. <c>using var t = TemplateLease.Of(attributes);</c> around the call.
/// </summary>
/// <remarks>
/// <para>
/// The template holds raw <c>pValue</c> pointers into buffers the <see cref="ObjectAttribute"/>s own. Rooting the
/// attributes (<see cref="GC.KeepAlive"/>) kept their finalizers away, but not a <see cref="ObjectAttribute.Dispose"/>
/// on another thread: a caller sharing a template between threads could have a key's <c>CKA_VALUE</c> zeroed and
/// freed while <c>C_CreateObject</c> read it, and the token would import a wrong key or fault. Each use taken here
/// defers that free until the call has returned and the lease is disposed.
/// </para>
/// <para>
/// An attribute array (<c>CKA_WRAP_TEMPLATE</c> and its kin) is one block its attribute owns, members' values
/// included (<see cref="AttributeArrayBlock"/>), so the use of the array attribute covers its members too.
/// </para>
/// <para>
/// A class, so that its uses are released exactly once whatever copies of the reference exist. The only code that
/// takes a use for a native call (<see cref="ObjectAttribute.Lend"/>); <c>TemplateLeaseArchitectureTests</c> checks the
/// library builds templates nowhere else.
/// </para>
/// </remarks>
internal sealed class TemplateLease : IDisposable
{
    private SafeNativeBuffer?[]? _held;

    private TemplateLease(CK_ATTRIBUTE[] template, SafeNativeBuffer?[] held)
    {
        Template = template;
        _held = held;
    }

    /// <summary>The template, valid until this lease is disposed. Empty, never <see langword="null"/>, for no attributes.</summary>
    internal CK_ATTRIBUTE[] Template { get; }

    /// <summary>Lends <paramref name="attributes"/>, in order; <see langword="null"/> is no attributes.</summary>
    /// <exception cref="ObjectDisposedException">Thrown if one of the attributes has been disposed; nothing stays held.</exception>
    internal static TemplateLease Of(IReadOnlyList<ObjectAttribute>? attributes) => Of(attributes, null);

    /// <summary>
    /// Lends <paramref name="attributes"/> followed by <paramref name="appended"/> (the secure defaults a key-creating
    /// call adds), in order; <see langword="null"/> is no attributes.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if one of the attributes has been disposed; nothing stays held.</exception>
    internal static TemplateLease Of(IReadOnlyList<ObjectAttribute>? attributes, IReadOnlyList<ObjectAttribute>? appended)
    {
        int first = attributes?.Count ?? 0;
        int total = first + (appended?.Count ?? 0);
        var template = new CK_ATTRIBUTE[total];
        var held = new SafeNativeBuffer?[total];
        int lent = 0;
        try
        {
            for (; lent < total; lent++)
            {
                ObjectAttribute attribute = lent < first ? attributes![lent] : appended![lent - first];
                template[lent] = attribute.Lend(out held[lent]);
            }
        }
        catch
        {
            for (int i = 0; i < lent; i++)
                held[i]?.Release();
            throw;
        }
        return new TemplateLease(template, held);
    }

    /// <summary>Ends every use the template holds. Idempotent.</summary>
    public void Dispose()
    {
        SafeNativeBuffer?[]? held = Interlocked.Exchange(ref _held, null);
        if (held is null)
            return;
        foreach (SafeNativeBuffer? buffer in held)
            buffer?.Release();
    }
}
