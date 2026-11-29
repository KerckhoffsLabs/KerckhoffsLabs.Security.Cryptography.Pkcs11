using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// Shared exception filter for the AEAD wrappers' fallback from the v2.40 single-part path, which they
/// try first (CP-028: two round trips where the v3.0 message API takes three), to the v3.0 message API.
/// A module that implements a mechanism only through the message API refuses its classic form at
/// <c>C_EncryptInit</c>/<c>C_DecryptInit</c> with <see cref="CKR.CKR_MECHANISM_INVALID"/> or
/// <see cref="CKR.CKR_FUNCTION_NOT_SUPPORTED"/>, before anything was written, so falling through to the
/// message API is side-effect-free. Use in a
/// <c>catch (Pkcs11Exception ex) when (key.SupportsMessageApi &amp;&amp; Pkcs11MessageApiFallback.IsClassicUnsupported(ex))</c>
/// clause around the classic attempt. Every other code, a failed tag check above all, propagates.
/// </summary>
/// <remarks>
/// Not a <see langword="try"/>/<see langword="catch"/>-wrapping delegate helper: the attempt takes
/// <c>Span&lt;byte&gt;</c>/<c>ReadOnlySpan&lt;byte&gt;</c> parameters, which cannot be captured by a
/// lambda closure (CS9108) — the shared piece is this filter, not the control flow around it.
/// </remarks>
internal static class Pkcs11MessageApiFallback
{
    public static bool IsClassicUnsupported(Pkcs11Exception ex)
        => ex.ReturnValue is CKR.CKR_MECHANISM_INVALID or CKR.CKR_FUNCTION_NOT_SUPPORTED;
}
