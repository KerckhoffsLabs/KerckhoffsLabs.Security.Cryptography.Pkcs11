using System.Runtime.CompilerServices;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// Per-module quirk for ChaCha20-Poly1305: whether <c>CK_SALSA20_CHACHA20_POLY1305_PARAMS.ulNonceLen</c> is read in
/// bits. The v3.2 text has bits and SoftHSM2 reads it so; NSS, Kryoptic and FreeHSM read bytes. PKCS#11 offers no
/// way to ask, so <see cref="ChaCha20Poly1305Pkcs11"/> learns it the first time it encrypts or decrypts against a
/// module (bytes first, bits after a <c>CKR_MECHANISM_PARAM_INVALID</c> from the Init) and reuses it thereafter.
/// Constant for a given module; kept beside the library rather than on it, which <c>Algorithms</c> reaches only
/// through its public surface.
/// </summary>
internal static class ChaCha20Poly1305NonceLength
{
    private static readonly ConditionalWeakTable<Pkcs11Library, StrongBox<bool>> Learned = [];

    /// <summary>The form <paramref name="library"/>'s module takes, or <see langword="null"/> until probed.</summary>
    public static bool? InBits(Pkcs11Library library)
        => Learned.TryGetValue(library, out StrongBox<bool>? box) ? box.Value : null;

    /// <summary>Records the form a call against <paramref name="library"/>'s module was taken in.</summary>
    public static void Record(Pkcs11Library library, bool inBits)
        => Learned.AddOrUpdate(library, new StrongBox<bool>(inBits));
}
