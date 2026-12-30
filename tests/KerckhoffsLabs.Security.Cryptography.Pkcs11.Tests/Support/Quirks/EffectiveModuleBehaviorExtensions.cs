namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Quirks;

/// <summary>Reads <see cref="Pkcs11Library.EffectiveModuleBehavior"/> facts as nullable values, <see langword="null"/> while unresolved.</summary>
internal static class EffectiveModuleBehaviorExtensions
{
    /// <summary>The fact's value, or <see langword="null"/> while it is unresolved.</summary>
    public static bool? OrNull(this Pkcs11ModuleFact<bool> fact) => fact.IsResolved ? fact.Value : null;

    /// <summary>The fact's value, or <see langword="null"/> while it is unresolved.</summary>
    public static Pbkdf2ParametersLayout? OrNull(this Pkcs11ModuleFact<Pbkdf2ParametersLayout> fact) => fact.IsResolved ? fact.Value : null;

    /// <summary>Whether <paramref name="library"/> sends ChaCha20-Poly1305's nonce length in bits, or <see langword="null"/> until known.</summary>
    public static bool? ChaCha20NonceLengthInBits(this Pkcs11Library library)
        => library.EffectiveModuleBehavior.ChaCha20Poly1305NonceLengthInBits.OrNull();

    /// <summary>Whether <paramref name="library"/>'s ML-KEM decapsulation template omits <c>CKA_VALUE_LEN</c>, or <see langword="null"/> until known.</summary>
    public static bool? MlKemDecapsulateOmitsValueLen(this Pkcs11Library library)
        => library.EffectiveModuleBehavior.MlKemDecapsulateTemplateIncludesValueLen.OrNull() is bool includes ? !includes : null;

    /// <summary>Whether <c>CKM_PKCS5_PBKD2</c> sends <paramref name="slotId"/> the original structure, or <see langword="null"/> until decided.</summary>
    public static bool? Pbkdf2PasswordLengthByReference(this Pkcs11Library library, ulong slotId)
        => library.EffectiveModuleBehavior.GetPbkdf2ParametersLayout(slotId).OrNull() is { } layout
            ? layout == Pbkdf2ParametersLayout.PasswordLengthByReference
            : null;
}
