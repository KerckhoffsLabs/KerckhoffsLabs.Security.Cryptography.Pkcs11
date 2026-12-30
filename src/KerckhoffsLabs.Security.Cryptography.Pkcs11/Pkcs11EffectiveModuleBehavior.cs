using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// What each fact of <see cref="Pkcs11ModuleBehavior"/> has resolved to for one <see cref="Pkcs11Library"/>, and
/// whether it was set, detected or learned: a snapshot, taken by <see cref="Pkcs11Library.EffectiveModuleBehavior"/>.
/// </summary>
/// <remarks>
/// A learned fact stays <see cref="Pkcs11ModuleBehaviorSource.Unresolved"/> until the call that shows it has been made
/// through the library, and a fact decided per slot until a session on that slot has needed it. Read it to answer why
/// a call went differently on one module than on another; the library logs each fact it learns as well.
/// </remarks>
public sealed class Pkcs11EffectiveModuleBehavior
{
    private readonly IReadOnlyDictionary<ulong, bool> _pbkdf2ByReferenceBySlot;
    private readonly IReadOnlySet<(ulong Slot, CKM Mechanism)> _decryptWantsInputSizedOutput;

    internal Pkcs11EffectiveModuleBehavior(
        Pkcs11ModuleBehavior configured,
        Pkcs11ModuleFact<bool> gcmSendsIvBits,
        Pkcs11ModuleFact<bool> chaCha20Poly1305NonceLengthInBits,
        Pkcs11ModuleFact<bool> mlKemDecapsulateTemplateIncludesValueLen,
        IReadOnlyDictionary<ulong, bool> pbkdf2ByReferenceBySlot,
        IReadOnlySet<(ulong Slot, CKM Mechanism)> decryptWantsInputSizedOutput)
    {
        Configured = configured;
        GcmSendsIvBits = gcmSendsIvBits;
        ChaCha20Poly1305NonceLengthInBits = chaCha20Poly1305NonceLengthInBits;
        MlKemDecapsulateTemplateIncludesValueLen = mlKemDecapsulateTemplateIncludesValueLen;
        _pbkdf2ByReferenceBySlot = pbkdf2ByReferenceBySlot;
        _decryptWantsInputSizedOutput = decryptWantsInputSizedOutput;
    }

    /// <summary>The explicit layer: the <see cref="Pkcs11LibraryOptions.ModuleBehavior"/> the library was loaded with.</summary>
    public Pkcs11ModuleBehavior Configured { get; }

    /// <summary>See <see cref="Pkcs11ModuleBehavior.GcmSendsIvBits"/>. Always resolved: explicit, or detected from the interface bound.</summary>
    public Pkcs11ModuleFact<bool> GcmSendsIvBits { get; }

    /// <summary>See <see cref="Pkcs11ModuleBehavior.ChaCha20Poly1305NonceLengthInBits"/>. Explicit, or learned at the first single-part ChaCha20-Poly1305 call.</summary>
    public Pkcs11ModuleFact<bool> ChaCha20Poly1305NonceLengthInBits { get; }

    /// <summary>See <see cref="Pkcs11ModuleBehavior.MlKemDecapsulateTemplateIncludesValueLen"/>. Explicit, or learned at the first decapsulation.</summary>
    public Pkcs11ModuleFact<bool> MlKemDecapsulateTemplateIncludesValueLen { get; }

    /// <summary>
    /// The structure <c>CKM_PKCS5_PBKD2</c> sends <paramref name="slotId"/>: explicit for every slot, or detected the
    /// first time a session on that slot derived with it (see <see cref="Pkcs11ModuleBehavior.Pbkdf2ParametersLayout"/>).
    /// </summary>
    /// <param name="slotId">The slot.</param>
    /// <returns>The layout, never <see cref="Pbkdf2ParametersLayout.Detect"/> once resolved.</returns>
    public Pkcs11ModuleFact<Pbkdf2ParametersLayout> GetPbkdf2ParametersLayout(ulong slotId)
    {
        if (Configured.Pbkdf2ParametersLayout != Pbkdf2ParametersLayout.Detect)
            return new(Configured.Pbkdf2ParametersLayout, Pkcs11ModuleBehaviorSource.Explicit);
        return _pbkdf2ByReferenceBySlot.TryGetValue(slotId, out bool byReference)
            ? new(byReference ? Pbkdf2ParametersLayout.PasswordLengthByReference : Pbkdf2ParametersLayout.PasswordLengthByValue,
                Pkcs11ModuleBehaviorSource.Detected)
            : default;
    }

    /// <summary>
    /// Whether a single-part decryption with <paramref name="mechanism"/> on <paramref name="slotId"/> goes to a buffer
    /// as long as its input: explicit for every slot and mechanism, or learned (<see langword="true"/>) once the module
    /// has asked for one there. Unresolved until then (see <see cref="Pkcs11ModuleBehavior.DecryptWantsInputSizedOutput"/>).
    /// </summary>
    /// <param name="slotId">The slot.</param>
    /// <param name="mechanism">The decryption mechanism.</param>
    /// <returns>The fact.</returns>
    public Pkcs11ModuleFact<bool> GetDecryptWantsInputSizedOutput(ulong slotId, CKM mechanism)
    {
        if (Configured.DecryptWantsInputSizedOutput is bool configured)
            return new(configured, Pkcs11ModuleBehaviorSource.Explicit);
        return _decryptWantsInputSizedOutput.Contains((slotId, mechanism))
            ? new(true, Pkcs11ModuleBehaviorSource.Learned)
            : default;
    }
}
