using System.Collections.Concurrent;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

/// <summary>
/// Every vendor difference one load of a module (<see cref="Pkcs11Library"/>) works around, resolved in one order: explicit (<see cref="Pkcs11LibraryOptions.ModuleBehavior"/>), then detected (from what the caller
/// passes in: the interface bound, a slot's <c>C_GetSlotInfo</c>, <c>C_GetInfo</c>), then learned (from a call's
/// answer, kept here). The one home for such a fact: a new quirk gets a property on
/// <see cref="Pkcs11ModuleBehavior"/> and its cache here, not a field of its own elsewhere.
/// </summary>
/// <remarks>
/// <para>
/// Owned by the <see cref="Pkcs11Library"/> and handed to every session opened through it, including a login's own
/// session lent to it, rather than hung off the binding: the Native layer sits below everything this reads and logs.
/// </para>
/// <para>
/// Thread-safe. A learned fact is constant for a given module, so two threads that race to learn it learn the same
/// value; each cell keeps the write semantics its workaround had before it moved here. Facts the caches key by slot
/// stay keyed by slot, because one library can front several modules (p11-kit).
/// </para>
/// </remarks>
internal sealed class ModuleBehaviorState
{
    private const int No = 1;
    private const int Yes = 2;

    private readonly ILogger _logger;

    // Learned facts: 0 until learned, then No or Yes. Last writer wins, as the caches they replace did.
    private int _chaCha20NonceInBits;
    private int _mlKemIncludesValueLen;

    // Detected once per slot, first writer wins.
    private readonly ConcurrentDictionary<ulong, bool> _pbkdf2ByReferenceBySlot = new();

    // Learned per (slot, mechanism), only ever added to.
    private readonly ConcurrentDictionary<(ulong Slot, CKM Mechanism), bool> _decryptWantsInputSizedOutput = new();

    /// <summary>The state of a binding with nothing set and nothing logged.</summary>
    internal ModuleBehaviorState()
        : this(Pkcs11ModuleBehavior.Default, NullLogger.Instance)
    {
    }

    /// <summary>The state of a binding loaded with <paramref name="configured"/>.</summary>
    /// <param name="configured">The explicit layer.</param>
    /// <param name="logger">Where learned facts are logged.</param>
    internal ModuleBehaviorState(Pkcs11ModuleBehavior configured, ILogger logger)
    {
        Configured = configured;
        _logger = logger;
    }

    /// <summary>The explicit layer.</summary>
    internal Pkcs11ModuleBehavior Configured { get; }

    /// <summary>
    /// Logs a warning for each explicit fact a wrong value of which can crash the process or derive or encrypt with
    /// other values than the caller's, so that a misconfiguration shows. Called once, when a library is loaded.
    /// </summary>
    internal void WarnOfRiskyOverrides()
    {
        if (Configured.Pbkdf2ParametersLayout != Pbkdf2ParametersLayout.Detect)
            Log.ModuleBehaviorOverridden(_logger, nameof(Pkcs11ModuleBehavior.Pbkdf2ParametersLayout), Configured.Pbkdf2ParametersLayout.ToString());
        if (Configured.GcmSendsIvBits is bool gcm)
            Log.ModuleBehaviorOverridden(_logger, nameof(Pkcs11ModuleBehavior.GcmSendsIvBits), gcm ? "true" : "false");
        if (Configured.ChaCha20Poly1305NonceLengthInBits is bool chaCha)
            Log.ModuleBehaviorOverridden(_logger, nameof(Pkcs11ModuleBehavior.ChaCha20Poly1305NonceLengthInBits), chaCha ? "true" : "false");
        if (Configured.MlKemDecapsulateTemplateIncludesValueLen is bool mlKem)
            Log.ModuleBehaviorOverridden(_logger, nameof(Pkcs11ModuleBehavior.MlKemDecapsulateTemplateIncludesValueLen), mlKem ? "true" : "false");
    }

    /// <summary>Whether <c>CK_GCM_PARAMS.ulIvBits</c> carries the IV length: explicit, else detected from the binding.</summary>
    /// <param name="boundThroughV3Interface">Whether the module was bound through a v3.x interface.</param>
    internal bool GcmSendsIvBits(bool boundThroughV3Interface)
        => Configured.GcmSendsIvBits ?? boundThroughV3Interface;

    /// <summary>Whether ChaCha20-Poly1305's <c>ulNonceLen</c> is in bits: explicit, else learned, else <see langword="null"/>.</summary>
    internal bool? ChaCha20Poly1305NonceLengthInBits
        => Configured.ChaCha20Poly1305NonceLengthInBits ?? Read(ref _chaCha20NonceInBits);

    /// <summary>Records the unit a completed ChaCha20-Poly1305 call was given; nothing once that is set explicitly.</summary>
    /// <param name="inBits">Whether it was bits.</param>
    internal void LearnChaCha20Poly1305NonceLengthInBits(bool inBits)
    {
        if (Configured.ChaCha20Poly1305NonceLengthInBits is null)
            Learn(ref _chaCha20NonceInBits, inBits, nameof(Pkcs11ModuleBehavior.ChaCha20Poly1305NonceLengthInBits));
    }

    /// <summary>Whether an ML-KEM decapsulation template gives <c>CKA_VALUE_LEN</c>: explicit, else learned, else <see langword="null"/>.</summary>
    internal bool? MlKemDecapsulateTemplateIncludesValueLen
        => Configured.MlKemDecapsulateTemplateIncludesValueLen ?? Read(ref _mlKemIncludesValueLen);

    /// <summary>Records the template form a decapsulation was taken in; nothing once that is set explicitly.</summary>
    /// <param name="includesValueLen">Whether it gave <c>CKA_VALUE_LEN</c>.</param>
    internal void LearnMlKemDecapsulateTemplateIncludesValueLen(bool includesValueLen)
    {
        if (Configured.MlKemDecapsulateTemplateIncludesValueLen is null)
            Learn(ref _mlKemIncludesValueLen, includesValueLen, nameof(Pkcs11ModuleBehavior.MlKemDecapsulateTemplateIncludesValueLen));
    }

    /// <summary>
    /// Whether <c>CKM_PKCS5_PBKD2</c> sends <paramref name="slotId"/> <c>CK_PKCS5_PBKD2_PARAMS</c>: explicit for every
    /// slot, else as detected for that slot, else <see langword="null"/> until <see cref="DetectPbkdf2PasswordLengthByReference"/>.
    /// </summary>
    /// <param name="slotId">The slot.</param>
    internal bool? Pbkdf2PasswordLengthByReference(ulong slotId) => Configured.Pbkdf2ParametersLayout switch
    {
        Pbkdf2ParametersLayout.PasswordLengthByReference => true,
        Pbkdf2ParametersLayout.PasswordLengthByValue => false,
        _ => _pbkdf2ByReferenceBySlot.TryGetValue(slotId, out bool known) ? known : null,
    };

    /// <summary>Records what was detected for <paramref name="slotId"/>; the first detection on a slot is kept.</summary>
    /// <param name="slotId">The slot.</param>
    /// <param name="byReference">Whether the slot reads <c>CK_PKCS5_PBKD2_PARAMS</c>.</param>
    /// <returns>The value kept for the slot.</returns>
    internal bool DetectPbkdf2PasswordLengthByReference(ulong slotId, bool byReference)
        => _pbkdf2ByReferenceBySlot.GetOrAdd(slotId, byReference);

    /// <summary>
    /// Whether a single-part decryption with <paramref name="mechanism"/> on <paramref name="slotId"/> goes straight to
    /// a buffer as long as its input: explicit, else whether the module has asked for one there.
    /// </summary>
    /// <param name="slotId">The slot.</param>
    /// <param name="mechanism">The mechanism.</param>
    internal bool DecryptWantsInputSizedOutput(ulong slotId, CKM mechanism)
        => Configured.DecryptWantsInputSizedOutput ?? _decryptWantsInputSizedOutput.ContainsKey((slotId, mechanism));

    /// <summary>Records that the module asked for an input-sized buffer; nothing once that is set explicitly.</summary>
    /// <param name="slotId">The slot.</param>
    /// <param name="mechanism">The mechanism.</param>
    internal void LearnDecryptWantsInputSizedOutput(ulong slotId, CKM mechanism)
    {
        if (Configured.DecryptWantsInputSizedOutput is null && _decryptWantsInputSizedOutput.TryAdd((slotId, mechanism), true))
            Log.ModuleBehaviorLearnedForSlot(_logger, nameof(Pkcs11ModuleBehavior.DecryptWantsInputSizedOutput), mechanism.ToString(), slotId);
    }

    /// <summary>A snapshot of every fact.</summary>
    /// <param name="boundThroughV3Interface">Whether the module was bound through a v3.x interface.</param>
    internal Pkcs11EffectiveModuleBehavior Snapshot(bool boundThroughV3Interface) => new(
        Configured,
        Configured.GcmSendsIvBits is bool gcm
            ? new(gcm, Pkcs11ModuleBehaviorSource.Explicit)
            : new(boundThroughV3Interface, Pkcs11ModuleBehaviorSource.Detected),
        Fact(Configured.ChaCha20Poly1305NonceLengthInBits, Read(ref _chaCha20NonceInBits)),
        Fact(Configured.MlKemDecapsulateTemplateIncludesValueLen, Read(ref _mlKemIncludesValueLen)),
        _pbkdf2ByReferenceBySlot.IsEmpty ? NoSlots : new Dictionary<ulong, bool>(_pbkdf2ByReferenceBySlot),
        _decryptWantsInputSizedOutput.IsEmpty ? NoPairs : new HashSet<(ulong Slot, CKM Mechanism)>(_decryptWantsInputSizedOutput.Keys));

    // What a snapshot holds for a per-slot fact nothing has decided yet: the adapters take one on every call.
    private static readonly IReadOnlyDictionary<ulong, bool> NoSlots = new Dictionary<ulong, bool>();
    private static readonly IReadOnlySet<(ulong Slot, CKM Mechanism)> NoPairs = new HashSet<(ulong Slot, CKM Mechanism)>();

    private static Pkcs11ModuleFact<bool> Fact(bool? configured, bool? learned)
        => configured is bool set ? new(set, Pkcs11ModuleBehaviorSource.Explicit)
            : learned is bool known ? new(known, Pkcs11ModuleBehaviorSource.Learned)
            : default;

    private static bool? Read(ref int cell) => Volatile.Read(ref cell) switch
    {
        Yes => true,
        No => false,
        _ => null,
    };

    private void Learn(ref int cell, bool value, string fact)
    {
        int previous = Interlocked.Exchange(ref cell, value ? Yes : No);
        if (previous != (value ? Yes : No))
            Log.ModuleBehaviorLearned(_logger, fact, value ? "true" : "false");
    }
}
