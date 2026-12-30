using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.ModuleBehavior;

/// <summary>
/// <see cref="ModuleBehaviorState"/>: each fact resolves explicit, then detected, then learned; learning keeps the
/// write semantics of the cache it replaced, and the per-slot keying; the snapshot reports the source; and what is
/// learned or set dangerously is logged.
/// </summary>
public sealed class ModuleBehaviorStateTests
{
    private const ulong SlotA = 1;
    private const ulong SlotB = 2;

    private static ModuleBehaviorState State(Pkcs11ModuleBehavior? configured = null, ILogger? logger = null)
        => new(configured ?? Pkcs11ModuleBehavior.Default, logger ?? NullLogger.Instance);

    [Fact]
    public void Default_ResolvesNothingButWhatIsDetected()
    {
        var state = State();

        Assert.Null(state.ChaCha20Poly1305NonceLengthInBits);
        Assert.Null(state.MlKemDecapsulateTemplateIncludesValueLen);
        Assert.Null(state.Pbkdf2PasswordLengthByReference(SlotA));
        Assert.False(state.DecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM));
        Assert.True(state.GcmSendsIvBits(boundThroughV3Interface: true));
        Assert.False(state.GcmSendsIvBits(boundThroughV3Interface: false));

        Pkcs11EffectiveModuleBehavior snapshot = state.Snapshot(boundThroughV3Interface: true);
        Assert.Same(Pkcs11ModuleBehavior.Default, snapshot.Configured);
        Assert.Equal(new Pkcs11ModuleFact<bool>(true, Pkcs11ModuleBehaviorSource.Detected), snapshot.GcmSendsIvBits);
        Assert.False(snapshot.ChaCha20Poly1305NonceLengthInBits.IsResolved);
        Assert.False(snapshot.MlKemDecapsulateTemplateIncludesValueLen.IsResolved);
        Assert.False(snapshot.GetPbkdf2ParametersLayout(SlotA).IsResolved);
        Assert.False(snapshot.GetDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM).IsResolved);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void GcmSendsIvBits_Explicit_BeatsTheBinding(bool configured, bool boundThroughV3Interface)
    {
        var state = State(new() { GcmSendsIvBits = configured });

        Assert.Equal(configured, state.GcmSendsIvBits(boundThroughV3Interface));
        Assert.Equal(new Pkcs11ModuleFact<bool>(configured, Pkcs11ModuleBehaviorSource.Explicit),
            state.Snapshot(boundThroughV3Interface).GcmSendsIvBits);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ChaCha20_Learned_IsReportedAsLearned(bool inBits)
    {
        var state = State();

        state.LearnChaCha20Poly1305NonceLengthInBits(inBits);

        Assert.Equal(inBits, state.ChaCha20Poly1305NonceLengthInBits);
        Assert.Equal(new Pkcs11ModuleFact<bool>(inBits, Pkcs11ModuleBehaviorSource.Learned),
            state.Snapshot(true).ChaCha20Poly1305NonceLengthInBits);
    }

    // The cache this replaced (a ConditionalWeakTable's AddOrUpdate) kept the last form recorded.
    [Fact]
    public void ChaCha20_LearnedAgain_KeepsTheLastValue()
    {
        var state = State();

        state.LearnChaCha20Poly1305NonceLengthInBits(true);
        state.LearnChaCha20Poly1305NonceLengthInBits(false);

        Assert.False(state.ChaCha20Poly1305NonceLengthInBits);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void ChaCha20_Explicit_BeatsWhatIsLearned(bool configured, bool learned)
    {
        var state = State(new() { ChaCha20Poly1305NonceLengthInBits = configured });

        state.LearnChaCha20Poly1305NonceLengthInBits(learned);

        Assert.Equal(configured, state.ChaCha20Poly1305NonceLengthInBits);
        Assert.Equal(new Pkcs11ModuleFact<bool>(configured, Pkcs11ModuleBehaviorSource.Explicit),
            state.Snapshot(true).ChaCha20Poly1305NonceLengthInBits);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void MlKem_Explicit_BeatsWhatIsLearned(bool configured, bool learned)
    {
        var state = State(new() { MlKemDecapsulateTemplateIncludesValueLen = configured });

        state.LearnMlKemDecapsulateTemplateIncludesValueLen(learned);

        Assert.Equal(configured, state.MlKemDecapsulateTemplateIncludesValueLen);
        Assert.Equal(Pkcs11ModuleBehaviorSource.Explicit, state.Snapshot(true).MlKemDecapsulateTemplateIncludesValueLen.Source);
    }

    [Fact]
    public void MlKem_Learned_IsReportedAsLearned_AndTheLastValueIsKept()
    {
        var state = State();

        state.LearnMlKemDecapsulateTemplateIncludesValueLen(false);
        Assert.Equal(new Pkcs11ModuleFact<bool>(false, Pkcs11ModuleBehaviorSource.Learned),
            state.Snapshot(true).MlKemDecapsulateTemplateIncludesValueLen);

        state.LearnMlKemDecapsulateTemplateIncludesValueLen(true);
        Assert.True(state.MlKemDecapsulateTemplateIncludesValueLen);
    }

    // Detected per slot, as p11-kit can front NSS on one slot and another module on the next; the first detection on
    // a slot is kept (the GetOrAdd of the cache this replaced).
    [Fact]
    public void Pbkdf2_Detected_IsPerSlot_AndTheFirstDetectionIsKept()
    {
        var state = State();

        Assert.True(state.DetectPbkdf2PasswordLengthByReference(SlotA, true));
        Assert.True(state.DetectPbkdf2PasswordLengthByReference(SlotA, false));
        Assert.False(state.DetectPbkdf2PasswordLengthByReference(SlotB, false));

        Assert.True(state.Pbkdf2PasswordLengthByReference(SlotA));
        Assert.False(state.Pbkdf2PasswordLengthByReference(SlotB));
        Assert.Null(state.Pbkdf2PasswordLengthByReference(3));

        Pkcs11EffectiveModuleBehavior snapshot = state.Snapshot(true);
        Assert.Equal(new Pkcs11ModuleFact<Pbkdf2ParametersLayout>(Pbkdf2ParametersLayout.PasswordLengthByReference, Pkcs11ModuleBehaviorSource.Detected),
            snapshot.GetPbkdf2ParametersLayout(SlotA));
        Assert.Equal(new Pkcs11ModuleFact<Pbkdf2ParametersLayout>(Pbkdf2ParametersLayout.PasswordLengthByValue, Pkcs11ModuleBehaviorSource.Detected),
            snapshot.GetPbkdf2ParametersLayout(SlotB));
    }

    [Theory]
    [InlineData(Pbkdf2ParametersLayout.PasswordLengthByReference, true)]
    [InlineData(Pbkdf2ParametersLayout.PasswordLengthByValue, false)]
    public void Pbkdf2_Explicit_AppliesToEverySlot(Pbkdf2ParametersLayout layout, bool byReference)
    {
        var state = State(new() { Pbkdf2ParametersLayout = layout });

        Assert.Equal(byReference, state.Pbkdf2PasswordLengthByReference(SlotA));
        Assert.Equal(byReference, state.Pbkdf2PasswordLengthByReference(SlotB));
        Assert.Equal(new Pkcs11ModuleFact<Pbkdf2ParametersLayout>(layout, Pkcs11ModuleBehaviorSource.Explicit),
            state.Snapshot(true).GetPbkdf2ParametersLayout(SlotB));
    }

    [Fact]
    public void DecryptWantsInputSizedOutput_Learned_IsPerSlotAndMechanism()
    {
        var state = State();

        state.LearnDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM);

        Assert.True(state.DecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM));
        Assert.False(state.DecryptWantsInputSizedOutput(SlotB, CKM.CKM_AES_GCM));
        Assert.False(state.DecryptWantsInputSizedOutput(SlotA, CKM.CKM_CHACHA20_POLY1305));
        Pkcs11EffectiveModuleBehavior snapshot = state.Snapshot(true);
        Assert.Equal(new Pkcs11ModuleFact<bool>(true, Pkcs11ModuleBehaviorSource.Learned),
            snapshot.GetDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM));
        Assert.False(snapshot.GetDecryptWantsInputSizedOutput(SlotB, CKM.CKM_AES_GCM).IsResolved);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DecryptWantsInputSizedOutput_Explicit_AppliesEverywhere_AndNothingIsLearned(bool configured)
    {
        var state = State(new() { DecryptWantsInputSizedOutput = configured });

        state.LearnDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM);

        Assert.Equal(configured, state.DecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM));
        Assert.Equal(configured, state.DecryptWantsInputSizedOutput(SlotB, CKM.CKM_RSA_PKCS_OAEP));
        Assert.Equal(new Pkcs11ModuleFact<bool>(configured, Pkcs11ModuleBehaviorSource.Explicit),
            state.Snapshot(true).GetDecryptWantsInputSizedOutput(SlotB, CKM.CKM_AES_CCM));
    }

    // A snapshot does not move with later learning.
    [Fact]
    public void Snapshot_IsACopy()
    {
        var state = State();
        Pkcs11EffectiveModuleBehavior before = state.Snapshot(true);

        state.LearnChaCha20Poly1305NonceLengthInBits(true);
        state.DetectPbkdf2PasswordLengthByReference(SlotA, false);
        state.LearnDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM);

        Assert.False(before.ChaCha20Poly1305NonceLengthInBits.IsResolved);
        Assert.False(before.GetPbkdf2ParametersLayout(SlotA).IsResolved);
        Assert.False(before.GetDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM).IsResolved);
    }

    // Each learned fact is logged once, when it is first learned or changes: not on every call that confirms it.
    [Fact]
    public void Learning_IsLoggedOnce()
    {
        var logger = new CapturingLogger();
        var state = State(logger: logger);

        state.LearnChaCha20Poly1305NonceLengthInBits(true);
        state.LearnChaCha20Poly1305NonceLengthInBits(true);
        state.LearnMlKemDecapsulateTemplateIncludesValueLen(true);
        state.LearnDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM);
        state.LearnDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM);

        Assert.Collection(logger.Entries,
            e => Assert.Equal("Module behaviour learned: ChaCha20Poly1305NonceLengthInBits is true", e.Message),
            e => Assert.Equal("Module behaviour learned: MlKemDecapsulateTemplateIncludesValueLen is true", e.Message),
            e => Assert.Equal("Module behaviour learned: DecryptWantsInputSizedOutput for CKM_AES_GCM on slot 1", e.Message));
        Assert.All(logger.Entries, e => Assert.Equal(LogLevel.Information, e.Level));
    }

    // A fact that, set wrongly, can crash the process or have the module use other values than the caller's warns,
    // once per load; one that cannot (the decrypt buffer size, the interface cap) does not.
    [Fact]
    public void RiskyOverrides_WarnOnce_AndOnlyThose()
    {
        var logger = new CapturingLogger();
        var state = State(new()
        {
            Pbkdf2ParametersLayout = Pbkdf2ParametersLayout.PasswordLengthByReference,
            GcmSendsIvBits = true,
            ChaCha20Poly1305NonceLengthInBits = false,
            MlKemDecapsulateTemplateIncludesValueLen = true,
            DecryptWantsInputSizedOutput = true,
            MaximumInterfaceVersion = new Version(3, 0),
        }, logger);

        state.WarnOfRiskyOverrides();

        Assert.All(logger.Entries, e => Assert.Equal(LogLevel.Warning, e.Level));
        Assert.Equal(
            ["Pbkdf2ParametersLayout to PasswordLengthByReference", "GcmSendsIvBits to true",
             "ChaCha20Poly1305NonceLengthInBits to false", "MlKemDecapsulateTemplateIncludesValueLen to true"],
            logger.Entries.Select(e => e.Message["Module behaviour ".Length..e.Message.IndexOf(':', StringComparison.Ordinal)]
                .Replace(" is set explicitly", "", StringComparison.Ordinal)));
    }

    [Fact]
    public void RiskyOverrides_NoneSet_LogNothing()
    {
        var logger = new CapturingLogger();
        State(new() { DecryptWantsInputSizedOutput = false, MaximumInterfaceVersion = new Version(2, 40) }, logger).WarnOfRiskyOverrides();
        Assert.Empty(logger.Entries);
    }

    // Two threads that race to learn the same fact both see it learned, and it is logged once.
    [Fact]
    public void Learning_FromManyThreads_IsLoggedOnce()
    {
        var logger = new CapturingLogger();
        var state = State(logger: logger);

        Parallel.For(0, 64, i =>
        {
            state.LearnChaCha20Poly1305NonceLengthInBits(true);
            state.LearnDecryptWantsInputSizedOutput(SlotA, CKM.CKM_AES_GCM);
            state.DetectPbkdf2PasswordLengthByReference(SlotA, i % 2 == 0);
        });

        Assert.True(state.ChaCha20Poly1305NonceLengthInBits);
        Assert.Equal(2, logger.Entries.Count);
        Assert.NotNull(state.Pbkdf2PasswordLengthByReference(SlotA));
    }
}
