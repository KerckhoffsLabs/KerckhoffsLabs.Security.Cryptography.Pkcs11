using System.Buffers.Binary;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

/// <summary>
/// Parameters for the PKCS#11 v3.0 SP800-108 key-derivation functions — counter
/// (<c>CKM_SP800_108_COUNTER_KDF</c>), feedback (<c>CKM_SP800_108_FEEDBACK_KDF</c>), and
/// double-pipeline (<c>CKM_SP800_108_DOUBLE_PIPELINE_KDF</c>). Build one with the fluent entry
/// points (<see cref="Counter"/> / <see cref="Feedback"/> / <see cref="DoublePipeline"/>) or the
/// <see cref="CounterModeHmac"/> preset, then pass it to a <see cref="Mechanism"/> with the matching
/// mechanism type.
/// </summary>
/// <remarks>
/// A managed descriptor: the whole parameter graph (the PRF data-param array and each segment's
/// value, the feedback IV, and the additional-derived-key array with its per-key templates and
/// handle slots) is rebuilt into the call's own scope on each use, and owns nothing beyond it. When
/// additional derived keys were requested, read <see cref="AdditionalDerivedKeys"/> after the
/// <c>C_DeriveKey</c> call — the session copies the handles out of the scope before releasing it.
/// </remarks>
public sealed class CkmSp800108KdfParams : MechanismParameters
{
    // CK_PRF_DATA_TYPE tags (OASIS pkcs11t.h).
    private const ulong CK_SP800_108_ITERATION_VARIABLE = 1UL;
    private const ulong CK_SP800_108_OPTIONAL_COUNTER = 2UL;
    private const ulong CK_SP800_108_DKM_LENGTH = 3UL;
    private const ulong CK_SP800_108_BYTE_ARRAY = 4UL;
    private const ulong CK_SP800_108_KEY_HANDLE = 5UL;

    private readonly bool _feedback;

    // Only counter mode describes its iteration variable with a CK_SP800_108_COUNTER_FORMAT. In feedback and
    // double-pipeline mode it is the chaining value, K(i-1) or A(i), and PKCS#11 v3.0 (CK_PRF_DATA_PARAM)
    // requires pValue = NULL_PTR and ulValueLen = 0; NSS and Kryoptic refuse anything else with
    // CKR_MECHANISM_PARAM_INVALID.
    private readonly bool _counterMode;

    // Keeps the caller's derived-key attribute objects rooted so their unmanaged value buffers
    // (referenced by the marshalled CK_ATTRIBUTE pointers) are not finalized before the derive call.
    private readonly List<IReadOnlyList<ObjectAttribute>> _retainedTemplates;

    // Managed description of the parameter graph, kept so it can be rebuilt inside a call scope.
    private readonly CKM _prfType;
    private readonly Sp800108Segment[] _segments;
    private readonly byte[] _iv;
    // Handles copied out of the scope-owned CK_DERIVED_KEY array by AbsorbOutput, before the scope
    // that holds the slots is released.
    private readonly List<ulong> _derivedHandles = [];

    // Populated by HydrateDerivedKeys, called by Pkcs11Key.Derive once it has both the raw handles
    // (via AbsorbOutput, above) and the session needed to turn them into usable Pkcs11Key
    // instances. Empty until then.
    private readonly List<Pkcs11Key?> _hydratedKeys = [];

    /// <summary>Begins a counter-mode (<c>CKM_SP800_108_COUNTER_KDF</c>) parameter build.</summary>
    public static Sp800108KdfBuilder Counter(CKM prfType) => new(prfType, Sp800108KdfMode.Counter);

    /// <summary>Begins a feedback-mode (<c>CKM_SP800_108_FEEDBACK_KDF</c>) parameter build.</summary>
    public static Sp800108KdfBuilder Feedback(CKM prfType) => new(prfType, Sp800108KdfMode.Feedback);

    /// <summary>Begins a double-pipeline-mode (<c>CKM_SP800_108_DOUBLE_PIPELINE_KDF</c>) parameter build.</summary>
    public static Sp800108KdfBuilder DoublePipeline(CKM prfType) => new(prfType, Sp800108KdfMode.DoublePipeline);

    /// <summary>
    /// Convenience preset for counter mode with the fixed NIST/BCL layout
    /// <c>[i]32 || Label || 0x00 || Context || [L]32</c> (big-endian, L = sum of derived key lengths) —
    /// the same construction as <see cref="System.Security.Cryptography.SP800108HmacCounterKdf"/>.
    /// </summary>
    /// <remarks>
    /// An empty <paramref name="label"/> or <paramref name="context"/> is left out of the data params
    /// rather than sent as a zero-length <c>CK_SP800_108_BYTE_ARRAY</c>, which some tokens refuse with
    /// <c>CKR_MECHANISM_PARAM_INVALID</c>. It contributes no bytes either way, so the PRF input is the same.
    /// </remarks>
    public static CkmSp800108KdfParams CounterModeHmac(CKM prfType, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
    {
        var builder = Counter(prfType).IterationCounter(widthInBits: 32, littleEndian: false);
        if (!label.IsEmpty)
            builder.ByteArray(label);
        builder.ByteArray([0x00]);
        if (!context.IsEmpty)
            builder.ByteArray(context);
        return builder
            .DkmLength(Sp800108DkmLengthMethod.SumOfKeys, widthInBits: 32, littleEndian: false)
            .Build();
    }

    internal CkmSp800108KdfParams(Sp800108KdfBuilder builder)
    {
        _feedback = builder.Mode == Sp800108KdfMode.Feedback;
        _counterMode = builder.Mode == Sp800108KdfMode.Counter;
        _retainedTemplates = [.. builder.DerivedKeys];
        _prfType = builder.PrfType;
        _segments = [.. builder.Segments];
        _iv = builder.Iv.IsEmpty ? [] : builder.Iv.ToArray();
    }

    /// <summary>
    /// Whether these parameters are for <paramref name="mechanism"/>: counter-mode parameters for
    /// <c>CKM_SP800_108_COUNTER_KDF</c>, feedback for <c>CKM_SP800_108_FEEDBACK_KDF</c>, double-pipeline for
    /// <c>CKM_SP800_108_DOUBLE_PIPELINE_KDF</c>. Feedback mode builds a <c>CK_SP800_108_FEEDBACK_KDF_PARAMS</c>,
    /// the other two a <c>CK_SP800_108_KDF_PARAMS</c>, so a mismatch hands the module a block of the wrong layout.
    /// </summary>
    internal override bool IsFor(CKM mechanism) => mechanism switch
    {
        CKM.CKM_SP800_108_COUNTER_KDF => _counterMode,
        CKM.CKM_SP800_108_FEEDBACK_KDF => _feedback,
        CKM.CKM_SP800_108_DOUBLE_PIPELINE_KDF => !_counterMode && !_feedback,
        _ => false,
    };

    /// <summary>Whether the derivation also creates sibling keys (<see cref="Sp800108KdfBuilder.AddDerivedKey"/>).</summary>
    internal bool RequestsAdditionalDerivedKeys => _retainedTemplates.Count > 0;

    /// <summary>
    /// The additional sibling keys derived in the same call, in the order added via
    /// <see cref="Sp800108KdfBuilder.AddDerivedKey"/>. Read after the <c>C_DeriveKey</c> call
    /// completes (i.e. after <see cref="Pkcs11Key.Derive(Mechanism, Objects.ObjectTemplate)"/> returns) — empty before that, and also
    /// when none were requested. A slot the token left unwritten (<c>CK_INVALID_HANDLE</c>) is
    /// <see langword="null"/> in the list rather than a key wrapping an invalid handle.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The caller owns every non-null entry and must dispose it (and call <see cref="Pkcs11Key.Destroy"/>
    /// if it should not outlive this call) — same obligation as the primary key <c>Derive</c> returns.
    /// Previously this returned raw <see langword="ulong"/> handles that no public API could turn into a usable
    /// key, so a sibling with <c>CKA_TOKEN=true</c> was unreachable and undestroyable.
    /// </para>
    /// <para>A snapshot, not a view: the returned list does not change if the same params are reused
    /// for a later derive.</para>
    /// </remarks>
    public IReadOnlyList<Pkcs11Key?> AdditionalDerivedKeys
    {
        get
        {
            Pkcs11Key?[] snapshot = [.. _hydratedKeys];
            return snapshot;
        }
    }

    /// <summary>
    /// Raw <c>CK_OBJECT_HANDLE</c> values absorbed out of the scope-owned <c>CK_DERIVED_KEY</c> array
    /// by <see cref="AbsorbOutput"/>, before <see cref="HydrateDerivedKeys"/> turns them into
    /// <see cref="Pkcs11Key"/> instances. Exists so the marshalling round trip can be verified without
    /// a live token/session; production code should use <see cref="AdditionalDerivedKeys"/>.
    /// </summary>
    internal IReadOnlyList<ulong> GetRawAdditionalDerivedKeyHandles() => [.. _derivedHandles];

    /// <summary>The caller's template for each additional derived key, in order, for policy evaluation.</summary>
    internal IReadOnlyList<IReadOnlyList<ObjectAttribute>> DerivedKeyTemplates => _retainedTemplates;

    /// <summary>
    /// Drops the raw handles <see cref="AbsorbOutput"/> collected, so a later
    /// <see cref="HydrateDerivedKeys"/> cannot wrap them. Called when the session refused the derivation's
    /// keys after the token made them and has destroyed every one.
    /// </summary>
    internal void ForgetAbsorbedHandles() => _derivedHandles.Clear();

    /// <summary>The PRF underlying this derivation, for policy evaluation.</summary>
    internal CKM PrfType => _prfType;

    /// <summary>
    /// The caller's template for each additional derived key, in request order. The session judges
    /// each one by the key-template policy and supplies its secure defaults before marshalling (see
    /// <see cref="SessionParameterScope.AdditionalDerivedKeyDefaults"/>).
    /// </summary>
    internal IReadOnlyList<IReadOnlyList<ObjectAttribute>> AdditionalDerivedKeyTemplates => _retainedTemplates;

    /// <summary>
    /// Turns the raw handles <see cref="AbsorbOutput"/> collected into <see cref="Pkcs11Key"/>
    /// instances, populating <see cref="AdditionalDerivedKeys"/>. Called by
    /// <see cref="Pkcs11Key.Derive(Mechanism, Objects.ObjectTemplate)"/> right after a successful <c>C_DeriveKey</c> call — the only
    /// place that has both the handles and the session needed to build them.
    /// </summary>
    internal void HydrateDerivedKeys(Pkcs11Session session)
    {
        _hydratedKeys.Clear();
        foreach (ulong handle in _derivedHandles)
        {
            _hydratedKeys.Add(handle == 0UL
                ? null
                : session.HydrateExistingHandleAsKey(new ObjectHandle(handle)));
        }
    }

    /// <inheritdoc/>
    internal override Pkcs11ParameterBlock BuildMarshalable(MechanismParameterScope scope)
    {

        // Inner blocks first: every CK_PRF_DATA_PARAM stores the address of its format struct or
        // byte array, and every CK_DERIVED_KEY stores the addresses of its attribute template and
        // its handle slot. Those blocks have to exist before the array that records their addresses
        // is written, so the arrays are built last.
        var prfEntries = new CK_PRF_DATA_PARAM[_segments.Length];
        for (int i = 0; i < _segments.Length; i++)
            prfEntries[i] = BuildPrfEntry(_segments[i], scope, _counterMode);
        IntPtr dataParams = scope.WriteStructArray<CK_PRF_DATA_PARAM>(prfEntries);

        IntPtr derivedKeys = IntPtr.Zero;
        if (_retainedTemplates.Count > 0)
        {
            IReadOnlyList<IReadOnlyList<ObjectAttribute>>? defaults = AdditionalDerivedKeyDefaultsFor(scope);
            var entries = new CK_DERIVED_KEY[_retainedTemplates.Count];
            for (int j = 0; j < _retainedTemplates.Count; j++)
                entries[j] = BuildDerivedKey(_retainedTemplates[j], defaults?[j] ?? [], scope);
            derivedKeys = scope.WriteStructArray<CK_DERIVED_KEY>(entries);
        }

        var dataParamCount = (NativeCULong)(ulong)_segments.Length;
        var derivedKeyCount = (NativeCULong)(ulong)_retainedTemplates.Count;

        // Feedback mode has its own top-level struct; counter and double-pipeline share one.
        if (_feedback)
        {
            return scope.WriteParameter(new CK_SP800_108_FEEDBACK_KDF_PARAMS
            {
                PrfType = CkULong.From((ulong)_prfType, "prfType"),
                NumberOfDataParams = dataParamCount,
                DataParams = dataParams,
                IVLen = (NativeCULong)_iv.Length,
                IV = scope.Write(_iv),
                AdditionalDerivedKeys = derivedKeyCount,
                AdditionalDerivedKeysPtr = derivedKeys,
            });
        }

        return scope.WriteParameter(new CK_SP800_108_KDF_PARAMS
        {
            PrfType = CkULong.From((ulong)_prfType, "prfType"),
            NumberOfDataParams = dataParamCount,
            DataParams = dataParams,
            AdditionalDerivedKeys = derivedKeyCount,
            AdditionalDerivedKeysPtr = derivedKeys,
        });
    }

    /// <inheritdoc/>
    internal override bool AbsorbsTokenOutput => true;

    internal override void AbsorbOutput(Pkcs11ParameterBlock block)
    {
        if (_retainedTemplates.Count == 0) return;

        IntPtr array = AdditionalDerivedKeysPointer(block);
        if (array == IntPtr.Zero) return;

        int size = UnmanagedMemory.SizeOf<CK_DERIVED_KEY>();
        _derivedHandles.Clear();
        for (int j = 0; j < _retainedTemplates.Count; j++)
        {
            var entry = UnmanagedMemory.Read<CK_DERIVED_KEY>(IntPtr.Add(array, j * size));
            // Key is a CK_OBJECT_HANDLE_PTR — the handle the token wrote lives in the slot it
            // addresses, not in the field itself.
            _derivedHandles.Add(entry.Key == IntPtr.Zero ? 0UL : ReadHandle(entry.Key));
        }
    }

    /// <summary>
    /// Reads the <c>CK_DERIVED_KEY</c> array pointer out of whichever top-level struct the mode used.
    /// Counter and double-pipeline mode both marshal <see cref="CK_SP800_108_KDF_PARAMS"/>.
    /// </summary>
    private IntPtr AdditionalDerivedKeysPointer(Pkcs11ParameterBlock block) => _feedback
        ? block.Read<CK_SP800_108_FEEDBACK_KDF_PARAMS>().AdditionalDerivedKeysPtr
        : block.Read<CK_SP800_108_KDF_PARAMS>().AdditionalDerivedKeysPtr;

    private static CK_PRF_DATA_PARAM BuildPrfEntry(Sp800108Segment seg, MechanismParameterScope scope, bool counterMode)
    {
        if (seg.Kind == Sp800108SegmentKind.IterationCounter && !counterMode)
        {
            return new CK_PRF_DATA_PARAM
            {
                Type = (NativeCULong)CK_SP800_108_ITERATION_VARIABLE,
                Value = IntPtr.Zero,
                ValueLen = (NativeCULong)0UL,
            };
        }

        ulong type;
        IntPtr value;
        int valueLen;

        switch (seg.Kind)
        {
            case Sp800108SegmentKind.IterationCounter:
            case Sp800108SegmentKind.OptionalCounter:
                {
                    valueLen = UnmanagedMemory.SizeOf<CK_SP800_108_COUNTER_FORMAT>();
                    value = scope.WriteStruct(new CK_SP800_108_COUNTER_FORMAT
                    {
                        LittleEndian = CkBbool.From(seg.LittleEndian),
                        WidthInBits = (NativeCULong)seg.WidthInBits,
                    });
                    type = seg.Kind == Sp800108SegmentKind.IterationCounter
                        ? CK_SP800_108_ITERATION_VARIABLE
                        : CK_SP800_108_OPTIONAL_COUNTER;
                    break;
                }

            case Sp800108SegmentKind.DkmLength:
                {
                    valueLen = UnmanagedMemory.SizeOf<CK_SP800_108_DKM_LENGTH_FORMAT>();
                    value = scope.WriteStruct(new CK_SP800_108_DKM_LENGTH_FORMAT
                    {
                        DkmLengthMethod = CkULong.From((ulong)seg.DkmMethod, "method"),
                        LittleEndian = CkBbool.From(seg.LittleEndian),
                        WidthInBits = (NativeCULong)seg.WidthInBits,
                    });
                    type = CK_SP800_108_DKM_LENGTH;
                    break;
                }

            case Sp800108SegmentKind.Key:
                {
                    valueLen = UnmanagedMemory.NativeULongSize;
                    value = scope.Allocate(valueLen);
                    WriteHandle(value, (ulong)scope.KeyHandle(seg.Key!, KeyHandlePart.Private, "key"));
                    type = CK_SP800_108_KEY_HANDLE;
                    break;
                }

            case Sp800108SegmentKind.ByteArray:
            default:
                {
                    byte[] bytes = seg.Bytes ?? [];
                    valueLen = bytes.Length;
                    value = scope.Write(bytes);
                    type = CK_SP800_108_BYTE_ARRAY;
                    break;
                }
        }

        return new CK_PRF_DATA_PARAM
        {
            Type = (NativeCULong)type,
            Value = value,
            ValueLen = (NativeCULong)(ulong)valueLen,
        };
    }

    /// <summary>
    /// The secure defaults the session prepared for each additional derived key. A session call must
    /// have judged every sibling template by the key-template policy first, so a session scope without
    /// them is refused rather than letting the templates reach the token unchecked. A scope with no
    /// session (hermetic marshalling) cannot reach a token and marshals the templates as given.
    /// </summary>
    private IReadOnlyList<IReadOnlyList<ObjectAttribute>>? AdditionalDerivedKeyDefaultsFor(MechanismParameterScope scope)
    {
        if (scope is not SessionParameterScope sessionScope)
            return null;

        if (sessionScope.AdditionalDerivedKeyDefaults is not { } defaults || defaults.Count != _retainedTemplates.Count)
        {
            throw new InvalidOperationException(
                "SP 800-108 additional derived keys can only be requested through a key derivation " +
                "(Pkcs11Key.Derive), which judges their templates by the session's crypto policy.");
        }
        return defaults;
    }

    private static CK_DERIVED_KEY BuildDerivedKey(
        IReadOnlyList<ObjectAttribute> template, IReadOnlyList<ObjectAttribute> secureDefaults, MechanismParameterScope scope)
    {
        // The caller's attributes, then the secure defaults the session appended for any it omitted
        // — the same layout the primary key's template gets.
        // The scope holds the lease until the call returns: the template points into the attributes' buffers, and a
        // disposal of one meanwhile must not free it under the module.
        int count = template.Count + secureDefaults.Count;
        IntPtr templatePtr = IntPtr.Zero;
        if (count > 0)
        {
            TemplateLease lease = TemplateLease.Of(template, secureDefaults);
            scope.Keep(lease);
            templatePtr = scope.WriteStructArray<CK_ATTRIBUTE>(lease.Template);
        }

        return new CK_DERIVED_KEY
        {
            Template = templatePtr,
            AttributeCount = (NativeCULong)(ulong)count,
            Key = scope.Allocate(UnmanagedMemory.NativeULongSize), // zero-filled = CK_INVALID_HANDLE
        };
    }

    // ---- handle marshalling at the platform's CK_ULONG width ----

    private static void WriteHandle(IntPtr destination, ulong handle)
    {
        Span<byte> tmp = stackalloc byte[8];
        if (UnmanagedMemory.NativeULongSize == 4)
            BinaryPrimitives.WriteUInt32LittleEndian(tmp, checked((uint)handle));
        else
            BinaryPrimitives.WriteUInt64LittleEndian(tmp, handle);
        UnmanagedMemory.Write(destination, tmp[..UnmanagedMemory.NativeULongSize]);
    }

    private static ulong ReadHandle(IntPtr source)
    {
        byte[] buffer = UnmanagedMemory.Read(source, UnmanagedMemory.NativeULongSize);
        return UnmanagedMemory.NativeULongSize == 4
            ? BinaryPrimitives.ReadUInt32LittleEndian(buffer)
            : BinaryPrimitives.ReadUInt64LittleEndian(buffer);
    }
}
