namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// How the library talks to a module that departs from the standard, or reads an ambiguous part of it its own way:
/// the one place every such vendor difference is decided, set through <see cref="Pkcs11LibraryOptions.ModuleBehavior"/>.
/// </summary>
/// <remarks>
/// <para>
/// Each property is a fact about the module. Left unset (<see langword="null"/>, or
/// <see cref="Pkcs11.Pbkdf2ParametersLayout.Detect"/>), the library works it out: it <i>detects</i> what the module's
/// identity or binding tells it (the interface it was bound through, the manufacturer and version a slot reports in
/// <c>C_GetSlotInfo</c>, the Cryptoki version in <c>C_GetInfo</c>), and <i>learns</i> what only a call can show,
/// the first time it makes that call, and reuses the answer for the life of the <see cref="Pkcs11Library"/>. Set, a
/// property is <i>explicit</i>: the library uses it as given and neither detects nor learns it.
/// <see cref="Pkcs11Library.EffectiveModuleBehavior"/> reports what each fact resolved to, and from which of the
/// three.
/// </para>
/// <para>
/// Set a property only for a module whose documentation or observed behaviour calls for it. Several facts decide the
/// layout of a mechanism parameter, and PKCS#11 gives a module no way to say it was handed the wrong one: a wrong
/// value can crash the process (a length dereferenced as a pointer) or have the module derive or encrypt with other
/// values than the caller's. The library logs a warning when a <see cref="Pkcs11Library"/> is loaded with one of
/// those set. Detection and learning never guess where a wrong guess has those effects: they fall back only on a
/// refusal the module reports before it has used the call's input.
/// </para>
/// <para>
/// The settings apply to the <see cref="Pkcs11Library"/> they are loaded with. Another load of the same module
/// resolves its own, and shares the module's sessions and logins all the same.
/// </para>
/// </remarks>
public sealed record Pkcs11ModuleBehavior
{
    /// <summary>Every fact left to detection or learning, as passing no <see cref="Pkcs11LibraryOptions.ModuleBehavior"/> does.</summary>
    public static Pkcs11ModuleBehavior Default { get; } = new();

    private static readonly Version MinimumInterfaceVersion = new(2, 40);

    private readonly Version? _maximumInterfaceVersion;
    private readonly Pbkdf2ParametersLayout _pbkdf2ParametersLayout;

    /// <summary>
    /// The newest PKCS#11 interface the library binds the module through, or <see langword="null"/> (the default) for
    /// the newest the module offers that the library knows (v3.2). See <see cref="Pkcs11Library.InterfaceVersion"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A workaround for a module whose newer function table is broken: the library asks <c>C_GetInterface</c> for
    /// v3.2, v3.1 and v3.0 in turn, skipping any newer than this, and binds the first the module hands back at the
    /// version asked for. Below 3.0 (pass <c>new Version(2, 40)</c>) it does not call <c>C_GetInterface</c>, and binds
    /// the v2.40 table from <c>C_GetFunctionList</c>, as it also does when the module offers no interface at or below
    /// the cap. Pass versions as the headers define them: v3.1 is <c>new Version(3, 1)</c>.
    /// </para>
    /// <para>
    /// What a lower cap takes away: below 3.2, key encapsulation (ML-KEM), authenticated wrapping, signature-first
    /// verification and session validation flags; below 3.0, also the message API (the AEAD wrappers then use only
    /// the single-part <c>C_Encrypt</c>/<c>C_Decrypt</c> path), <c>C_SessionCancel</c> (an operation an exception
    /// abandons is then ended the v2.40 way where there is one), <c>C_LoginUser</c> and
    /// <see cref="Pkcs11Library.GetInterfaces"/>. A call that needs one of them throws
    /// <see cref="Exceptions.Pkcs11NotSupportedException"/> before reaching the module; <see cref="Pkcs11Library.ApiSet"/>
    /// says which groups remain. A cap below 3.0 also sends <c>CK_GCM_PARAMS</c> the v2.40 way, unless
    /// <see cref="GcmSendsIvBits"/> says otherwise.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">The value sets a build or revision number, which <c>CK_VERSION</c> does not have.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The value is below 2.40, the oldest interface the library binds.</exception>
    public Version? MaximumInterfaceVersion
    {
        get => _maximumInterfaceVersion;
        init
        {
            if (value is not null)
            {
                if (value.Build != -1 || value.Revision != -1)
                    throw new ArgumentException(
                        "CK_VERSION has only a major and a minor number; pass new Version(major, minor).", nameof(MaximumInterfaceVersion));
                if (value < MinimumInterfaceVersion)
                    throw new ArgumentOutOfRangeException(nameof(MaximumInterfaceVersion), value,
                        "The oldest interface the library binds is v2.40.");
            }
            _maximumInterfaceVersion = value;
        }
    }

    /// <summary>
    /// Which structure <c>CKM_PKCS5_PBKD2</c> sends the module. Defaults to
    /// <see cref="Pkcs11.Pbkdf2ParametersLayout.Detect"/>, decided slot by slot.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The default sends the corrected <c>CK_PKCS5_PBKD2_PARAMS2</c> that v2.40 Errata 01 and v3.0
    /// specify, except to a module known to read the original <c>CK_PKCS5_PBKD2_PARAMS</c>: one that
    /// implements a Cryptoki version before 2.40, which predates the corrected structure, or NSS softoken
    /// before 3.114. From v2.40 on, neither the Cryptoki version a module reports nor the function list
    /// it was bound through says which one it reads: NSS softoken implements v3.0 from 3.52 yet reads the
    /// original structure until 3.114.
    /// </para>
    /// <para>
    /// Set it only for a module whose documentation or behaviour calls for it. A module given the
    /// structure it does not read crashes the process or derives from the wrong password length; see
    /// <see cref="Pkcs11.Pbkdf2ParametersLayout"/>. Detection recognizes NSS by the manufacturer and
    /// hardware version each of its slots reports in <c>C_GetSlotInfo</c>, which a proxy such as
    /// p11-kit's passes on. An NSS that reports another manufacturer, including one given
    /// <c>manufacturerID=</c> in <see cref="Pkcs11LibraryOptions.ModuleParameters"/>, needs this set explicitly, as
    /// does a proxy reporting a Cryptoki version before 2.40 in front of later modules. The setting applies to
    /// every slot of the module.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">The value is not a defined <see cref="Pkcs11.Pbkdf2ParametersLayout"/>.</exception>
    public Pbkdf2ParametersLayout Pbkdf2ParametersLayout
    {
        get => _pbkdf2ParametersLayout;
        init
        {
            if (!Enum.IsDefined(value))
                throw new ArgumentOutOfRangeException(nameof(Pbkdf2ParametersLayout), value, "Not a defined PBKDF2 parameters layout.");
            _pbkdf2ParametersLayout = value;
        }
    }

    /// <summary>
    /// Whether <c>CK_GCM_PARAMS</c> carries the IV length in <c>ulIvBits</c> (<see langword="true"/>) or 0 there
    /// (<see langword="false"/>), or <see langword="null"/> (the default) to detect it: the IV length in bits when the
    /// module was bound through a v3.x interface (<see cref="Pkcs11Library.InterfaceVersion"/>), 0 when through
    /// <c>C_GetFunctionList</c>.
    /// </summary>
    /// <remarks>
    /// PKCS#11 v2.40 left the field ambiguous: its header has <c>ulIvBits</c>, its text did not, and NSS before 3.52
    /// followed the text with a five-field structure. Such a module reads <c>ulIvBits</c> as <c>pAAD</c>, so anything
    /// but 0 there is dereferenced. v3.0 reconciled the two (PKCS#11 v3.2 §2.5.13, <c>CK_GCM_PARAMS</c>): <c>ulIvBits</c> is the IV length
    /// in bits, which NSS 3.52 and later require. Set it for a module bound through <c>C_GetFunctionList</c> that
    /// implements the six-field structure and requires the field, or for a v3.x module that reads the five-field one.
    /// </remarks>
    public bool? GcmSendsIvBits { get; init; }

    /// <summary>
    /// Whether <c>CK_SALSA20_CHACHA20_POLY1305_PARAMS.ulNonceLen</c> is given in bits (<see langword="true"/>) or in
    /// bytes (<see langword="false"/>), or <see langword="null"/> (the default) to learn it.
    /// </summary>
    /// <remarks>
    /// The PKCS#11 v3.2 text says bits, and SoftHSM reads it so; NSS, Kryoptic and FreeHSM read bytes, as the field's
    /// name suggests. PKCS#11 offers no way to ask, so by default the first single-part ChaCha20-Poly1305 encryption
    /// or decryption sends bytes and, on a <c>CKR_MECHANISM_PARAM_INVALID</c> from <c>C_EncryptInit</c> or
    /// <c>C_DecryptInit</c>, which has used nothing yet, the same nonce in bits. Set it to skip that first failed
    /// Init, which shows in an HSM's audit log. A module given the other unit refuses the nonce, or reads only part
    /// of it.
    /// </remarks>
    public bool? ChaCha20Poly1305NonceLengthInBits { get; init; }

    /// <summary>
    /// Whether the template of the secret key <c>C_DecapsulateKey</c> creates for ML-KEM gives its
    /// <c>CKA_VALUE_LEN</c> (<see langword="true"/>) or leaves it to the module (<see langword="false"/>), or
    /// <see langword="null"/> (the default) to learn it.
    /// </summary>
    /// <remarks>
    /// Modules disagree on the decapsulated key: SoftHSM treats it as unwrapped and refuses <c>CKA_VALUE_LEN</c> as
    /// read-only (<c>CKR_ATTRIBUTE_READ_ONLY</c>), opencryptoki requires it. By default the
    /// first decapsulation gives the length and, on <c>CKR_ATTRIBUTE_READ_ONLY</c>, decapsulates again without it.
    /// </remarks>
    public bool? MlKemDecapsulateTemplateIncludesValueLen { get; init; }

    /// <summary>
    /// Whether a single-part <c>C_Decrypt</c> needs an output buffer as long as its input even when the result is
    /// shorter (<see langword="true"/>), whether it never does (<see langword="false"/>), or <see langword="null"/>
    /// (the default) to learn it slot by slot and mechanism by mechanism.
    /// </summary>
    /// <remarks>
    /// SoftHSM's AEAD decryption answers <c>CKR_BUFFER_TOO_SMALL</c> for a buffer that would hold the plaintext but not
    /// the ciphertext and tag. The library recovers either way (PKCS#11 v3.2 §5.2: it asks again with a buffer of the
    /// length reported); once a slot and mechanism have shown it, a shorter destination goes straight to a scratch
    /// buffer, saving a call. <see langword="true"/> does that for every slot and mechanism from the first call, and
    /// <see langword="false"/> never does it ahead of the module's answer. Neither changes a result.
    /// </remarks>
    public bool? DecryptWantsInputSizedOutput { get; init; }
}
