using System.Text;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>
/// Settings for <see cref="Pkcs11Library.Load(string, Pkcs11LibraryOptions?)"/> and
/// <see cref="Pkcs11Library.LoadStaticallyLinked(Pkcs11LibraryOptions?)"/>: logging, anything
/// module-specific the PKCS#11 module needs to initialize, and how to talk to a module that departs
/// from the standard.
/// </summary>
/// <remarks>
/// <para>
/// Every setting defaults to the spec-standard behaviour, so an instance with nothing set initializes
/// a module exactly as passing no options does.
/// </para>
/// <para>
/// How this maps onto <c>CK_C_INITIALIZE_ARGS</c>:
/// </para>
/// <list type="bullet">
/// <item><description>
/// No arguments at all (<c>pInitArgs = NULL_PTR</c>): <see cref="UseOsLocking"/> off with nothing
/// else set.
/// </description></item>
/// <item><description><c>pReserved</c>: <see cref="ModuleParameters"/>.</description></item>
/// <item><description><c>CKF_LIBRARY_CANT_CREATE_OS_THREADS</c>: <see cref="CantCreateOsThreads"/>.</description></item>
/// <item><description><c>CKF_OS_LOCKING_OK</c>: <see cref="UseOsLocking"/>.</description></item>
/// <item><description>
/// <c>CreateMutex</c>, <c>DestroyMutex</c>, <c>LockMutex</c>, <c>UnlockMutex</c>: deliberately
/// unsupported, always <c>NULL_PTR</c>. Those callbacks would be managed code the module calls back
/// into, from its own threads, for the life of the module; OS locking or the library's own
/// serialization gives the same guarantee without that.
/// </description></item>
/// </list>
/// </remarks>
public sealed class Pkcs11LibraryOptions
{
    private readonly string? _moduleParameters;
    private readonly Pbkdf2ParametersLayout _pbkdf2ParametersLayout;

    /// <summary>
    /// Logger factory for the library and every <see cref="Pkcs11Slot"/>, session and login it
    /// produces, or <see langword="null"/> (the default) for no logging.
    /// </summary>
    /// <remarks>
    /// The library asks the factory for one logger, once, when it is constructed, in the category
    /// <c>KerckhoffsLabs.Security.Cryptography.Pkcs11</c>; everything it produces logs there. A factory
    /// that throws makes the library's constructor throw, before the module is loaded.
    /// </remarks>
    public ILoggerFactory? LoggerFactory { get; init; }

    /// <summary>
    /// The crypto policy of every session of the library, or <see langword="null"/> (the default) for
    /// <see cref="CryptoPolicy.Recommended"/>. See <see cref="Pkcs11Library.Policy"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is the only place a session's policy is chosen. A policy that allows overrides
    /// (<see cref="ICryptoPolicy.AllowsOverride"/>, as <see cref="CryptoPolicy.Recommended"/> does) lets a session
    /// take a scoped <see cref="Pkcs11Session.UsePolicy"/> lease, for one legacy operation, say.
    /// </para>
    /// <para>
    /// A policy that does not (<see cref="CryptoPolicy.NistApproved"/>, or one built with
    /// <c>AllowsOverride(false)</c>) holds for every session of the library: every lease is refused. Set it here,
    /// from configuration, to hold an application to a policy whatever its code does.
    /// </para>
    /// <para>
    /// A policy that judges key strength but whose <see cref="ICryptoPolicy.InspectsKeys"/> is <see langword="false"/>
    /// is refused at load: sessions would never ask it about a key, so its key-size rules would not run. The usual
    /// cause is a wrapper around <see cref="CryptoPolicy.Cnsa20"/> that does not forward it; derive wrappers from
    /// <see cref="DelegatingCryptoPolicy"/>, which does.
    /// </para>
    /// </remarks>
    public ICryptoPolicy? Policy { get; init; }

    /// <summary>
    /// Whether <c>C_Initialize</c> asks the module to use OS locking (<c>CKF_OS_LOCKING_OK</c>), so it
    /// can be called from several threads at once. Defaults to <see langword="true"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// On, the library asks for OS locking first, and if the module refuses with <c>CKR_CANT_LOCK</c>,
    /// initializes it again without. Off, it initializes without from the start: with
    /// <c>pInitArgs = NULL_PTR</c> when nothing else is set, which the standard requires every module
    /// to accept, and otherwise with arguments that carry the other settings but neither
    /// <c>CKF_OS_LOCKING_OK</c> nor mutex callbacks.
    /// </para>
    /// <para>
    /// Without OS locking, the library serializes every call into the module (see
    /// <see cref="Pkcs11Library.SupportsConcurrentAccess"/>). Turn it off for a module that rejects
    /// <c>CKF_OS_LOCKING_OK</c> with something other than <c>CKR_CANT_LOCK</c>, which would otherwise
    /// fail to load, or one that misbehaves under it.
    /// </para>
    /// </remarks>
    public bool UseOsLocking { get; init; } = true;

    /// <summary>
    /// Sets <c>CKF_LIBRARY_CANT_CREATE_OS_THREADS</c> in <c>C_Initialize</c>: declares that the module
    /// must not create threads of its own, for a host where that is not allowed. Defaults to
    /// <see langword="false"/>.
    /// </summary>
    /// <remarks>
    /// A module that cannot work without its own threads refuses to initialize, with
    /// <c>CKR_NEED_TO_CREATE_THREADS</c>.
    /// </remarks>
    public bool CantCreateOsThreads { get; init; }

    /// <summary>
    /// A module-specific configuration string passed to <c>C_Initialize</c> in the
    /// <c>pReserved</c> field of <c>CK_C_INITIALIZE_ARGS</c>, or <see langword="null"/> (the
    /// default) to leave that field <c>NULL_PTR</c> as the standard requires.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The PKCS#11 standard reserves <c>pReserved</c> and requires it to be <c>NULL_PTR</c>; some
    /// modules nevertheless read their configuration from it, and refuse to initialize without it.
    /// Mozilla NSS softoken before 3.52 is one: it returns <c>CKR_ARGUMENTS_BAD</c> unless given its
    /// parameter string, e.g.
    /// <c>configdir='' certPrefix='' keyPrefix='' secmod='' flags=readOnly,noCertDB,noModDB,forceOpen</c>.
    /// Set this only for a module whose documentation asks for it: a module that follows the
    /// standard may reject a non-null <c>pReserved</c> with <c>CKR_ARGUMENTS_BAD</c>.
    /// </para>
    /// <para>
    /// <c>pReserved</c> is a <c>CK_VOID_PTR</c>, so what it points to is the vendor's to define; this
    /// setting covers the modules that read a C string there, as NSS does. One that expects a pointer
    /// to a structure or a binary block cannot be configured through it.
    /// </para>
    /// <para>
    /// The string is passed as NUL-terminated UTF-8, and only for the duration of the
    /// <c>C_Initialize</c> call; the unmanaged copy is zeroed when the call returns, since some
    /// modules accept credentials here. It is never logged.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// The value contains a NUL character, which would silently truncate it, or is not valid UTF-16 (a
    /// lone surrogate), so cannot be encoded as UTF-8 without altering it.
    /// </exception>
    public string? ModuleParameters
    {
        get => _moduleParameters;
        init
        {
            if (value is not null)
            {
                if (value.Contains('\0', StringComparison.Ordinal))
                    throw new ArgumentException("Module parameters cannot contain a NUL character.", nameof(ModuleParameters));
                try
                {
                    _ = StrictUtf8.GetByteCount(value);
                }
                catch (EncoderFallbackException ex)
                {
                    throw new ArgumentException("Module parameters are not valid UTF-16 and cannot be encoded as UTF-8.", nameof(ModuleParameters), ex);
                }
            }
            _moduleParameters = value;
        }
    }

    /// <summary>
    /// Which structure <c>CKM_PKCS5_PBKD2</c> sends the module. Defaults to
    /// <see cref="Pkcs11.Pbkdf2ParametersLayout.Detect"/>.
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
    /// <c>manufacturerID=</c> in <see cref="ModuleParameters"/>, needs this set explicitly, as does a
    /// proxy reporting a Cryptoki version before 2.40 in front of later modules. The setting applies to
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
    /// The curves every session of the library knows the name, field size and order size of, or
    /// <see langword="null"/> (the default) for <see cref="Pkcs11CurveCatalog.Default"/>.
    /// </summary>
    /// <remarks>
    /// The curve of a token EC key is read off the token as a bare OID and resolved through this
    /// catalog. Its field size sets the coordinate length a peer's ECDH public key must have, the length
    /// of a raw ECDH secret, and the <see cref="System.Security.Cryptography.AsymmetricAlgorithm.KeySize"/>
    /// of <see cref="Algorithms.ECDsaPkcs11"/> and <see cref="Algorithms.ECDiffieHellmanPkcs11"/>; its order
    /// size, the length of r and s that a DER ECDSA signature is converted to for the token. Set it
    /// to a catalog extended with <see cref="Pkcs11CurveCatalog.With(Pkcs11CurveInfo)"/> when the token
    /// holds keys on curves outside the built-in set; it does not make the session's policy permit them.
    /// </remarks>
    public Pkcs11CurveCatalog? CurveCatalog { get; init; }

    /// <summary>
    /// How long a PIN the token refused is kept from being sent again, or <see langword="null"/> (the default) for until
    /// it is forgotten otherwise (see <see cref="Pkcs11Slot.ForgetRefusedPins"/>).
    /// </summary>
    /// <remarks>
    /// <para>
    /// A refused PIN is not sent to the token again, since every wrong PIN costs one of the PIN's retries. The library
    /// sees the PIN change only when it is made through it: a new PIN put in the secret store and tried before the token
    /// was changed stays refused after the change, until <see cref="Pkcs11Slot.ForgetRefusedPins"/> or the process ends
    /// (or until more refusals than the slot keeps push it out: see <see cref="Pkcs11Slot.ForgetRefusedPins"/>).
    /// </para>
    /// <para>
    /// Set a lifetime to have such a PIN tried again once it has passed. The cost: a PIN that is still wrong is then sent
    /// once per lifetime, and each send takes one of its retries, so a stale PIN locks the token after as many lifetimes
    /// as it has retries (unless a right PIN is entered in between). Leave it unset unless an outage until restart is
    /// worse than that. Applied by each <see cref="Pkcs11Library"/> to the PINs it sends; refusals are shared by every
    /// load of the module.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">The value is zero or negative.</exception>
    public TimeSpan? RefusedPinLifetime
    {
        get => _refusedPinLifetime;
        init
        {
            if (value is { } lifetime && lifetime <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(RefusedPinLifetime), value, "Must be positive, or null for no lifetime.");
            _refusedPinLifetime = value;
        }
    }

    private readonly TimeSpan? _refusedPinLifetime;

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
    /// says which groups remain. The cap applies to this <see cref="Pkcs11Library"/> only: another load of the same
    /// module binds as its own options say, and shares the module's sessions and logins all the same.
    /// </para>
    /// <para>
    /// This is a module-behaviour setting, as <see cref="Pbkdf2ParametersLayout"/> is.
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

    // Module-behaviour settings (this one, Pbkdf2ParametersLayout) are expected to move together into a record of
    // their own; until then they live here.
    private readonly Version? _maximumInterfaceVersion;

    private static readonly Version MinimumInterfaceVersion = new(2, 40);

    // Strict UTF-8: a lone surrogate is refused rather than silently replaced with U+FFFD, which would
    // hand the module a configuration string different from the one the caller wrote.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
}
