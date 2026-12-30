using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.ModuleBehavior;

/// <summary>
/// <see cref="Pkcs11ModuleBehavior"/> as an option: its validation, its two shorthands on
/// <see cref="Pkcs11LibraryOptions"/>, and how a loaded <see cref="Pkcs11Library"/> applies, reports and warns of it.
/// </summary>
public sealed class ModuleBehaviorOptionsTests
{
    [Fact]
    public void Default_SetsNothing()
    {
        Pkcs11ModuleBehavior behavior = Pkcs11ModuleBehavior.Default;

        Assert.Null(behavior.MaximumInterfaceVersion);
        Assert.Equal(Pbkdf2ParametersLayout.Detect, behavior.Pbkdf2ParametersLayout);
        Assert.Null(behavior.GcmSendsIvBits);
        Assert.Null(behavior.ChaCha20Poly1305NonceLengthInBits);
        Assert.Null(behavior.MlKemDecapsulateTemplateIncludesValueLen);
        Assert.Null(behavior.DecryptWantsInputSizedOutput);
        Assert.Equal(new Pkcs11ModuleBehavior(), behavior);
        Assert.Same(Pkcs11ModuleBehavior.Default, new Pkcs11LibraryOptions().ModuleBehavior);
    }

    [Theory]
    [InlineData("2.39")]
    [InlineData("1.0")]
    public void MaximumInterfaceVersion_BelowV240_IsRefused(string version)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new Pkcs11ModuleBehavior { MaximumInterfaceVersion = Version.Parse(version) });
        Assert.Equal(nameof(Pkcs11ModuleBehavior.MaximumInterfaceVersion), ex.ParamName);
    }

    [Fact]
    public void MaximumInterfaceVersion_WithABuildNumber_IsRefused()
        => Assert.Throws<ArgumentException>(() => new Pkcs11ModuleBehavior { MaximumInterfaceVersion = new Version(3, 0, 0) });

    [Fact]
    public void Pbkdf2ParametersLayout_Undefined_IsRefused()
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new Pkcs11ModuleBehavior { Pbkdf2ParametersLayout = (Pbkdf2ParametersLayout)42 });
        Assert.Equal(nameof(Pkcs11ModuleBehavior.Pbkdf2ParametersLayout), ex.ParamName);
    }

    // `with` validates too: it runs the same init accessors.
    [Fact]
    public void With_Validates()
        => Assert.Throws<ArgumentOutOfRangeException>(() => Pkcs11ModuleBehavior.Default with { MaximumInterfaceVersion = new Version(2, 11) });

    [Fact]
    public void ModuleBehavior_Null_IsRefused()
        => Assert.Throws<ArgumentNullException>(() => new Pkcs11LibraryOptions { ModuleBehavior = null! });

    // The shorthands write into ModuleBehavior, in either order of an initializer.
    [Fact]
    public void Shorthands_LandInModuleBehavior_WhicheverComesFirst()
    {
        var shorthandsFirst = new Pkcs11LibraryOptions
        {
            Pbkdf2ParametersLayout = Pbkdf2ParametersLayout.PasswordLengthByReference,
            MaximumInterfaceVersion = new Version(3, 0),
            ModuleBehavior = new() { GcmSendsIvBits = true },
        };
        var recordFirst = new Pkcs11LibraryOptions
        {
            ModuleBehavior = new() { GcmSendsIvBits = true },
            Pbkdf2ParametersLayout = Pbkdf2ParametersLayout.PasswordLengthByReference,
            MaximumInterfaceVersion = new Version(3, 0),
        };

        var expected = new Pkcs11ModuleBehavior
        {
            Pbkdf2ParametersLayout = Pbkdf2ParametersLayout.PasswordLengthByReference,
            MaximumInterfaceVersion = new Version(3, 0),
            GcmSendsIvBits = true,
        };
        Assert.Equal(expected, shorthandsFirst.ModuleBehavior);
        Assert.Equal(expected, recordFirst.ModuleBehavior);
        Assert.Equal(Pbkdf2ParametersLayout.PasswordLengthByReference, recordFirst.Pbkdf2ParametersLayout);
        Assert.Equal(new Version(3, 0), recordFirst.MaximumInterfaceVersion);
    }

    // Both forms of one fact may be set only to the same value.
    [Fact]
    public void Shorthands_ThatAgree_AreAccepted()
    {
        var options = new Pkcs11LibraryOptions
        {
            ModuleBehavior = new() { MaximumInterfaceVersion = new Version(3, 1) },
            MaximumInterfaceVersion = new Version(3, 1),
        };
        Assert.Equal(new Version(3, 1), options.ModuleBehavior.MaximumInterfaceVersion);
    }

    [Fact]
    public void Shorthands_ThatDisagree_AreRefused()
    {
        var layout = Assert.Throws<ArgumentException>(() => new Pkcs11LibraryOptions
        {
            Pbkdf2ParametersLayout = Pbkdf2ParametersLayout.PasswordLengthByValue,
            ModuleBehavior = new() { Pbkdf2ParametersLayout = Pbkdf2ParametersLayout.PasswordLengthByReference },
        });
        Assert.Equal(nameof(Pkcs11LibraryOptions.Pbkdf2ParametersLayout), layout.ParamName);

        var cap = Assert.Throws<ArgumentException>(() => new Pkcs11LibraryOptions
        {
            ModuleBehavior = new() { MaximumInterfaceVersion = new Version(3, 0) },
            MaximumInterfaceVersion = new Version(2, 40),
        });
        Assert.Equal(nameof(Pkcs11LibraryOptions.MaximumInterfaceVersion), cap.ParamName);
    }

    // The cap set through the record binds exactly as the shorthand does.
    [Fact]
    public void MaximumInterfaceVersion_ThroughTheRecord_CapsTheNegotiation()
    {
        using var module = new PlainModule();
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions { ModuleBehavior = new() { MaximumInterfaceVersion = new Version(2, 40) } });

        Assert.Equal(new Version(2, 40), library.InterfaceVersion);
        Assert.Equal(new Pkcs11ModuleFact<bool>(false, Pkcs11ModuleBehaviorSource.Detected), library.EffectiveModuleBehavior.GcmSendsIvBits);
    }

    // What a session sends in ulIvBits: detected from the interface bound, or as set.
    [Theory]
    [InlineData(null, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public void GcmSendsIvBits_ReachesTheSession(bool? configured, bool expected)
    {
        using var module = new PlainModule();
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions { ModuleBehavior = new() { GcmSendsIvBits = configured } });
        using Pkcs11SessionCore session = new Pkcs11Slot(library, 0, (ILoggerFactory?)null).OpenSessionCore(policy: CryptoPolicy.AllowInsecure);

        Assert.True(library.LowLevelLibrary!.IsBoundThroughV3Interface);
        Assert.Equal(expected, session.SendsGcmIvBits);
    }

    [Fact]
    public void GcmSendsIvBits_Set_OnAV240Binding_IsSent()
    {
        using var module = new PlainModule();
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions
        {
            ModuleBehavior = new() { MaximumInterfaceVersion = new Version(2, 40), GcmSendsIvBits = true },
        });
        using Pkcs11SessionCore session = new Pkcs11Slot(library, 0, (ILoggerFactory?)null).OpenSessionCore(policy: CryptoPolicy.AllowInsecure);

        Assert.False(library.LowLevelLibrary!.IsBoundThroughV3Interface);
        Assert.True(session.SendsGcmIvBits);
        Assert.Equal(Pkcs11ModuleBehaviorSource.Explicit, library.EffectiveModuleBehavior.GcmSendsIvBits.Source);
    }

    // The library hands each session it opens the state it reports, and a load warns of a risky explicit fact through its
    // logger, before the module is initialized.
    [Fact]
    public void Load_SharesTheStateWithTheBinding_AndWarnsOfARiskyOverride()
    {
        var logger = new CapturingLogger();
        using var module = new PlainModule();
        var behavior = new Pkcs11ModuleBehavior { ChaCha20Poly1305NonceLengthInBits = true };
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions
        {
            ModuleBehavior = behavior,
            LoggerFactory = new CapturingLoggerFactory(logger),
        });

        using (Pkcs11SessionCore session = new Pkcs11Slot(library, 0, (ILoggerFactory?)null).OpenSessionCore(policy: CryptoPolicy.AllowInsecure))
            Assert.Same(library.Behavior, session.Behavior);
        Assert.Equal(behavior, library.EffectiveModuleBehavior.Configured);
        CapturingLogger.Entry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.StartsWith("Module behaviour ChaCha20Poly1305NonceLengthInBits is set explicitly to true", warning.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void EffectiveModuleBehavior_AfterDispose_Throws()
    {
        using var module = new PlainModule();
        Pkcs11Library library = module.Load();
        library.Dispose();

        Assert.Throws<ObjectDisposedException>(() => library.EffectiveModuleBehavior);
    }

    // A v3.0 module (it implements C_SessionCancel, so it exports C_GetInterface) that opens sessions and answers
    // nothing else.
    private sealed class PlainModule() : SessionTestModule(interfaceMinor: 0)
    {
        protected override CKR C_SessionCancel(NativeCULong session, NativeCULong flags) => CKR.CKR_OK;

        protected override CKR C_OpenSession(NativeCULong slotId, NativeCULong flags, IntPtr application, IntPtr notify, ref NativeCULong session)
        {
            session = NewSessionHandle();
            return CKR.CKR_OK;
        }
    }
}
