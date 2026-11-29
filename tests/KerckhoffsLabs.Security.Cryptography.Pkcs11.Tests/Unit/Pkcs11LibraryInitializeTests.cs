using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// Hermetic coverage for Pkcs11Library's private Initialize() fallback and its failure path. The plain
/// CKR_OK path and the immediate CKR_CRYPTOKI_ALREADY_INITIALIZED short-circuit are already exercised by
/// every other test that constructs a Pkcs11Library; this covers the CKF_OS_LOCKING_OK-refused retry (and
/// its own ALREADY_INITIALIZED variant) plus what happens when C_Initialize never succeeds.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class Pkcs11LibraryInitializeTests
{
    private sealed class InitializeModule : FakeModule
    {
        public int InitializeCalls { get; private set; }
        public int FinalizeCalls { get; private set; }
        public bool? LastCallUsedOsLocking { get; private set; }
        public Func<int, CKR> RvForCall = _ => CKR.CKR_OK;

        protected override CKR C_Initialize(IntPtr pInitArgs)
        {
            InitializeCalls++;
            LastCallUsedOsLocking = pInitArgs != IntPtr.Zero;
            return RvForCall(InitializeCalls);
        }

        protected override CKR C_Finalize(IntPtr pReserved)
        {
            FinalizeCalls++;
            return CKR.CKR_OK;
        }
    }

    [Fact]
    public void CantLock_RetriesWithoutOsLocking_AndSucceeds()
    {
        using var fake = new InitializeModule { RvForCall = call => call == 1 ? CKR.CKR_CANT_LOCK : CKR.CKR_OK };
        var library = fake.Load();

        Assert.Equal(2, fake.InitializeCalls);
        Assert.False(fake.LastCallUsedOsLocking); // retry passes null args, not CKF_OS_LOCKING_OK

        library.Dispose();
        Assert.Equal(1, fake.FinalizeCalls); // this instance drove C_Initialize to CKR_OK: it owns finalize
    }

    [Fact]
    public void CantLock_RetryReportsAlreadyInitialized_DisposeSkipsFinalize()
    {
        using var fake = new InitializeModule
        {
            RvForCall = call => call == 1 ? CKR.CKR_CANT_LOCK : CKR.CKR_CRYPTOKI_ALREADY_INITIALIZED,
        };
        var library = fake.Load();

        Assert.Equal(2, fake.InitializeCalls);

        library.Dispose();
        Assert.Equal(0, fake.FinalizeCalls); // another owner initialized; must not tear down their state
    }

    [Fact]
    public void InitializeNeverSucceeds_LoadRethrows_AndNeverFinalizes()
    {
        using var fake = new InitializeModule { RvForCall = _ => CKR.CKR_GENERAL_ERROR };

        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => fake.Load());

        Assert.Equal(CKR.CKR_GENERAL_ERROR, ex.ReturnValue);
        Assert.Equal(1, fake.InitializeCalls);
        Assert.Equal(0, fake.FinalizeCalls); // C_Initialize never succeeded, so there is nothing to tear down
    }

    // A module initialized by something other than this library has a threading mode no load can know,
    // so every call into it is serialized: that is worth one warning, with its cause.
    [Fact]
    public void AlreadyInitializedElsewhere_WarnsOnce_ThatCallsAreSerialized()
    {
        using var fake = new InitializeModule { RvForCall = _ => CKR.CKR_CRYPTOKI_ALREADY_INITIALIZED };
        var log = new CapturingLogger();

        using var library = Load(fake, log);

        Assert.False(library.SupportsConcurrentAccess);
        CapturingLogger.Entry warning = Assert.Single(Warnings(log));
        Assert.Equal(nameof(Log.InitializedElsewhere), warning.EventId.Name);
    }

    // CANT_LOCK, then ALREADY_INITIALIZED on the retry: something else initialized the module in between.
    [Fact]
    public void CantLock_RetryReportsAlreadyInitialized_WarnsOfBothCauses()
    {
        using var fake = new InitializeModule
        {
            RvForCall = call => call == 1 ? CKR.CKR_CANT_LOCK : CKR.CKR_CRYPTOKI_ALREADY_INITIALIZED,
        };
        var log = new CapturingLogger();

        using var library = Load(fake, log);

        Assert.Equal([nameof(Log.OsLockingRefused), nameof(Log.InitializedElsewhere)], Warnings(log).Select(e => e.EventId.Name));
    }

    [Fact]
    public void CantLock_RetrySucceeds_WarnsOnlyThatOsLockingWasRefused()
    {
        using var fake = new InitializeModule { RvForCall = call => call == 1 ? CKR.CKR_CANT_LOCK : CKR.CKR_OK };
        var log = new CapturingLogger();

        using var library = Load(fake, log);

        CapturingLogger.Entry warning = Assert.Single(Warnings(log));
        Assert.Equal(nameof(Log.OsLockingRefused), warning.EventId.Name);
    }

    // A second load of a module this library initialized inherits the first one's mode: nothing to warn of.
    [Fact]
    public void SecondLoad_AfterThisLibraryInitializedTheModule_DoesNotWarn()
    {
        using var fake = new SharedStateModule();
        using var first = fake.Load();
        var log = new CapturingLogger();

        using var second = Load(fake, log);

        Assert.True(second.SupportsConcurrentAccess);
        Assert.Empty(Warnings(log));
    }

    // Nor after the first load fell back to no OS locking: the calls are serialized, but OsLockingRefused
    // said so with the right cause, and the module was not initialized by another component.
    [Fact]
    public void SecondLoad_AfterTheFirstFellBackFromCantLock_DoesNotWarn()
    {
        using var fake = new SharedStateModule { CannotLock = true };
        using var first = fake.Load();
        var log = new CapturingLogger();

        using var second = Load(fake, log);

        Assert.False(second.SupportsConcurrentAccess);
        Assert.Empty(Warnings(log));
    }

    private static Pkcs11Library Load(FakeModule fake, CapturingLogger log)
        => fake.Load(new Pkcs11LibraryOptions { LoggerFactory = new CapturingLoggerFactory(log) });

    private static IEnumerable<CapturingLogger.Entry> Warnings(CapturingLogger log)
        => log.Entries.Where(e => e.Level >= LogLevel.Warning);

    /// <summary>
    /// One Cryptoki state for every load: <c>CKR_CRYPTOKI_ALREADY_INITIALIZED</c> once initialized, and with
    /// <see cref="CannotLock"/>, <c>CKR_CANT_LOCK</c> for a <c>C_Initialize</c> that passes arguments.
    /// </summary>
    private sealed class SharedStateModule : FakeModule
    {
        private bool _initialized;

        public bool CannotLock { get; init; }

        protected override CKR C_Initialize(IntPtr pInitArgs)
        {
            if (_initialized)
                return CKR.CKR_CRYPTOKI_ALREADY_INITIALIZED;
            if (CannotLock && pInitArgs != IntPtr.Zero)
                return CKR.CKR_CANT_LOCK;
            _initialized = true;
            return CKR.CKR_OK;
        }

        protected override CKR C_Finalize(IntPtr pReserved)
        {
            _initialized = false;
            return CKR.CKR_OK;
        }
    }
}
