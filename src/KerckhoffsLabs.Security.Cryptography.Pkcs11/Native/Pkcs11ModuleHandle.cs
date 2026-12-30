using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

/// <summary>
/// Owns a loaded PKCS#11 module: its function table, its <c>C_Finalize</c>, and the OS module handle.
/// Every call into the module holds a use of this handle for its duration (see
/// <see cref="ModuleCall"/>), and every open session holds one for its lifetime, so the teardown —
/// <c>C_Finalize</c>, then <see cref="NativeLibrary.Free(IntPtr)"/> — never runs under a call or a
/// session that still needs the module.
/// </summary>
/// <remarks>
/// <para>
/// Finalizing and unmapping are separate steps. <c>C_Finalize</c> runs once it has been asked for, the
/// handle is disposed, and no use that holds it off remains. A blocking <c>C_WaitForSlotEvent</c> is the
/// one call that does not hold it off: PKCS#11 (v3.2 §5.4) has <c>C_Finalize</c> wake such a wait,
/// which then returns <c>CKR_CRYPTOKI_NOT_INITIALIZED</c>, and it is the only way to end the wait without
/// an event. The wait still holds a reference, so the module is unmapped only after the woken call
/// has left it.
/// </para>
/// <para>
/// Cryptoki state belongs to the module, not to one load of it: a second load of the same module sees
/// <c>CKR_CRYPTOKI_ALREADY_INITIALIZED</c> and shares the first's state. So a requested
/// <c>C_Finalize</c> runs only when no other load of the same module still needs it; otherwise it is
/// handed to the last one, which runs it once it no longer does. A load stops needing the module when
/// it is disposed and nothing holds off its <c>C_Finalize</c>, even while a blocking wait keeps it
/// mapped: that wait is what the <c>C_Finalize</c> must wake. Loads are matched on the OS module handle
/// (the main program for a statically linked module), never on the path.
/// </para>
/// <para>
/// <c>C_Finalize</c> runs on whichever thread releases the last use that held it off: the one disposing
/// the library, a call finishing on another thread, or a session being disposed — rarely, the finalizer
/// thread. A release never calls back into the caller's code, a logger included: what happened to
/// <c>C_Finalize</c> is recorded (<see cref="FinalizeStatus"/>) for <c>Pkcs11Library.Dispose</c> to log
/// on its own thread.
/// </para>
/// <para>
/// <see cref="SafeHandle"/> is a <c>CriticalFinalizerObject</c>, so release also runs when the owner is
/// abandoned. An abandoned module that this handle initialized is not unmapped: nothing asked for its
/// <c>C_Finalize</c>, and unmapping an initialized module can pull code out from under threads it
/// started. That is a deliberate leak of the mapping, for a caller who never disposed the library.
/// </para>
/// <para>
/// Release never throws.
/// </para>
/// </remarks>
internal sealed class Pkcs11ModuleHandle : SafeHandle
{
    // Stands in for the OS handle when there is none to free (a statically linked or test module), so
    // the handle is valid and its release, which runs C_Finalize, still happens.
    private static readonly IntPtr NotLoaded = -1;

    // Every statically linked binding is the same module: the one linked into the main program.
    internal static readonly object StaticallyLinked = new();

    private static readonly Lock s_loadsLock = new();
    private static readonly Dictionary<object, Loads> s_loads = [];

    // State the layers above keep per module for the life of the process, across its C_Finalize and its unloading
    // (see Durable<T>), keyed by the module's durable key: its path for a module loaded from a file (interned, so the
    // key lives as long as the process), else its identity, whose life the entry then shares.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<object, ConcurrentDictionary<Type, object>> s_durable = [];

    private readonly object _durableKey;
    private readonly bool _freeOnRelease;
    private readonly object _identity;
    private Loads? _loads;
    private SlotEventDispatcher? _slotEvents;
    private volatile bool _initialized;
    private volatile bool _finalizeOnRelease;

    private readonly Lock _sessionsLock = new();

    // Weak, so a session the caller disposed (or abandoned) is not kept alive by the tracker. Keyed by a tracking
    // id the handle keeps, so tracking and untracking one is O(1) under the lock rather than a sweep of every entry:
    // an abandoned session's entry goes when its finalizer releases it and untracks it, as a disposed one's does.
    private readonly Dictionary<long, WeakReference<Pkcs11SessionHandle>> _sessions = [];
    private long _nextTrackingId;

    // Uses that hold off C_Finalize: calls in flight (bar a blocking wait) and open sessions.
    private int _finalizeHolds;

    // Set once this load has stopped needing the module, and so decided C_Finalize: run it, hand it to
    // another load, or (when nothing asked for it) let it go. Never decided twice.
    private int _finalizeDecided;

    // Set when C_Finalize ran through this handle, possibly for another load: it may then be unmapped.
    private bool _ranFinalize;

    // Set by Dispose, before it releases. SafeHandle marks itself closed only when the last reference
    // goes, so while a call is in flight IsClosed stays false and DangerousAddRef keeps succeeding: this
    // is what turns new uses away, and what tells TryFinalize the handle was disposed.
    private int _disposed;

    /// <summary>The live loads of one module, and whether one of them owes it a <c>C_Finalize</c>.</summary>
    private sealed class Loads
    {
        // Loads still mapped: the entry goes when this reaches zero.
        public int Live;

        // Loads that still need the module: not yet past their C_Finalize decision. A load disposed while
        // a blocking wait keeps it mapped is Live but no longer Needing.
        public int Needing;

        public bool FinalizeOwed;

        // The module's slot-event stream, for every load of it, until the module is finalized: a load
        // that comes after that joins a fresh one (see ResetAfterFinalize), so the end of the old stream,
        // whose wait C_Finalize woke, never reaches it.
        public SlotEventDispatcher SlotEvents = new();

        // State the layers above keep per module rather than per load, keyed by its type (see Shared<T>):
        // the token login records, since a login belongs to the module's Cryptoki state and every load of
        // it shares that. Recreated with the slot events (see ResetAfterFinalize): C_Finalize ends every
        // session and login, so a load that comes after it starts from none.
        public ConcurrentDictionary<Type, object> Shared = new();

        // How the module was initialized, for every load of it: a ConcurrencyMode, written by the load
        // whose C_Initialize succeeded. Not under s_loadsLock: it is set from inside a call.
        public int Mode;

        // Serializes every call into a module that may not be called concurrently (see EnterCall).
        public readonly Lock CallLock = new();
    }

    private Pkcs11ModuleHandle(IntPtr moduleHandle, bool freeOnRelease, object identity, object? durableKey = null)
        : base(IntPtr.Zero, ownsHandle: true)
    {
        SetHandle(moduleHandle);
        _freeOnRelease = freeOnRelease;
        _identity = identity;
        _durableKey = durableKey ?? identity;
    }

    private CryptokiTable _table;

    /// <summary>The module's function table. Only call through it while holding a use of this handle.</summary>
    internal ref readonly CryptokiTable Table => ref _table;

    /// <summary>
    /// Builds a module's function table, and says which interface version it was bound as (2.40 for
    /// <c>C_GetFunctionList</c>'s).
    /// </summary>
    internal delegate CryptokiTable TableBinder(out Version interfaceVersion);

    /// <summary>The version of the interface <see cref="Table"/> was bound through (2.40, 3.0, 3.1 or 3.2).</summary>
    internal Version InterfaceVersion { get; private set; } = LowLevelPkcs11Library.FunctionListVersion;

    /// <summary>The v3.x function groups present in <see cref="Table"/>, read once when it was bound.</summary>
    internal Pkcs11ApiSet ApiSet { get; private set; }

    private FinalizeOutcome _finalizeOutcome;
    private CKR _finalizeReturnValue;

    /// <summary>
    /// What has happened to a requested <c>C_Finalize</c> so far, and its return value once it has run
    /// through this handle.
    /// </summary>
    internal (FinalizeOutcome Outcome, CKR ReturnValue) FinalizeStatus
    {
        get
        {
            lock (s_loadsLock)
            {
                if (_finalizeOnRelease && Volatile.Read(ref _finalizeDecided) == 0)
                    return (FinalizeOutcome.Deferred, default);
                return (_finalizeOutcome, _finalizeReturnValue);
            }
        }
    }

    /// <summary>Loads the module at <paramref name="libraryPath"/> and binds its function table.</summary>
    /// <param name="libraryPath">Path of the module; see <see cref="ModulePath"/>.</param>
    /// <param name="maximumInterfaceVersion">The newest interface to bind, or <see langword="null"/> for the newest the module offers.</param>
    internal static Pkcs11ModuleHandle Load(string libraryPath, Version? maximumInterfaceVersion = null)
    {
        // A bare name is never searched for in the current directory; see ModulePath.
        IntPtr loaded = ModulePath.Load(libraryPath);
        // The OS handle may differ once the module is unloaded and loaded again: the path names it for good. A path with
        // a directory is the file it named when loaded (a relative one against the current directory then, as the OS
        // resolved it), so a later change of directory does not make another file share this key; a bare name is the
        // OS's search, which the name stands for.
        string durableKey = string.Intern("module:" + (ModulePath.Classify(libraryPath) == ModulePathKind.BareName
            ? libraryPath
            : Path.GetFullPath(libraryPath)));
        return Bound(new Pkcs11ModuleHandle(loaded, freeOnRelease: true, identity: loaded, durableKey),
            (out Version version) => LowLevelPkcs11Library.LoadTable(loaded, maximumInterfaceVersion, out version));
    }

    /// <summary>
    /// Binds a module this handle does not load, and so never frees: statically linked, or a test module.
    /// </summary>
    /// <param name="bind">Builds the function table, and says which interface version it is.</param>
    /// <param name="identity">
    /// Which module this is, so two bindings of it share its Cryptoki state; <see langword="null"/> for a
    /// binding that shares with nothing.
    /// </param>
    internal static Pkcs11ModuleHandle Bind(TableBinder bind, object? identity = null)
        => Bound(new Pkcs11ModuleHandle(NotLoaded, freeOnRelease: false, identity ?? new object()), bind);

    private static Pkcs11ModuleHandle Bound(Pkcs11ModuleHandle module, TableBinder bind)
    {
        try
        {
            module._table = bind(out Version interfaceVersion);
            module.InterfaceVersion = interfaceVersion;
            module.ApiSet = module._table.ApiSet;
        }
        catch
        {
            module.Dispose();
            throw;
        }

        lock (s_loadsLock)
        {
            if (!s_loads.TryGetValue(module._identity, out Loads? loads))
                s_loads[module._identity] = loads = new Loads();
            loads.Live++;
            loads.Needing++;
            module._loads = loads;
            module._slotEvents = loads.SlotEvents;
        }
        return module;
    }

    /// <summary>
    /// Takes a use of this handle; throws <see cref="ObjectDisposedException"/> once it is disposed.
    /// </summary>
    /// <param name="added">Set when the use was taken, and so must be returned with <see cref="ReleaseUse"/>.</param>
    /// <param name="holdsOffFinalize">
    /// <see langword="false"/> only for a blocking <c>C_WaitForSlotEvent</c>, which <c>C_Finalize</c> is
    /// meant to wake (see remarks).
    /// </param>
    /// <param name="underOpenSession">
    /// Whether the caller holds an open session of this handle (its <see cref="Pkcs11SessionHandle"/>, with a
    /// reference taken for the call), so the use is taken even once this handle is disposed: that session's own
    /// use keeps the module initialized and mapped. Only for a session that outlives the disposal of the load
    /// that opened it, a token login's anchor session.
    /// </param>
    internal void AddUse(ref bool added, bool holdsOffFinalize = true, bool underOpenSession = false)
    {
        DangerousAddRef(ref added);
        if (!added)
            return;
        if (holdsOffFinalize)
            Interlocked.Increment(ref _finalizeHolds);

        // Read after taking the use, and Dispose writes before it reads the holds (both full fences): so
        // either this sees the dispose and backs out, or TryFinalize sees this use and leaves C_Finalize
        // to its release.
        if (Volatile.Read(ref _disposed) != 0 && !underOpenSession)
        {
            added = false;
            ReleaseUse(holdsOffFinalize);
            throw new ObjectDisposedException(GetType().FullName);
        }
    }

    /// <summary>Returns a use taken by <see cref="AddUse"/>.</summary>
    internal void ReleaseUse(bool holdsOffFinalize = true)
    {
        // Finalize first, while this use still keeps the module mapped.
        if (holdsOffFinalize && Interlocked.Decrement(ref _finalizeHolds) == 0)
            TryFinalize();
        DangerousRelease();
    }

    /// <summary>Closes <paramref name="session"/>. The caller holds a reference on this handle.</summary>
    internal CKR CloseSession(NativeCULong session)
    {
        bool serialized = EnterCall();
        try
        {
            return LowLevelPkcs11Library.CloseSession(in Table, session);
        }
        finally
        {
            if (serialized)
                ExitCall();
        }
    }

    /// <summary>
    /// Whether the module may be called from several threads at once: it was initialized with
    /// <c>CKF_OS_LOCKING_OK</c>, by this load or another load of it. <see langword="false"/> when it
    /// refused OS locking (<c>CKR_CANT_LOCK</c>) and was initialized without it — a promise, under
    /// PKCS#11 v3.2 §5.4, that it will not be — and also when it was initialized by something other than
    /// this library, in a way that is not known.
    /// </summary>
    internal bool SupportsConcurrentAccess => ConcurrencyMode == ConcurrencyMode.OsLocking;

    /// <summary>
    /// How the module was initialized, by whichever load of it initialized it: <see cref="ConcurrencyMode.Unknown"/>
    /// until a load's <c>C_Initialize</c> succeeds, so it stays so when something other than this library
    /// initialized the module, and again after <c>C_Finalize</c>.
    /// </summary>
    internal ConcurrencyMode ConcurrencyMode
        => _loads is null ? ConcurrencyMode.Unknown : (ConcurrencyMode)Volatile.Read(ref _loads.Mode);

    /// <summary>
    /// Takes the module-wide call lock unless the module may be called concurrently; returns whether
    /// it did, for <see cref="ExitCall"/>. Every call into the module goes through here, from every load
    /// of it, which is what keeps the promise a single-threaded <c>C_Initialize</c> makes.
    /// </summary>
    /// <remarks>
    /// Lock order: s_loadsLock, then the call lock, never the reverse. Nothing that holds the call lock
    /// takes s_loadsLock.
    /// </remarks>
    internal bool EnterCall()
    {
        if (SupportsConcurrentAccess || _loads is null)
            return false;
        _loads.CallLock.Enter();
        return true;
    }

    /// <summary>Releases the call lock taken by <see cref="EnterCall"/>.</summary>
    internal void ExitCall() => _loads!.CallLock.Exit();

    /// <summary>
    /// The slot-event stream of the module, shared by every load of it that came before its next
    /// <c>C_Finalize</c>. The only path to <c>C_WaitForSlotEvent</c>: see <see cref="SlotEventDispatcher"/>.
    /// </summary>
    internal SlotEventDispatcher SlotEvents
        => _slotEvents ?? throw new InvalidOperationException("The module was never bound.");

    /// <summary>
    /// The one <typeparamref name="T"/> of the module, shared by every load of it until its next
    /// <c>C_Finalize</c>, created on first use. Lets a layer above keep module-wide state here (the token
    /// login records) without this layer depending on it.
    /// </summary>
    /// <remarks>
    /// Two first uses that race may both construct a <typeparamref name="T"/>; both get the same one, so
    /// its constructor must have no side effects.
    /// </remarks>
    internal T Shared<T>() where T : class, new()
    {
        Loads loads = _loads ?? throw new InvalidOperationException("The module was never bound.");
        return (T)Volatile.Read(ref loads.Shared).GetOrAdd(typeof(T), static _ => new T());
    }

    /// <summary>
    /// The one <typeparamref name="T"/> of the module for the life of the process, created on first use: kept across
    /// the module's <c>C_Finalize</c> and its unloading, for state that must outlive a login, such as the PINs a token
    /// refused. A module loaded again from the same path gets the same one.
    /// </summary>
    /// <remarks>As for <see cref="Shared{T}"/>, its constructor must have no side effects.</remarks>
    internal T Durable<T>() where T : class, new()
        => (T)s_durable.GetValue(_durableKey, static _ => new ConcurrentDictionary<Type, object>())
            .GetOrAdd(typeof(T), static _ => new T());

    /// <summary>
    /// Module-wide state (<see cref="Shared{T}"/>) told when the module's last load is released, before that state is
    /// dropped: the module may stay initialized (another component of the process initialized it, or a load was
    /// abandoned), so its logins with it, and a load that comes later gets fresh state.
    /// </summary>
    internal interface IUnloadAware
    {
        /// <summary>The module's last load was released; this state is dropped next.</summary>
        void Unloaded();
    }

    /// <summary>How many times the module was finalized through this library, for the life of the process.</summary>
    internal sealed class FinalizeCount
    {
        private long _value;

        /// <summary>The count so far.</summary>
        public long Value => Interlocked.Read(ref _value);

        internal void Increment() => Interlocked.Increment(ref _value);
    }

    /// <summary>
    /// How many times the module was finalized through this library: state carried past an unload
    /// (<see cref="IUnloadAware"/>) is stale once it changes.
    /// </summary>
    internal FinalizeCount Finalizations => Durable<FinalizeCount>();

    /// <summary>Count of still-live tracked sessions (test/diagnostic seam).</summary>
    internal int TrackedSessionCount
    {
        get
        {
            lock (_sessionsLock)
                return _sessions.Values.Count(entry => entry.TryGetTarget(out _));
        }
    }

    /// <summary>Tracks <paramref name="session"/> so <see cref="CloseAllTrackedSessions"/> can close it.</summary>
    /// <returns>The id to hand back to <see cref="Untrack"/>.</returns>
    internal long Track(Pkcs11SessionHandle session)
    {
        var entry = new WeakReference<Pkcs11SessionHandle>(session);
        lock (_sessionsLock)
        {
            long id = ++_nextTrackingId;
            _sessions.Add(id, entry);
            return id;
        }
    }

    /// <summary>
    /// Stops tracking the session <see cref="Track"/> gave <paramref name="trackingId"/>, after it has closed. An id
    /// <see cref="CloseAllTrackedSessions"/> already removed is a no-op, from any thread, the finalizer's included.
    /// </summary>
    internal void Untrack(long trackingId)
    {
        lock (_sessionsLock)
            _sessions.Remove(trackingId);
    }

    /// <summary>
    /// Closes every still-live tracked session. A session with an operation in flight holds a reference
    /// on its handle, so its <c>C_CloseSession</c> waits for that operation to finish.
    /// <see cref="SafeHandle.Dispose()"/> is reentrant and thread-safe, so a caller disposing the same
    /// session on another thread is harmless.
    /// </summary>
    /// <remarks>
    /// An anchor session (<see cref="Pkcs11SessionHandle.IsAnchor"/>) is left open and tracked: it keeps a token
    /// login that every load of the module shares, and closes once the last holder of that login goes, whichever
    /// load it came through. Its use of this handle holds off <c>C_Finalize</c> until then.
    /// </remarks>
    internal void CloseAllTrackedSessions()
    {
        List<Pkcs11SessionHandle> live = [];
        lock (_sessionsLock)
        {
            List<long>? closing = null;
            foreach ((long id, WeakReference<Pkcs11SessionHandle> entry) in _sessions)
            {
                if (!entry.TryGetTarget(out Pkcs11SessionHandle? session))
                {
                    (closing ??= []).Add(id);
                }
                else if (!session.IsAnchor)
                {
                    (closing ??= []).Add(id);
                    live.Add(session);
                }
            }

            if (closing is not null)
            {
                foreach (long id in closing)
                    _sessions.Remove(id);
            }
        }

        // A session's release never throws: a C_CloseSession that fails, or throws, is reported by its
        // ReleaseHandle returning false, which Dispose ignores. So one bad handle cannot keep the others open.
        foreach (Pkcs11SessionHandle session in live.Where(s => !s.IsClosed && !s.IsInvalid))
            session.Dispose();
    }

    /// <summary>
    /// Records that <c>C_Initialize</c> through this handle succeeded, and whether it asked for OS locking
    /// (<c>CKF_OS_LOCKING_OK</c>), for every load of the module to see.
    /// </summary>
    internal void MarkInitialized(bool osLocking)
    {
        _initialized = true;
        if (_loads is not null)
            Volatile.Write(ref _loads.Mode, (int)(osLocking ? ConcurrencyMode.OsLocking : ConcurrencyMode.SingleThreaded));
    }

    /// <summary>Records that <c>C_Finalize</c> through this handle succeeded.</summary>
    internal void MarkFinalized()
    {
        _initialized = false;
        _finalizeOnRelease = false;
        lock (s_loadsLock)
            ResetAfterFinalize();
    }

    /// <summary>
    /// Asks for <c>C_Finalize</c> once this handle is disposed and nothing holds it off any more, rather
    /// than now, so it cannot run under a call or a session that still needs the module.
    /// </summary>
    internal void FinalizeOnRelease()
    {
        if (_initialized)
            _finalizeOnRelease = true;
    }

    /// <inheritdoc/>
    public override bool IsInvalid => handle == IntPtr.Zero;

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        Interlocked.Exchange(ref _disposed, 1);
        base.Dispose(disposing);
        // Only blocking waits may still hold references: C_Finalize is due now, and wakes them.
        TryFinalize();
    }

    private void TryFinalize()
    {
        if (Volatile.Read(ref _disposed) == 0 || Volatile.Read(ref _finalizeHolds) != 0)
            return;
        if (Interlocked.Exchange(ref _finalizeDecided, 1) != 0)
            return;

        // Under the lock, so a load of the same module cannot slip in between this decision and the
        // C_Finalize: it either counts as needing the module here, or initializes afresh once this has
        // finalized.
        lock (s_loadsLock)
        {
            // Null only when binding threw, and then nothing initialized the module.
            if (_loads is null)
                return;

            _loads.Needing--;
            if (_finalizeOnRelease)
                _loads.FinalizeOwed = true;

            if (_loads.Needing > 0)
            {
                if (_finalizeOnRelease)
                    _finalizeOutcome = FinalizeOutcome.HandedOff; // the last load to stop needing it finalizes
            }
            else if (_loads.FinalizeOwed)
            {
                // Wakes any blocking wait still inside the module, on this load or one already disposed.
                RunFinalize();
            }
        }
    }

    /// <inheritdoc/>
    protected override bool ReleaseHandle()
    {
        // Decides C_Finalize for a handle abandoned without Dispose; a no-op once it has been decided.
        TryFinalize();

        ConcurrentDictionary<Type, object>? dropped = null;
        lock (s_loadsLock)
        {
            if (_loads is not null && --_loads.Live == 0)
            {
                s_loads.Remove(_identity);
                dropped = Volatile.Read(ref _loads.Shared);
            }
        }
        // Outside the lock: the state takes its own locks. Nothing may escape a release.
        foreach (object state in dropped?.Values ?? [])
        {
            try
            {
                (state as IUnloadAware)?.Unloaded();
            }
            catch (Exception ex) when (ex is not (OutOfMemoryException or InsufficientExecutionStackException))
            {
                // Lost with the state: what it would have carried over is what a load without it starts with.
            }
        }

        if (_initialized && !_finalizeOnRelease && !_ranFinalize)
            return true; // abandoned while initialized: never unmap it (see remarks)

        if (!_freeOnRelease)
            return true;
        // Documented to throw nothing: the runtime ignores what dlclose/FreeLibrary return.
        NativeLibrary.Free(handle);
        return true;
    }

    // Always under s_loadsLock.
    private void RunFinalize()
    {
        // Nothing may escape a release; a module without C_Finalize has nothing to finalize.
        bool finalized;
        bool serialized = EnterCall();
        try
        {
            finalized = LowLevelPkcs11Library.TryFinalize(in Table, out _finalizeReturnValue);
        }
        finally
        {
            if (serialized)
                ExitCall();
        }
        if (!finalized)
        {
            // Nothing to finalize, so nothing is owed any more: a later load must not inherit the debt.
            // The module stays initialized, so its mode and its slot events carry on.
            _loads?.FinalizeOwed = false;
            return;
        }
        _ranFinalize = true;
        _finalizeOutcome = _finalizeReturnValue == CKR.CKR_OK ? FinalizeOutcome.Succeeded : FinalizeOutcome.Failed;
        ResetAfterFinalize();
    }

    // Always under s_loadsLock. Decided once: a load of the module that comes later initializes it
    // afresh, owes nothing, and gets a slot-event stream and shared state (no logins) of its own.
    private void ResetAfterFinalize()
    {
        if (_loads is null)
            return;
        Finalizations.Increment();
        _loads.FinalizeOwed = false;
        Volatile.Write(ref _loads.Mode, (int)ConcurrencyMode.Unknown);
        _loads.SlotEvents = new SlotEventDispatcher();
        Volatile.Write(ref _loads.Shared, new ConcurrentDictionary<Type, object>());
    }
}

/// <summary>How a module was initialized, as far as its calls' concurrency goes.</summary>
internal enum ConcurrencyMode
{
    /// <summary>Not initialized by this library: its threading mode is not known, so calls are serialized.</summary>
    Unknown,

    /// <summary>Initialized with <c>CKF_OS_LOCKING_OK</c>: the module locks for itself.</summary>
    OsLocking,

    /// <summary>Initialized without OS locking, after <c>CKR_CANT_LOCK</c>: it must never be called concurrently.</summary>
    SingleThreaded,
}

/// <summary>What has happened to a requested <c>C_Finalize</c>.</summary>
internal enum FinalizeOutcome
{
    /// <summary>Not requested, or the module binds no <c>C_Finalize</c>.</summary>
    None,

    /// <summary>Waiting for a call in flight or an open session to release the module.</summary>
    Deferred,

    /// <summary>Left to another load of the same module, which still needs it and finalizes once it no longer does.</summary>
    HandedOff,

    /// <summary>Ran and returned <c>CKR_OK</c>.</summary>
    Succeeded,

    /// <summary>Ran and returned an error.</summary>
    Failed,
}
