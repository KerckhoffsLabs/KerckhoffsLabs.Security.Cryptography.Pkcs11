using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using Microsoft.Extensions.Logging;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

using static KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal.Pkcs11Operations;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

/// <summary>
/// The native side of a <see cref="Pkcs11Session"/>: the logical connection between an application
/// and a token, its spec-level calls, and the policy enforced on them.
/// </summary>
/// <remarks>
/// <para>
/// A core usually owns its session handle. Two kinds work on the anchor session of a token login
/// (<see cref="TokenLoginRecord"/>, <see cref="IsAnchorSide"/>): the anchor's own core, which owns it and through which
/// the record sends the login's calls; and a <b>borrowing</b> core (<see cref="Borrow"/>), which works on it for a
/// session the login lent its anchor to, on a token that allows no other (<c>CKR_SESSION_COUNT</c>). A borrower shares
/// the anchor's handle, lock and the state that goes with the lock, and has its own policy, context authentication and
/// caches. It never closes the handle: disposing it returns the loan (<see cref="TokenLoginRecord.Return"/>).
/// </para>
/// </remarks>
internal sealed partial class Pkcs11SessionCore : IDisposable
{
    /// <summary>
    /// Flag indicating whether instance has been disposed. Written under <see cref="_busyLock"/>,
    /// but read outside it by the property guards, so it is <see langword="volatile"/>: a disposal on one
    /// thread has to be visible to the next caller on another without the reader taking the lock.
    /// </summary>
    private volatile bool _disposed = false;

    /// <summary>
    /// Logger responsible for message logging
    /// </summary>
    private readonly ILogger _logger;

    // The slot this session was opened on: what CKM_PKCS5_PBKD2 asks about to pick its parameter layout.
    private readonly NativeCULong _slotId;

    // The login record of that slot, whose gate every operation holds shared (see AcquireExclusive).
    private readonly TokenLoginRecord _record;

    /// <summary>The login record of the slot this session was opened on, shared by every load of the module.</summary>
    internal TokenLoginRecord LoginRecord => _record;

    // Fixed at construction: Dispose clears _sessionHandle, and the lock order must not change under a waiter.
    private readonly bool _isAnchorSide;

    /// <summary>
    /// Whether this core works on the anchor session of its slot's login (<see cref="TokenLoginRecord"/>): the anchor's
    /// own core, or a borrower the anchor is lent to. Such a core takes the gate before its lock (see
    /// <see cref="AcquireExclusive"/>), and the record's sends on it wait their turn (<see cref="AcquireForRecord"/>).
    /// </summary>
    internal bool IsAnchorSide => _isAnchorSide;

    // Fixed at construction, like the handle's own flag.
    private readonly bool _isReadWrite;

    /// <summary>Whether the session was opened read/write (<c>CKF_RW_SESSION</c>).</summary>
    internal bool IsReadWrite => _isReadWrite;

    // See ContextAuthentication. A reference, so a read never tears; read once per operation, under the lease.
    private volatile ContextAuthentication? _contextAuthentication;

    /// <summary>
    /// Where this session's keys with <c>CKA_ALWAYS_AUTHENTICATE</c> get their PIN, or <see langword="null"/> for
    /// none (such a key is then refused before <c>C_*Init</c>). Set from the <see cref="Pkcs11Login"/> that opened the
    /// session, or by the caller. Read once per operation, before its lease (<see cref="ContextLogin.Prepare"/>). A PIN
    /// the token refused is remembered per slot (<see cref="TokenLoginRecord.RefusedPins"/>), whatever source gave it.
    /// </summary>
    internal ContextAuthentication? ContextAuthentication
    {
        get => _contextAuthentication;
        set => _contextAuthentication = value;
    }

    // Whether the token has a protected authentication path (CKF_PROTECTED_AUTHENTICATION_PATH), and its identity for
    // RefusedPins: read once, on the first context login. Under the lease.
    private (bool HasPinpad, string Identity)? _tokenFacts;

    // How the context login of the operation being abandoned failed, for CancelAbandoned where C_SessionCancel is
    // missing: the operation carries on unauthenticated, and must not be finished. Cleared as the operation's scope
    // ends. Under the lease.
    private ContextFailure _contextFailure;

    private enum ContextFailure : byte
    {
        None,

        // This operation's own C_Login(CKU_CONTEXT_SPECIFIC) answered CKR_PIN_INCORRECT: PKCS#11 v3.2 section 4.10 has
        // the operation carry on "as if C_Login had not been called", so a length query may end it.
        PinIncorrect,

        // No PIN reached the token for this operation (refused before, by another session), the token judged its form
        // (CKR_PIN_INVALID, CKR_PIN_LEN_RANGE), or the PIN could not be used (CKR_PIN_LOCKED, CKR_PIN_EXPIRED, or
        // CKR_FUNCTION_CANCELED on the pinpad): nothing says the operation is held back.
        NotAuthenticated,
    }

    /// <summary>
    /// Low level PKCS#11 wrapper
    /// </summary>
    private readonly LowLevelPkcs11Library _pkcs11Library;

    // The module-behaviour facts of the library this session was opened through (see ModuleBehaviorState).
    private readonly ModuleBehaviorState _behavior;

    /// <summary>The module-behaviour facts this session reads and records: its library's, or a lent anchor's.</summary>
    internal ModuleBehaviorState Behavior => _behavior;

    /// <summary>
    /// SafeHandle wrapping the PKCS#11 session handle. Owns the session lifetime and
    /// calls <c>C_CloseSession</c> on release via its <c>ReleaseHandle</c> override.
    /// Private because <see cref="Pkcs11SessionHandle"/> is internal; partials and subclasses
    /// access the session ID through the <see cref="_sessionId"/> shim property.
    /// </summary>
    private Pkcs11SessionHandle _sessionHandle;

    /// <summary>
    /// Compatibility shim — returns the underlying session ID, or <see cref="CK.CK_INVALID_HANDLE"/>
    /// if the session is not yet open or has been closed. Read-only; assignments go through
    /// <see cref="_sessionHandle"/>.
    /// </summary>
    private NativeCULong _sessionId => _sessionHandle is null ? (NativeCULong)CK.CK_INVALID_HANDLE : _sessionHandle.SessionId;

    /// <summary>
    /// What goes with a session's lock: the lock itself, and the state its users read to tell each other apart, or
    /// that outlives one of them. One per session handle, so an anchor and the borrower it is lent to share it.
    /// </summary>
    internal sealed class LockState
    {
        /// <summary>The lock; see <see cref="_busyLock"/>.</summary>
        public readonly Lock Lock = new();

        /// <summary>The last lease's number (<see cref="ExclusiveLease"/>). Under the lock.</summary>
        public ulong Leases;

        /// <summary>
        /// The numbers of the leases held, outermost first, <see cref="HeldLeases"/> of them: the holding thread's, as
        /// leases nest on one thread. Under the lock. Grown, never shrunk, so a lease allocates nothing once its session
        /// has seen as deep a nesting.
        /// </summary>
        public ulong[] HeldLease = new ulong[4];

        /// <summary>How many leases are held. Under the lock.</summary>
        public int HeldLeases;

        /// <summary>Whether the lease numbered <paramref name="number"/>, taken at <paramref name="depth"/>, is still held. Under the lock.</summary>
        public bool IsHeld(ulong number, int depth) => depth <= HeldLeases && HeldLease[depth - 1] == number;

        /// <summary>See <see cref="_recordSends"/>.</summary>
        public int RecordSends;

        /// <summary>See <see cref="_applicationHolder"/>.</summary>
        public int ApplicationHolder;

        /// <summary>See <see cref="_operationsAbandoned"/>. Under the lock.</summary>
        public ulong OperationsAbandoned;
    }

    private readonly LockState _lockState;

    /// <summary>
    /// Lock object guarding concurrent native-call access to this <see cref="Pkcs11SessionCore"/>.
    /// PKCS#11 sessions are not safe for concurrent use; this lock detects cross-thread
    /// attempts and throws <see cref="InvalidOperationException"/>.
    /// </summary>
    /// <remarks>
    /// <see cref="Lock"/> (via <see cref="Lock.TryEnter()"/>) is reentrant on the
    /// same thread, which is required because secure helpers like <c>GenerateAesKey</c>
    /// internally call the public <c>GenerateKey</c>. Re-entry from the same thread succeeds;
    /// a different thread calling while the lock is held fails immediately and
    /// <see cref="AcquireExclusive"/> throws.
    /// <para>
    /// <see cref="Dispose(bool)"/> is the exception: it waits for the lock instead of throwing, because it
    /// cannot report contention by throwing and must not close the session under an in-flight native call.
    /// See the comment there.
    /// </para>
    /// <para>
    /// A borrower (<see cref="Borrow"/>) uses its anchor's: the session is one, whichever core drives it.
    /// </para>
    /// </remarks>
    private readonly Lock _busyLock;

    /// <summary>
    /// How many of the login record's sends (<see cref="AcquireForRecord"/>) are waiting for, or holding, this
    /// session's lock. Above zero, an anchor-side <see cref="AcquireExclusive"/> that finds the lock taken waits for
    /// it instead of throwing: the holder is the record, not a second user of the session. Shared with a borrower.
    /// </summary>
    private ref int _recordSends => ref _lockState.RecordSends;

    /// <summary>How many of the login record's sends wait for or hold this session's lock. A test seam.</summary>
    internal int RecordSendsWaiting => Volatile.Read(ref _lockState.RecordSends);

    /// <summary>
    /// The managed thread id of the application lease (an anchor-side <see cref="AcquireExclusive"/>, not a record
    /// send) that holds this session's lock, or 0. Written only by the thread holding the lock: set just after it is
    /// taken, cleared just before it is released. So a nonzero read means an application thread holds the lock at that
    /// instant, which is what an anchor-side <see cref="AcquireExclusive"/> needs to know before it refuses. Shared
    /// with a borrower, so the anchor's and the borrower's leases see each other.
    /// </summary>
    /// <remarks>
    /// Only ever compared with 0 (held or not), never with the current thread's id: the id is there for a debugger, not
    /// for a decision. A reentrant lease on the holding thread never reaches the comparison (its <c>TryEnter</c>
    /// succeeds), and the anchor and its borrower may run on different threads, so "same thread" would mean nothing
    /// here. Keep it a zero test.
    /// </remarks>
    private ref int _applicationHolder => ref _lockState.ApplicationHolder;

    /// <summary>
    /// <see cref="_applicationHolder"/> as read now, for tests: 0 unless an application lease holds this session's
    /// lock.
    /// </summary>
    internal int ApplicationHolderMark => Volatile.Read(ref _applicationHolder);

    /// <summary>
    /// What <see cref="AcquireExclusive"/> and <see cref="AcquireForRecord"/> return. Holds the busy lock, a reference on
    /// the session handle, and a count on the token login's gate, and gives all three back on dispose.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The gate (<see cref="TokenLoginRecord.EnterOperation"/>) counts the operation, which keeps the final logout on
    /// the slot from landing inside it: the logout waits for the count to drop to zero, as PKCS#11 v3.2 asks ("any
    /// active operations should be finished"), and is sent by the thread whose operation ends last. Entering the gate
    /// never waits.
    /// </para>
    /// <para>
    /// Lock order: an ordinary session's lock, then the anchor's lock, then the record's lock. An ordinary core takes
    /// its lock, then the reference, then the gate, and gives the gate back first, still under its lock (a logout it
    /// then sends takes the anchor's lock, which comes after). An anchor-side core (<see cref="IsAnchorSide"/>) enters
    /// the gate first, then its lock, then the reference, and gives the gate back last, after its lock: a logout it
    /// sends as its operation ends then holds none of this core's locks. Each kind releases in the reverse of the order
    /// it took.
    /// </para>
    /// <para>
    /// The reference is what keeps the session open for a whole operation, from <c>C_*Init</c> to the
    /// last call: closing the handle elsewhere (<c>Pkcs11Library.Dispose</c> closes every tracked
    /// session) only marks it closed, and its <c>C_CloseSession</c> waits until this lease lets go. The reference is
    /// released before the lock, whichever the kind, so that deferred <c>C_CloseSession</c> runs while this thread
    /// still holds the lock and no other operation can start on the session it is closing.
    /// </para>
    /// <para>
    /// A <c>readonly struct</c>, so a lease allocates nothing: the gate's count is a <see cref="TokenLoginRecord.OperationTicket"/>
    /// held inline, and what a lease undoes on its session's <see cref="LockState"/> (the record send's count, the
    /// application lease's mark) is recorded as flags, not callbacks (<c>OperationCostGuardTests</c> holds the budget).
    /// Not a <c>ref struct</c>: a read-back (<see cref="ReadBackGrant"/>) keeps its lease in a field across calls.
    /// </para>
    /// <para>
    /// Copy-safe. A struct can be copied, and two copies disposed would give the lock, the reference and the gate back
    /// twice, which could close the session or send the final logout under an operation in flight. So whether a release
    /// does anything is decided by the session's state, not by the copy: each lease is numbered, and the session keeps
    /// the numbers of the leases held (<see cref="LockState.HeldLease"/>), under the lock. A copy disposed after its
    /// lease was given back finds its number gone, or the lock not held by its thread, and does nothing. Leases are
    /// given back in the reverse of the order taken; one given back while a lease taken after it is still held throws,
    /// and gives back nothing.
    /// </para>
    /// </remarks>
    internal readonly struct ExclusiveLease : IDisposable
    {
        private readonly LockState _state;
        private readonly Pkcs11SessionHandle? _handle;
        private readonly TokenLoginRecord.OperationTicket _operation;
        private readonly ulong _number;
        private readonly int _depth;
        private readonly int _thread;
        private readonly LeaseParts _kind;

        internal ExclusiveLease(LockState state, Pkcs11SessionHandle? handle, TokenLoginRecord.OperationTicket operation,
            ulong number, int depth, LeaseParts kind)
        {
            _state = state;
            _handle = handle;
            _operation = operation;
            _number = number;
            _depth = depth;
            _kind = kind;
            _thread = Environment.CurrentManagedThreadId;
        }

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Major Code Smell", "S3877:Exceptions should not be thrown from unexpected methods",
            Justification = "A lease given back on a foreign thread, or before a lease taken after it, is an internal invariant violation, never caller-reachable.")]
        public void Dispose()
        {
            LockState? state = _state;
            if (state is null)
                return;
            // The innermost lease held by this thread: given back. Anything else is a copy given back already, a lease
            // given back out of order, or one given back on another thread.
            if (!state.Lock.IsHeldByCurrentThread || state.HeldLeases != _depth || state.HeldLease[_depth - 1] != _number)
            {
                ThrowIfMisused(state);
                return;
            }

            state.HeldLeases = _depth - 1;
            Undo(state, _kind | LeaseParts.LockTaken, _handle, in _operation);
        }

        // Not the innermost lease this thread holds: a copy given back already does nothing; a lease given back on
        // another thread, or while one taken after it is still held, throws.
        private void ThrowIfMisused(LockState state)
        {
            if (Environment.CurrentManagedThreadId != _thread)
                throw new InvalidOperationException("A session's lease must be given back on the thread that took it.");
            if (state.Lock.IsHeldByCurrentThread && state.IsHeld(_number, _depth))
                throw new InvalidOperationException("A session's leases must be given back in the reverse of the order taken.");
        }
    }

    /// <summary>What a lease took, beyond the lock's state itself: what its release undoes.</summary>
    [Flags]
    internal enum LeaseParts : byte
    {
        None = 0,

        /// <summary>The gate was taken before the lock (an anchor-side core), which reverses the release.</summary>
        GateFirst = 1,

        /// <summary>A record send, counted in <see cref="LockState.RecordSends"/> by the caller: uncounted once, after the lock.</summary>
        CountsRecordSend = 2,

        /// <summary>The application lease's mark (<see cref="LockState.ApplicationHolder"/>): cleared just before the lock is released.</summary>
        ClearsApplicationMark = 4,

        /// <summary>The lock is held.</summary>
        LockTaken = 8,
    }

    // Gives back what a lease took, in the reverse of the order taken. An ordinary core: the gate, then the reference,
    // then the lock. An anchor-side core: the reference, then the lock, then the gate. Each step runs whatever the one
    // before it threw: giving the gate back may send a deferred logout, and a logger that throws there must not leave the
    // lock held or the handle referenced. The gate's ticket is released explicitly, at its place in that order: a using
    // could only give it back last.
    private static void Undo(LockState state, LeaseParts kind, Pkcs11SessionHandle? handle, in TokenLoginRecord.OperationTicket operation)
    {
        bool gateFirst = (kind & LeaseParts.GateFirst) != 0;
        try
        {
            if (!gateFirst)
                operation.Release();
        }
        finally
        {
            try
            {
                handle?.DangerousRelease();
            }
            finally
            {
                try
                {
                    if ((kind & LeaseParts.LockTaken) != 0)
                    {
                        if ((kind & LeaseParts.ClearsApplicationMark) != 0)
                            Volatile.Write(ref state.ApplicationHolder, 0);
                        state.Lock.Exit();
                    }
                }
                finally
                {
                    if ((kind & LeaseParts.CountsRecordSend) != 0)
                        Interlocked.Decrement(ref state.RecordSends);
                    if (gateFirst)
                        operation.Release();
                }
            }
        }
    }

    /// <summary>
    /// A lease being taken: what it holds so far, undone as one if a later step throws. Becomes the
    /// <see cref="ExclusiveLease"/> once every step is done (<see cref="Enter"/>).
    /// </summary>
    private struct PendingLease(LockState state, LeaseParts kind)
    {
        public readonly LockState State = state;
        public LeaseParts Kind = kind;
        public Pkcs11SessionHandle? Handle;
        public TokenLoginRecord.OperationTicket Operation;
        public bool HoldsGate;

        /// <summary>Records that the caller already holds the lock (a successful <see cref="Lock.TryEnter()"/>).</summary>
        public void LockTaken() => Kind |= LeaseParts.LockTaken;

        /// <summary>Waits for the lock.</summary>
        public void TakeLock()
        {
            State.Lock.Enter();
            Kind |= LeaseParts.LockTaken;
        }

        /// <summary>
        /// Marks this thread as the application lease holding the lock (<see cref="LockState.ApplicationHolder"/>);
        /// the release clears the mark while the lock is still held, just before it is released. Under the lock.
        /// </summary>
        public void MarkApplicationHolder()
        {
            Volatile.Write(ref State.ApplicationHolder, Environment.CurrentManagedThreadId);
            Kind |= LeaseParts.ClearsApplicationMark;
        }

        /// <summary>Takes a reference on <paramref name="handle"/>; throws <see cref="ObjectDisposedException"/> if it is already closed.</summary>
        public void Hold(Pkcs11SessionHandle handle)
        {
            bool added = false;
            handle.DangerousAddRef(ref added);
            if (added)
                Handle = handle;
        }

        /// <summary>Counts this lease's operation on <paramref name="record"/>'s gate until the lease is given back.</summary>
        public void EnterOperation(TokenLoginRecord record)
        {
            Operation = record.EnterOperation();
            HoldsGate = true;
        }

        /// <summary>Gives back what was taken so far.</summary>
        public readonly void Abort() => Undo(State, Kind, Handle, in Operation);

        /// <summary>The lease, numbered and recorded as the innermost one held. Under the lock.</summary>
        public readonly ExclusiveLease Complete()
        {
            ulong number = ++State.Leases;
            int depth = State.HeldLeases + 1;
            if (depth > State.HeldLease.Length)
                Array.Resize(ref State.HeldLease, State.HeldLease.Length * 2);
            State.HeldLease[depth - 1] = number;
            State.HeldLeases = depth;
            return new ExclusiveLease(State, Handle, Operation, number, depth, Kind & ~LeaseParts.LockTaken);
        }
    }

    /// <summary>
    /// Acquires exclusive access to this session for the duration of the returned
    /// <see cref="ExclusiveLease"/>. Throws <see cref="InvalidOperationException"/> if another
    /// thread is already inside an exclusive section.
    /// </summary>
    /// <remarks>
    /// <para>Usage: <c>using var _ = AcquireExclusive(); ...</c></para>
    /// <para>
    /// An anchor-side core (<see cref="IsAnchorSide"/>) counts itself on the gate before it tries its lock (see
    /// <see cref="ExclusiveLease"/> for the order). Finding the lock taken, it throws only when another application
    /// lease holds it (<see cref="_applicationHolder"/>) and no record send is waiting for or holding it; otherwise it
    /// waits: the record's sends take turns with the session's user, which is not concurrent use of the session by the
    /// application. A holder that is a record send which has just released the lock (its counter already back to zero)
    /// therefore never causes a refusal; at worst, an application lease caught in the instant between taking the lock
    /// and marking itself, or between unmarking and releasing, is waited for rather than refused.
    /// </para>
    /// <para>
    /// So on a lent session (a borrower shares the anchor's lock, counter and mark) the refusal of concurrent use is
    /// best-effort: while a record send is waiting for or holding the lock, every anchor-side lease that finds it taken
    /// waits, a second application thread of the same lent session included. It is refused only when it contends with
    /// the other application thread alone.
    /// </para>
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// Thrown if a different thread currently holds the lock. The message identifies the caller
    /// via <see cref="System.Runtime.CompilerServices.CallerMemberNameAttribute"/>.
    /// </exception>
    internal ExclusiveLease AcquireExclusive([System.Runtime.CompilerServices.CallerMemberName] string? caller = null)
    {
        if (!_isAnchorSide)
        {
            if (!_busyLock.TryEnter())
                throw ConcurrentAccess(caller);

            var lease = new PendingLease(_lockState, LeaseParts.None);
            lease.LockTaken();
            return Enter(ref lease, caller);
        }

        var anchorLease = new PendingLease(_lockState, LeaseParts.GateFirst);
        try
        {
            anchorLease.EnterOperation(_record);
            if (_busyLock.TryEnter())
                anchorLease.LockTaken();
            else if (Volatile.Read(ref _recordSends) == 0 && Volatile.Read(ref _applicationHolder) != 0)
                throw ConcurrentAccess(caller);
            else
                anchorLease.TakeLock();

            // Under the lock. The outermost application lease on this thread marks itself; a reentrant one finds the
            // mark already set and leaves it to the outer lease to clear.
            if (_applicationHolder == 0)
                anchorLease.MarkApplicationHolder();
        }
        catch
        {
            anchorLease.Abort();
            throw;
        }

        return Enter(ref anchorLease, caller);
    }

    /// <summary>
    /// Acquires this session for one of the login record's sends on its anchor (<c>C_Login</c>, <c>C_LoginUser</c>,
    /// <c>C_Logout</c>, <c>C_InitPIN</c>, the probe): the gate counted, then the lock, waited for rather than refused, since
    /// another thread may hold the anchor for an operation. While it waits or holds, the anchor's
    /// <see cref="AcquireExclusive"/> waits too instead of throwing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The record never calls this holding its own lock.
    /// </para>
    /// <para>
    /// On a core that is not anchor-side (a session the caller drives itself), this is <see cref="AcquireExclusive"/>:
    /// the lock order and the refusal of concurrent use stay those of an ordinary session.
    /// </para>
    /// </remarks>
    internal ExclusiveLease AcquireForRecord([System.Runtime.CompilerServices.CallerMemberName] string? caller = null)
    {
        if (!_isAnchorSide)
            return AcquireExclusive(caller);

        Interlocked.Increment(ref _recordSends);
        var lease = new PendingLease(_lockState, LeaseParts.GateFirst | LeaseParts.CountsRecordSend);
        try
        {
            lease.EnterOperation(_record);
            lease.TakeLock();
        }
        catch
        {
            lease.Abort();
            throw;
        }

        return Enter(ref lease, caller);
    }

    /// <summary>
    /// As <see cref="AcquireForRecord"/>, but never waits for the lock: <see langword="false"/> when another thread holds
    /// it (an operation on a lent session, say). For the login record's probe, which runs holding the record's
    /// transition semaphore and so must not wait for a lock whose holder may be waiting for that semaphore.
    /// </summary>
    internal bool TryAcquireForRecord(out ExclusiveLease lease, [System.Runtime.CompilerServices.CallerMemberName] string? caller = null)
    {
        var pending = new PendingLease(_lockState, _isAnchorSide ? LeaseParts.GateFirst : LeaseParts.None);
        try
        {
            if (_isAnchorSide)
                pending.EnterOperation(_record);
            if (!_busyLock.TryEnter())
            {
                pending.Abort();
                lease = default;
                return false;
            }
            pending.LockTaken();
        }
        catch
        {
            pending.Abort();
            throw;
        }

        lease = Enter(ref pending, caller);
        return true;
    }

    // The checks every lease makes once it holds the lock, and the rest of what it takes: the reference, and, for an
    // ordinary core, the gate (an anchor-side lease holds it already).
    private ExclusiveLease Enter(ref PendingLease lease, string? caller)
    {
        try
        {
            // Under the lock, deliberately: checking before it would race Dispose, which sets the
            // flag while holding it. Every operation needs this, so it lives here rather than being
            // restated at each call site, where the omission of one line would be invisible.
            ThrowIfUnusable();
            ThrowIfLost(caller);
            lease.Hold(_sessionHandle);
            if (!lease.HoldsGate)
                lease.EnterOperation(_record);
            return lease.Complete();
        }
        catch
        {
            lease.Abort();
            throw;
        }
    }

    private static InvalidOperationException ConcurrentAccess(string? caller) => new(
        "Concurrent access to a PKCS#11 Session is not supported. " +
        $"Method '{caller ?? "<unknown>"}' was invoked while another operation is in progress " +
        "on a different thread. Use a separate Session per thread.");

    /// <summary>
    /// PKCS#11 handle of session
    /// </summary>
    public ulong SessionId
    {
        get
        {
            ThrowIfUnusable();

            return (ulong)_sessionId;
        }
    }

    // NOTE: no CloseWhenDisposed flag. It used to gate whether Dispose released the session handle,
    // but it could not deliver what its name promised: Pkcs11SessionHandle is a SafeHandle with a
    // critical finalizer, so a session held back from closing still got C_CloseSession once the
    // handle became unreachable — just nondeterministically, and in principle after C_Finalize.
    // Honouring it properly would mean detaching the handle (SetHandleAsInvalid plus untracking it),
    // which leaks a live session on the token by design. Nothing in the library or tests ever set
    // it, so there was no behaviour to preserve — only a misleading contract to remove.

    /// <summary>The policy the session was opened under. Never changes.</summary>
    private readonly ICryptoPolicy _basePolicy;

    /// <summary>
    /// The policy currently enforced — the policy of the most recent open override lease, or
    /// <see cref="_basePolicy"/> when none is open. Written under <see cref="_policyLock"/>, but read
    /// outside it by <see cref="Enforce(PolicyRequest)"/>, so it is <see langword="volatile"/>.
    /// </summary>
    private volatile ICryptoPolicy _effectivePolicy;

    /// <summary>
    /// Override leases still open, oldest first. Guarded by <see cref="_policyLock"/>.
    /// </summary>
    /// <remarks>
    /// A list rather than a saved "previous policy" per lease: a lease disposed out of order must
    /// only withdraw itself. Restoring whatever it saw on entry would let an outer permissive lease
    /// be re-instated by the disposal of a stricter inner one after the outer lease was already
    /// closed.
    /// </remarks>
    private readonly List<PolicyLease> _policyLeases = [];

    /// <summary>Guards <see cref="_policyLeases"/> and writes to <see cref="_effectivePolicy"/>.</summary>
    private readonly Lock _policyLock = new();

    /// <summary>The policy currently enforced on this session.</summary>
    internal ICryptoPolicy Policy
    {
        get
        {
            ThrowIfUnusable();
            return _effectivePolicy;
        }
    }

    /// <summary>
    /// Evaluates <paramref name="request"/> under the effective policy; on denial logs a warning and
    /// throws. The only place a policy verdict becomes an exception.
    /// </summary>
    /// <exception cref="CryptoPolicyViolationException">The policy refused the request.</exception>
    internal void Enforce(PolicyRequest request) => EnforceUnder(request);

    /// <summary><see cref="Enforce(PolicyRequest)"/>, returning the policy that allowed the request.</summary>
    /// <exception cref="CryptoPolicyViolationException">The policy refused the request.</exception>
    private ICryptoPolicy EnforceUnder(PolicyRequest request)
    {
        ICryptoPolicy policy = _effectivePolicy;
        PolicyDecision decision = policy.Evaluate(request);
        if (decision.IsAllowed)
            return policy;

        Log.PolicyDenied(_logger, (ulong)_sessionId, policy.Name, request.Describe());
        throw new CryptoPolicyViolationException(policy.Name, request, decision.Reason!);
    }

    /// <summary>
    /// Refuses an input the operation's key cannot accept, by throwing. Called under the session's lock, after
    /// the policy has allowed the mechanism and before the token sees the input; it may read the key's
    /// attributes, as the lock is reentrant.
    /// </summary>
    internal delegate void InputCheck(ReadOnlySpan<byte> input);

    /// <summary>Evaluates without throwing or logging.</summary>
    internal bool IsPermitted(PolicyRequest request)
    {
        ThrowIfUnusable();
        return _effectivePolicy.Evaluate(request).IsAllowed;
    }

    private void Enforce(
        Mechanism mechanism, CryptoOperation operation, IReadOnlyList<Objects.ObjectAttribute>? resultTemplate = null,
        KeyMaterial.IReadBackGrant? readBack = null)
    {
        Enforce(new MechanismUseRequest(mechanism, operation));

        // The KDF an ECDH derivation or KEM applies to the shared secret is judged here, on every call
        // carrying CK_ECDH1_DERIVE_PARAMS, whichever public entry point it came through. Whether the
        // result is derivation-only is read off the template the token will receive, so a caller cannot
        // claim it. The read-back tag comes only from the open ReadBackGrant passed in (DeriveRawSecret's),
        // which the policy allowed the matching KeyMaterialExportRequest for; no caller holds one.
        if (mechanism.Parameters is CkmEcdh1DeriveParams ecdh)
        {
            KeyMaterialExportRequest? export = ReadBackExport(readBack);
            Enforce(new KeyAgreementKdfRequest(mechanism.Type, ecdh.Kdf)
            {
                ResultIsDerivationOnlySecret = resultTemplate is not null && IsDerivationOnlySecret(resultTemplate),
                ReadBackFor = export?.Kind,
                ReadBackExport = export,
            });
        }
    }

    // See KeyAgreementKdfRequest.ResultIsDerivationOnlySecret. Every usage attribute must be present and
    // false: a token's default for an omitted one is its own choice. A template listing an attribute
    // twice must agree with itself on every occurrence.
    internal static bool IsDerivationOnlySecret(IReadOnlyList<Objects.ObjectAttribute> template)
    {
        bool All(CKA type, bool required, Func<Objects.ObjectAttribute, bool> holds)
        {
            Objects.ObjectAttribute[] occurrences = [.. template.Where(a => a.Type == type)];
            return occurrences.Length == 0 ? !required : occurrences.All(holds);
        }

        return All(CKA.CKA_CLASS, required: true, a => a.GetValueAsUlong() == (ulong)CKO.CKO_SECRET_KEY)
            && All(CKA.CKA_KEY_TYPE, required: true, a => a.GetValueAsUlong() == (ulong)CKK.CKK_GENERIC_SECRET)
            && All(CKA.CKA_DERIVE, required: true, a => a.GetValueAsBool())
            && All(CKA.CKA_ENCRYPT, required: true, a => !a.GetValueAsBool())
            && All(CKA.CKA_DECRYPT, required: true, a => !a.GetValueAsBool())
            && All(CKA.CKA_SIGN, required: true, a => !a.GetValueAsBool())
            && All(CKA.CKA_VERIFY, required: true, a => !a.GetValueAsBool())
            && All(CKA.CKA_WRAP, required: true, a => !a.GetValueAsBool())
            && All(CKA.CKA_UNWRAP, required: true, a => !a.GetValueAsBool())
            // Omitted is fine: BuildSecureKeyDefaults then sets CKA_SENSITIVE=true / CKA_EXTRACTABLE=false.
            && All(CKA.CKA_SENSITIVE, required: false, a => a.GetValueAsBool())
            && All(CKA.CKA_EXTRACTABLE, required: false, a => !a.GetValueAsBool());
    }

    /// <summary>
    /// The mechanism <c>C_Message[En|De]cryptInit</c> receives for a message-based operation: the caller's, or,
    /// when it has no parameter of its own, the mechanism with the per-message parameter. PKCS#11 v3.0 passes the
    /// mechanism parameter to the Init as well as to each message (the AES-GCM, AES-CCM and ChaCha20-Poly1305
    /// message procedures: "The mechanism parameter is passed to all three of these functions"), and a module may
    /// refuse an Init without one (FreeHSM answers <c>CKR_MECHANISM_PARAM_INVALID</c>).
    /// </summary>
    private static Mechanism MessageInitMechanism(Mechanism mechanism, MechanismParameters messageParams) =>
        mechanism.Parameters is null && !mechanism.HasRawParameter
            ? new Mechanism(mechanism.Type, messageParams)
            : mechanism;

    /// <summary>
    /// Enforces the policy for a message-based operation on the mechanism its Init receives
    /// (<see cref="MessageInitMechanism"/>): a parameter rule then sees the per-message parameters, which carry an
    /// AEAD's tag length, exactly as the single-part API would show them.
    /// </summary>
    private void EnforceMessage(Mechanism mechanism, MechanismParameters messageParams, CryptoOperation operation) =>
        Enforce(MessageInitMechanism(mechanism, messageParams), operation);

    /// <summary>
    /// Replaces the effective policy until the returned lease is disposed. Logged. Refused when the
    /// session's base policy does not allow overrides.
    /// </summary>
    /// <remarks>
    /// Leases form a stack: the most recent open lease decides the effective policy. Disposing a
    /// lease withdraws only that lease, wherever it sits, and the effective policy becomes that of
    /// the most recent lease still open, or the base policy when none is — so disposing leases out
    /// of order never re-instates a policy whose lease is already closed.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="policy"/> is null.</exception>
    /// <exception cref="InvalidOperationException">The base policy's <see cref="ICryptoPolicy.AllowsOverride"/> is false.</exception>
    internal IDisposable UsePolicy(ICryptoPolicy policy)
    {
        ThrowIfUnusable();
        ArgumentNullException.ThrowIfNull(policy);
        KeyStrengthInspection.ThrowIfJudgedWithoutInspecting(policy, nameof(policy));
        if (!_basePolicy.AllowsOverride)
            throw new InvalidOperationException(
                $"This session is under the {_basePolicy.Name} policy, the library's, which does not allow overrides.");

        var lease = new PolicyLease(this, policy);
        lock (_policyLock)
        {
            Log.PolicyOverridden(_logger, (ulong)_sessionId, _effectivePolicy.Name, policy.Name);
            _policyLeases.Add(lease);
            _effectivePolicy = policy;
        }
        return lease;
    }

    /// <summary>
    /// Withdraws <paramref name="lease"/> from the lease stack and recomputes the effective policy.
    /// A no-op once the session is disposed.
    /// </summary>
    private void ReleasePolicyLease(PolicyLease lease)
    {
        lock (_policyLock)
        {
            if (_disposed)
                return;

            _policyLeases.Remove(lease);
            ICryptoPolicy previous = _effectivePolicy;
            ICryptoPolicy restored = _policyLeases.Count > 0 ? _policyLeases[^1].Policy : _basePolicy;
            if (ReferenceEquals(previous, restored))
                return;

            _effectivePolicy = restored;
            Log.PolicyRestored(_logger, (ulong)_sessionId, previous.Name, restored.Name);
        }
    }

    /// <summary>An open policy override. Disposing it withdraws it from the session's lease stack.</summary>
    private sealed class PolicyLease(Pkcs11SessionCore session, ICryptoPolicy policy) : IDisposable
    {
        private int _released;

        /// <summary>The policy this lease puts in force.</summary>
        public ICryptoPolicy Policy { get; } = policy;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            session.ReleasePolicyLease(this);
        }
    }

    /// <summary>
    /// Lazy-cached set of mechanism types supported by the token in this session's slot.
    /// Populated on first access via C_GetMechanismList on <see cref="_slotId"/>. Both the population
    /// and the reads run under <see cref="_busyLock"/>, which is what publishes the set safely.
    /// </summary>
    private HashSet<CKM>? _supportedMechanisms;

    /// <summary>
    /// Lazy-cached <c>CKF_*</c> flags of the mechanisms <see cref="SupportsMechanism(CKM, ulong)"/> was
    /// asked about, from C_GetMechanismInfo; <see langword="null"/> for one whose call failed. Guarded by
    /// <see cref="_busyLock"/>, like <see cref="_supportedMechanisms"/>.
    /// </summary>
    private Dictionary<CKM, ulong?>? _mechanismFlags;

    /// <summary>
    /// Returns true if the token in this session's slot supports the given mechanism.
    /// Result is cached after the first call.
    /// </summary>
    /// <remarks>
    /// Takes the busy lock for the whole body, like every other native-touching method: the probe
    /// issues C_GetMechanismList, which must not overlap another thread's
    /// in-flight call on this session. The lock spans the cached read as well, because reading the
    /// cache reference outside it is the unsafe-publication half of the same race — one thread can
    /// otherwise observe the reference before the set it points at is fully constructed.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// Thrown if another thread is currently inside an operation on this session.
    /// </exception>
    /// <exception cref="ObjectDisposedException">Thrown if the session has been disposed.</exception>
    internal bool SupportsMechanism(CKM mechanism)
    {
        using var _ = AcquireExclusive();
        return IsMechanismListed(mechanism);
    }

    /// <summary>
    /// Returns true if the token in this session's slot supports <paramref name="mechanism"/> for every
    /// operation in <paramref name="requiredFlags"/> (<c>CKF_ENCRYPT</c>, <c>CKF_DECRYPT</c>, ...): it is in
    /// the mechanism list, and its C_GetMechanismInfo flags include them. A token can list a mechanism for
    /// some operations only, e.g. <c>CKM_AES_KEY_WRAP_KWP</c> for C_WrapKey but not C_Encrypt. When
    /// C_GetMechanismInfo fails, the flags are unknown and the listing alone decides, as for
    /// <see cref="SupportsMechanism(CKM)"/>. Results are cached per mechanism.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Thrown if another thread is currently inside an operation on this session.
    /// </exception>
    /// <exception cref="ObjectDisposedException">Thrown if the session has been disposed.</exception>
    internal bool SupportsMechanism(CKM mechanism, ulong requiredFlags)
    {
        using var _ = AcquireExclusive();

        if (!IsMechanismListed(mechanism))
            return false;

        _mechanismFlags ??= [];
        if (!_mechanismFlags.TryGetValue(mechanism, out ulong? flags))
        {
            CKR rv = _pkcs11Library.C_GetMechanismInfo(_slotId, mechanism, out CK_MECHANISM_INFO info);
            flags = rv == CKR.CKR_OK ? (ulong)info.Flags : null;
            _mechanismFlags[mechanism] = flags;
        }
        return flags is not { } known || (known & requiredFlags) == requiredFlags;
    }

    // The caller holds the busy lock. The list is the token's, read from the slot the session was opened on: the
    // session knows it, so no C_GetSessionInfo asks for it.
    private bool IsMechanismListed(CKM mechanism)
    {
        if (_supportedMechanisms is null)
        {
            CKR rv = _pkcs11Library.C_GetMechanismList(_slotId, [], out NativeCULong count);
            if (rv != CKR.CKR_OK || count.Value == 0)
            {
                _supportedMechanisms = [];
                return false;
            }

            CKM[] list = new CKM[(int)count.Value];
            rv = _pkcs11Library.C_GetMechanismList(_slotId, list, out count);
            // Only the first `count` entries were returned; the rest still hold default(CKM), which is a
            // real mechanism (CKM_RSA_PKCS_KEY_PAIR_GEN) the module never reported.
            _supportedMechanisms = rv == CKR.CKR_OK ? [.. list.AsSpan(0, (int)Math.Min(count.Value, (ulong)list.Length))] : [];
        }
        return _supportedMechanisms.Contains(mechanism);
    }

    /// <summary>
    /// Wraps an already-open PKCS#11 session handle.
    /// </summary>
    /// <param name="pkcs11Library">Low level PKCS#11 wrapper</param>
    /// <param name="slotId">
    /// The slot the session was opened on. Required: <c>CKM_PKCS5_PBKD2</c> picks its parameter layout
    /// from it, and a session that sent NSS softoken before 3.114 the wrong one would crash the process.
    /// </param>
    /// <param name="sessionId">PKCS#11 handle of session</param>
    /// <param name="loggerFactory">
    /// Logger factory inherited from the owning <see cref="Pkcs11Slot"/>/<see cref="Pkcs11Library"/>;
    /// <see langword="null"/> for no logging.
    /// </param>
    /// <param name="policy">
    /// The policy to enforce on this session; <see langword="null"/> means <see cref="CryptoPolicy.Recommended"/>.
    /// </param>
    internal Pkcs11SessionCore(LowLevelPkcs11Library pkcs11Library, NativeCULong slotId, ulong sessionId, ILoggerFactory? loggerFactory = null, ICryptoPolicy? policy = null)
        : this(pkcs11Library, slotId, OwnSession(pkcs11Library, sessionId), loggerFactory, policy)
    {
    }

    /// <summary>
    /// Takes ownership of an open session's <paramref name="sessionHandle"/>: if construction throws, the
    /// handle is disposed and the session closed, so it can never be left open with no owner.
    /// </summary>
    internal Pkcs11SessionCore(LowLevelPkcs11Library pkcs11Library, NativeCULong slotId, Pkcs11SessionHandle sessionHandle, ILoggerFactory? loggerFactory = null, ICryptoPolicy? policy = null)
        : this(pkcs11Library, slotId, sessionHandle, Pkcs11Library.LoggerFrom(loggerFactory), policy, new ModuleBehaviorState(), lockState: null, loan: null)
    {
    }

    /// <summary>
    /// Takes ownership of an open session's <paramref name="sessionHandle"/>, logging to the library's
    /// <paramref name="logger"/>: if construction throws, the handle is disposed and the session closed.
    /// </summary>
    internal Pkcs11SessionCore(LowLevelPkcs11Library pkcs11Library, NativeCULong slotId, Pkcs11SessionHandle sessionHandle, ILogger logger, ICryptoPolicy? policy,
        ModuleBehaviorState behavior)
        : this(pkcs11Library, slotId, sessionHandle, logger, policy, behavior, lockState: null, loan: null)
    {
    }

    // Owns the handle unless loan is set (a borrower), and then shares lockState, the anchor's.
    private Pkcs11SessionCore(LowLevelPkcs11Library pkcs11Library, NativeCULong slotId, Pkcs11SessionHandle sessionHandle,
        ILogger logger, ICryptoPolicy? policy, ModuleBehaviorState behavior, LockState? lockState, AnchorLoan? loan)
    {
        _behavior = behavior;
        ArgumentNullException.ThrowIfNull(sessionHandle);
        _sessionHandle = sessionHandle;
        _isAnchorSide = sessionHandle.IsAnchor;
        _isReadWrite = sessionHandle.IsReadWrite;
        _lockState = lockState ?? new LockState();
        _busyLock = _lockState.Lock;
        _loan = loan;
        if (loan is not null)
        {
            _sessionObjects = [];
            _abandonedAtBorrow = _lockState.OperationsAbandoned;
        }
        try
        {
            if (sessionHandle.IsInvalid)
                throw new ArgumentException("Invalid handle specified", nameof(sessionHandle));
            ArgumentNullException.ThrowIfNull(pkcs11Library);

            // Runs consumer code (the logger), which may throw.
            ArgumentNullException.ThrowIfNull(logger);
            _logger = logger;
            Log.SessionTrace(_logger, (ulong)sessionHandle.SessionId, "ctor");

            _basePolicy = policy ?? CryptoPolicy.Recommended;
            _effectivePolicy = _basePolicy;
            _pkcs11Library = pkcs11Library;
            _slotId = slotId;
            _record = TokenLoginRegistry.Of(pkcs11Library.Module).For(slotId);
        }
        catch
        {
            // A borrower never closes the anchor it was lent, not even when it fails to be built.
            if (loan is null)
                sessionHandle.Dispose();
            throw;
        }
    }

    private static Pkcs11SessionHandle OwnSession(LowLevelPkcs11Library pkcs11Library, ulong sessionId)
    {
        ArgumentNullException.ThrowIfNull(pkcs11Library);
        if (sessionId == CK.CK_INVALID_HANDLE)
            throw new ArgumentException("Invalid handle specified", nameof(sessionId));
        return new Pkcs11SessionHandle(pkcs11Library, (NativeCULong)sessionId);
    }

    /// <summary>
    /// Cancels in-flight cryptographic operations on this session, identified by the
    /// flags bitmask (e.g. CKF_ENCRYPT | CKF_DECRYPT). The session itself remains
    /// open; only the targeted operations are unwound (PKCS#11 v3.0 §5.6.8).
    /// </summary>
    /// <param name="flags">Bitmask of operations to cancel.</param>
    /// <exception cref="Pkcs11NotSupportedException">The bound interface has no C_SessionCancel (<see cref="LowLevelPkcs11Library.ApiSet"/>), so nothing was sent.</exception>
    /// <exception cref="Pkcs11Exception">Propagated from C_SessionCancel.</exception>
    public void CancelOperations(ulong flags)
    {
        using var _ = AcquireExclusive();

        _pkcs11Library.ThrowIfNotSupported(Pkcs11ApiSet.SessionCancel, OpSessionCancel);
        Log.SessionCancelOperations(_logger, (ulong)_sessionId, flags);

        CKR rv = _pkcs11Library.C_SessionCancel(_sessionId, (NativeCULong)flags);
        ThrowIfError(rv, OpSessionCancel);
    }

    /// <summary>
    /// Operations (<c>CKF_SIGN</c>, <c>CKF_DECRYPT</c>, ...) begun on this session and not yet ended. Kept
    /// here rather than in <see cref="OperationScope"/>: a <see langword="using"/> struct local is read-only, so the
    /// scope could not record anything in itself. The session lease makes this field exclusive.
    /// </summary>
    private ulong _operationsInProgress;

    /// <summary>
    /// Operations this session abandoned after an error without being able to cancel them (no
    /// <c>C_SessionCancel</c> before v3.0): the module may still hold them active. Cleared by the next
    /// successful <c>C_*Init</c> of the same kind.
    /// </summary>
    /// <remarks>
    /// Shared with a borrower: an operation one leaves behind stays with the session, so it stays with the next
    /// borrower of the anchor too.
    /// </remarks>
    private ref ulong _operationsAbandoned => ref _lockState.OperationsAbandoned;

    /// <summary>
    /// Ends whatever operations it saw begin, on any exit: an exception between <c>C_*Init</c> and the
    /// call that finishes the operation would otherwise leave it active, and every later
    /// <c>C_*Init</c> of that kind on the session would fail with <c>CKR_OPERATION_ACTIVE</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Usage: declare it after the <see cref="MechanismParameterScope"/>, so it is disposed first and the
    /// cancel runs while the mechanism's parameter block is still allocated. Report each
    /// <c>C_*Init</c> through <see cref="Begin"/>, and call <see cref="Completed"/> once the call that
    /// finishes the operation has returned. A return code other than <c>CKR_OK</c> or
    /// <c>CKR_BUFFER_TOO_SMALL</c> already ends an operation (PKCS#11 v3.2 §5.2), so the cancel only
    /// matters when this library's own code throws between two calls; one that finds nothing to cancel
    /// is expected.
    /// </para>
    /// <para>
    /// The cancel is <c>C_SessionCancel</c> (v3.0+). On a module without it the operation may stay
    /// active, so the session remembers it, and the next <c>C_*Init</c> of that kind that fails with
    /// <c>CKR_OPERATION_ACTIVE</c> says why instead of leaving the caller to guess.
    /// </para>
    /// </remarks>
    private readonly ref struct OperationScope : IDisposable
    {
        private readonly Pkcs11SessionCore _session;
        private readonly string _name;

        // What was in progress before this scope: an operation begun by a caller re-entering on this
        // thread is that caller's to end.
        private readonly ulong _outer;

        internal OperationScope(Pkcs11SessionCore session, string name)
        {
            _session = session;
            _name = name;
            _outer = session._operationsInProgress;
        }

        /// <summary>Checks a <c>C_*Init</c>'s return; on success, <paramref name="operation"/> is in progress.</summary>
        public void Begin(ulong operation, CKR rv, string initFunction)
        {
            _session.ThrowIfInitFailed(operation, rv, initFunction);
            _session._operationsInProgress |= operation;
        }

        /// <summary>Records that the call finishing <paramref name="operation"/> has returned.</summary>
        public void End(ulong operation) => _session._operationsInProgress &= ~operation;

        /// <summary>Records that every operation this scope began has ended.</summary>
        public void Completed() => _session._operationsInProgress = _outer;

        /// <summary>
        /// Records the end of a verify when <paramref name="rv"/> is a verdict (<see cref="CKR.CKR_OK"/> or
        /// <see cref="CKR.CKR_SIGNATURE_INVALID"/>); any other result leaves it in progress, for
        /// <see cref="Dispose"/> to cancel.
        /// </summary>
        /// <remarks>
        /// The spec has <c>C_Verify</c>, <c>C_VerifyFinal</c> and <c>C_VerifySignature*</c> end the operation
        /// whatever they return, but modules do not all agree: Kryoptic answers a signature of the wrong
        /// length with CKR_SIGNATURE_LEN_RANGE before it finalizes, and SoftHSM2 returns CKR_ARGUMENTS_BAD
        /// from C_Verify without ending it, either of which leaves the next C_VerifyInit with
        /// CKR_OPERATION_ACTIVE. Cancelling an operation the module did end costs one
        /// <c>C_SessionCancel</c>, answered with CKR_OPERATION_NOT_INITIALIZED, which is ignored.
        /// </remarks>
        public void CompletedIfVerdict(CKR rv)
        {
            if (rv is CKR.CKR_OK or CKR.CKR_SIGNATURE_INVALID)
                Completed();
        }

        public void Dispose()
        {
            ulong unfinished = _session._operationsInProgress & ~_outer;
            _session._operationsInProgress = _outer;
            try
            {
                if (unfinished != 0)
                    _session.CancelAbandoned(unfinished, _name);
            }
            finally
            {
                // A refusal belongs to this operation only: never to one a later cancel finds.
                _session._contextFailure = ContextFailure.None;
            }
        }
    }

    private OperationScope BeginOperation(string name) => new(this, name);

    private void ThrowIfInitFailed(ulong operation, CKR rv, string initFunction)
    {
        if (rv == CKR.CKR_OK)
        {
            _operationsAbandoned &= ~operation;
            return;
        }
        if (rv == CKR.CKR_OPERATION_ACTIVE && (_operationsAbandoned & operation) != 0)
        {
            const string Abandoned = "An earlier operation of this kind on this session failed partway through, and " +
                "this module cannot cancel it (it has no C_SessionCancel), so it is still active. ";
            throw new Pkcs11UnclassifiedException(rv, initFunction, _loan is null
                ? Abandoned + "Open a new session."
                : Abandoned + "This session is the login's own, lent because the token allows no other, so the " +
                    "operation stays with it: dispose the login's sessions and the login, and log in again.");
        }
        ThrowIfError(rv, initFunction);
    }

    /// <summary>
    /// Cancels operations abandoned on an exception. Never throws: it runs while that exception unwinds,
    /// and must not replace it.
    /// </summary>
    private void CancelAbandoned(ulong operations, string operationName)
    {
        // A lost session has nothing to cancel, and the module would only answer the loss again.
        if (_lostTo != CKR.CKR_OK)
            return;

        CKR rv;
        try
        {
            rv = _pkcs11Library.C_SessionCancel(_sessionId, (NativeCULong)operations);
        }
        catch (ObjectDisposedException)
        {
            return; // the library is gone, and the session with it
        }

        ContextFailure contextFailure = _contextFailure;
        _contextFailure = ContextFailure.None;
        switch (rv)
        {
            case CKR.CKR_OK:
            case CKR.CKR_OPERATION_NOT_INITIALIZED: // the error that started the unwind had already ended it
                return;
            case CKR.CKR_FUNCTION_NOT_SUPPORTED:
                if (contextFailure == ContextFailure.PinIncorrect)
                    operations = EndWithLengthQuery(operations);
                if (operations != 0 && contextFailure != ContextFailure.None)
                    operations = CloseToEnd(operations, operationName);
                _operationsAbandoned |= operations;
                return;
            default:
                _operationsAbandoned |= operations;
                Log.SessionCancelFailed(_logger, (ulong)_sessionId, operationName, rv);
                return;
        }
    }

    /// <summary>
    /// Ends a sign or decrypt whose own context login the token answered <c>CKR_PIN_INCORRECT</c>, on a module without
    /// <c>C_SessionCancel</c> (before v3.0): PKCS#11 v3.2 section 4.10 has the operation then carry on "as if C_Login
    /// had not been called", so a call that finishes it answers <c>CKR_USER_NOT_LOGGED_IN</c>, which ends it (section
    /// 5.2). Returns the operations still active.
    /// </summary>
    /// <remarks>
    /// Only a length query is sent (<c>pSignature</c> / <c>pData</c> = <c>NULL_PTR</c>), on empty input, which never
    /// produces a signature or a plaintext. A module may answer it with a length and <c>CKR_OK</c> (a query needs no
    /// authentication, and OpenSC checks only when the card is asked to sign), which leaves the operation active: the
    /// full call is never sent, since a module whose context login only re-checks the user's PIN would then sign, on
    /// a card whose signature counter or one-time key leaf it spends. Only <c>CKR_USER_NOT_LOGGED_IN</c> (or the session
    /// gone) is taken as ending it; any other answer leaves it for <see cref="CloseToEnd"/>.
    /// </remarks>
    private ulong EndWithLengthQuery(ulong operations)
    {
        try
        {
            if ((operations & CKF.CKF_SIGN) != 0
                && EndedByUnauthenticatedCall(_pkcs11Library.C_Sign(_sessionId, [], [], lengthOnly: true, out _)))
            {
                operations &= ~CKF.CKF_SIGN;
            }
            if ((operations & CKF.CKF_DECRYPT) != 0
                && EndedByUnauthenticatedCall(_pkcs11Library.C_Decrypt(_sessionId, [], [], lengthOnly: true, out _)))
            {
                operations &= ~CKF.CKF_DECRYPT;
            }
        }
        catch (ObjectDisposedException)
        {
            return 0; // the library is gone, and the session with it
        }
        return operations;
    }

    // Whether a length query's answer ended the operation: CKR_USER_NOT_LOGGED_IN, which section 4.10 gives for it, or
    // the session gone. Any other answer (CKR_DEVICE_ERROR, CKR_ARGUMENTS_BAD, which some modules give without ending
    // anything) is no proof: the operation is taken as still active, and its session closed (CloseToEnd).
    private static bool EndedByUnauthenticatedCall(CKR rv) => rv == CKR.CKR_USER_NOT_LOGGED_IN || IsSessionLoss(rv);

    /// <summary>
    /// Ends <paramref name="operations"/>, left active unauthenticated by a failed context login on a module without
    /// <c>C_SessionCancel</c>, by closing this session (<c>C_CloseSession</c> ends every operation on it, with no
    /// output), which is then lost: every later call on it is refused, saying so. A session lent by a login is the
    /// login's own, which only the login closes: its operations stay abandoned, and the next <c>C_*Init</c> of their kind
    /// says what to do. Returns the operations still active.
    /// </summary>
    private ulong CloseToEnd(ulong operations, string operationName)
    {
        if (_loan is not null || _isAnchorSide || _sessionHandle is null)
            return operations;
        _lostTo = CKR.CKR_SESSION_CLOSED;
        _closedToEndOperation = true;
        Log.Quietly(() => Log.SessionClosedToEndOperation(_logger, (ulong)_sessionId, operationName));
        // The operation's lease holds a reference on the handle: its one C_CloseSession runs when that lets go.
        _sessionHandle.Dispose();
        return 0;
    }

    // Set by CloseToEnd: the session was closed by the library, not lost, which ThrowIfLost says. Under the lease.
    private bool _closedToEndOperation;

    /// <summary>
    /// The code with which the module said this session is gone, or <see cref="CKR.CKR_OK"/> while it is not.
    /// Written and read under <see cref="_busyLock"/>.
    /// </summary>
    private CKR _lostTo = CKR.CKR_OK;

    /// <summary>
    /// The code with which the module said this session is gone, or <see cref="CKR.CKR_OK"/>: for the login record, which
    /// reads it once a call on the session failed. Read without the session's lock: a loss is written once, never undone.
    /// </summary>
    internal CKR LostTo => _lostTo;

    /// <summary>
    /// Whether <paramref name="rv"/> says this session no longer exists on the module: a code with
    /// <see cref="Pkcs11ErrorTraits.InvalidatesSession"/> in <see cref="ExceptionMapper.Table"/>, which are
    /// <c>CKR_SESSION_CLOSED</c> or <c>CKR_SESSION_HANDLE_INVALID</c> (this session is closed),
    /// <c>CKR_DEVICE_REMOVED</c> or <c>CKR_TOKEN_NOT_PRESENT</c> (its token is gone), or
    /// <c>CKR_CRYPTOKI_NOT_INITIALIZED</c> (the module was finalized under it, by another component of the process that
    /// shares it: <c>C_Finalize</c> closes every session, and its logins with them).
    /// </summary>
    /// <remarks>
    /// Other failures, <c>CKR_DEVICE_ERROR</c>, <c>CKR_FUNCTION_FAILED</c> and <c>CKR_GENERAL_ERROR</c> among
    /// them, leave the session as it was: it may still be open and logged in, and treating it as lost would
    /// leave it so until <c>C_Finalize</c>.
    /// </remarks>
    internal static bool IsSessionLoss(CKR rv) => ExceptionMapper.Has(rv, Pkcs11ErrorTraits.InvalidatesSession);

    /// <summary>
    /// The session's own guard-clause: records a loss (<see cref="ObserveSessionLoss"/>) before throwing, so the
    /// session stops sending its number, which the module may give to a session opened since.
    /// </summary>
    private void ThrowIfError(CKR rv, string method)
    {
        if (rv == CKR.CKR_OK)
            return;
        throw Failure(rv, method);
    }

    /// <summary>The exception for <paramref name="rv"/>, built after recording a loss, for a literal <c>throw</c>.</summary>
    /// <remarks>
    /// <c>CKR_SESSION_READ_ONLY</c> on a session opened read-only says how to fix it: a slot or login session is
    /// read-only unless opened with <see cref="SessionAccess.ReadWrite"/>, which is easy to miss from the code alone.
    /// </remarks>
    private Pkcs11Exception Failure(CKR rv, string method)
    {
        ObserveSessionLoss(rv, method);
        return rv == CKR.CKR_SESSION_READ_ONLY && !_isReadWrite
            ? Pkcs11Exception.Create(rv, method,
                "The session is read-only; open it with SessionAccess.ReadWrite to create, change or destroy token objects.")
            : Pkcs11Exception.Create(rv, method);
    }

    /// <summary>
    /// On the first return code that says the session is gone, stops the session from sending its number again.
    /// </summary>
    /// <remarks>
    /// <para>
    /// After a module closes a session, it may hand the same number to one opened since, by this application or
    /// another part of it. Sending the old number then acts on that session: a <c>C_Logout</c> logs out every
    /// session the application has on the token (login state is per application, not per session), and a
    /// <c>C_CloseSession</c> closes someone else's session. So from here on:
    /// </para>
    /// <list type="bullet">
    /// <item>every later call on this session fails before reaching the module, with the same code;</item>
    /// <item>disposal sends no <c>C_Logout</c>, and no <c>C_SessionCancel</c> for an abandoned operation;</item>
    /// <item>for <c>CKR_SESSION_CLOSED</c> and <c>CKR_SESSION_HANDLE_INVALID</c>, no <c>C_CloseSession</c> either:
    /// the module has said the session is closed; nor for <c>CKR_CRYPTOKI_NOT_INITIALIZED</c>: another component
    /// finalized the module, which closed every session, and once it is initialized again the number may be a session
    /// of that component's;</item>
    /// <item>for <c>CKR_DEVICE_REMOVED</c> and <c>CKR_TOKEN_NOT_PRESENT</c>, one <c>C_CloseSession</c>, now rather
    /// than at disposal. These do not say the module closed the session itself (on a network HSM they can be
    /// transient), and a session left open could stay logged in until <c>C_Finalize</c>; closing at once, as soon
    /// as the current operation lets go of the handle, leaves the least time for the number to be reused.</item>
    /// </list>
    /// <para>
    /// This is a design choice rather than a spec requirement: PKCS#11 v3.2 does not say that a module closes every
    /// session after <c>CKR_DEVICE_REMOVED</c>. Only this session object learns of the loss; another session on the
    /// same token finds out from its own next call.
    /// </para>
    /// <para>
    /// The anchor session of a token login (<see cref="TokenLoginRecord"/>) lost ends that login
    /// (<see cref="TokenLoginRecord.MarkEnded"/>): every holder goes inactive, no <c>C_Logout</c> is sent for them,
    /// and the next login starts afresh. <c>CKR_USER_NOT_LOGGED_IN</c> is not a loss and ends nothing. A borrower that
    /// sees the loss reports it for the anchor it was lent, which the record closes; it does not close it itself.
    /// </para>
    /// </remarks>
    private void ObserveSessionLoss(CKR rv, string method)
    {
        if (!IsSessionLoss(rv) || _lostTo != CKR.CKR_OK || _sessionHandle is null)
            return;

        _lostTo = rv;
        // A loss that is not the token's going (CKR_SESSION_CLOSED, CKR_SESSION_HANDLE_INVALID,
        // CKR_CRYPTOKI_NOT_INITIALIZED) says the session is closed already.
        if (!ExceptionMapper.Has(rv, Pkcs11ErrorTraits.TokenGone))
        {
            Log.SessionClosedByModule(_logger, (ulong)_sessionId, method, rv);
            _sessionHandle.MarkClosedByModule();
        }
        else
        {
            Log.SessionTokenLost(_logger, (ulong)_sessionId, method, rv);
        }

        // A borrower reports the loss for its lender: the session lost is the login's anchor, which only the record
        // closes, and EndLogin ends the login only for that core. Ending it marks this loan ended, so every later call
        // here is refused.
        if (_loan is { } loan)
        {
            _record.AnchorLost(loan.Anchor, rv);
            return;
        }

        // An operation's lease holds a reference on the handle, so the release (and, for a removed token, its one
        // C_CloseSession) runs when that operation lets go, still under the session lock.
        _sessionHandle.Dispose();

        // The anchor of the token's login lost: the login went with it, so the record ends it now and
        // a new login starts afresh. Last, since ending it disposes this session. Lock order holds: this anchor's lock,
        // then the record's lock.
        if (_isAnchorSide)
            _record.AnchorLost(this, rv);
    }

    /// <summary>Refuses a call on a session the module has said is gone, before it reaches the module.</summary>
    private void ThrowIfLost(string? caller)
    {
        if (_lostTo == CKR.CKR_OK)
            return;

        string method = caller ?? "<unknown>";
        string message = _closedToEndOperation
            ? $"{method}: this session was closed to end an operation whose context login (CKA_ALWAYS_AUTHENTICATE) " +
                "failed, which the module could not cancel (it has no C_SessionCancel) and which must not be finished " +
                "unauthenticated. Open a new session."
            : $"{method}: this session was lost ({_lostTo}) and can no longer be used. Open a new session.";
        throw ExceptionMapper.Has(_lostTo, Pkcs11ErrorTraits.TokenGone)
            ? new Pkcs11TokenException(_lostTo, method, message) { Origin = Pkcs11ErrorOrigin.Library }
            : new Pkcs11SessionException(_lostTo, method, message) { Origin = Pkcs11ErrorOrigin.Library };
    }

    /// <summary>
    /// Sends <c>C_Logout</c> on this session, which logs the application out of the token in every one of
    /// its sessions; meant for the anchor session of the token's login record (see
    /// <see cref="TokenLoginRecord"/>).
    /// </summary>
    /// <exception cref="Pkcs11Exception">Propagated from <c>C_Logout</c>.</exception>
    internal void SendLogout()
    {
        using var _ = AcquireForRecord();

        Log.SessionTrace(_logger, (ulong)_sessionId, "Logout");
        Log.LoggingOutSession(_logger, (ulong)_sessionId);

        CKR rv = _pkcs11Library.C_Logout(_sessionId);
        ThrowIfError(rv, OpLogout);
    }

    /// <summary>
    /// Legacy function which should throw CKR_FUNCTION_NOT_PARALLEL
    /// </summary>
    public void GetFunctionStatus()
    {
        using var _ = AcquireExclusive();

        Log.SessionTrace(_logger, (ulong)_sessionId, "GetFunctionStatus");

        CKR rv = _pkcs11Library.C_GetFunctionStatus(_sessionId);
        ThrowIfError(rv, OpGetFunctionStatus);
    }

    /// <summary>
    /// Legacy function which should throw CKR_FUNCTION_NOT_PARALLEL
    /// </summary>
    public void CancelFunction()
    {
        using var _ = AcquireExclusive();

        Log.SessionTrace(_logger, (ulong)_sessionId, "CancelFunction");

        CKR rv = _pkcs11Library.C_CancelFunction(_sessionId);
        ThrowIfError(rv, OpCancelFunction);
    }

    /// <summary>
    /// Rejects one descriptor driving both halves of a dual-mechanism operation when the token writes
    /// into it.
    /// </summary>
    /// <remarks>
    /// Sharing a descriptor is legal and safe in general: each mechanism marshals into its own block.
    /// The exception is a descriptor with output fields used for both halves of the same call — both
    /// absorb into the same managed buffer, so whichever runs last wins and the other result is lost
    /// with no error anywhere. Rejecting it up front costs nothing and the alternative is a wrong
    /// answer.
    /// </remarks>
    private static void ThrowIfOneDescriptorDrivesBothHalves(Mechanism first, Mechanism second, string secondParamName)
    {
        MechanismParameters? shared = first.Parameters;
        if (shared is null || !ReferenceEquals(shared, second.Parameters) || !shared.AbsorbsTokenOutput)
            return;

        throw new ArgumentException(
            $"The same {shared.GetType().Name} instance drives both mechanisms of this operation. The "
            + "token writes into it, and both halves would absorb into the same managed buffer, so one "
            + "of the two results would be silently discarded. Use a separate parameter object for "
            + "each mechanism.",
            secondParamName);
    }

    #region IDisposable

    /// <summary>
    /// Disposes object
    /// </summary>
    public void Dispose()
    {
        Log.Quietly(() => Log.SessionTrace(_logger, (ulong)_sessionId, "Dispose1"));

        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Disposes the session without waiting for its lock: at once when the lock is free (or held by this thread), else
    /// on a thread-pool thread, which closes it once the lock's holder lets go. For the login record, which may end a
    /// login holding its transition semaphore, or inside an operation, while the lock's holder waits for either.
    /// </summary>
    /// <remarks>
    /// A deferred close keeps the session open until then: on a token that allows one session, a login or
    /// <c>C_InitToken</c> in that window is refused (<c>CKR_SESSION_COUNT</c>, <c>CKR_SESSION_EXISTS</c>) as while any
    /// session is open, and succeeds once the operation that held the lock has ended.
    /// </remarks>
    /// <returns>The close: completed when it was done at once.</returns>
    internal Task DisposeWithoutWaiting()
    {
        if (_busyLock.TryEnter())
        {
            try
            {
                Dispose();
            }
            finally
            {
                _busyLock.Exit();
            }
            return Task.CompletedTask;
        }
        return Task.Run(() =>
        {
            try
            {
                Dispose();
            }
            catch (Exception ex) when (!Log.IsFatal(ex))
            {
                // Nothing to report it to on a pool thread; the session handle's own finalizer closes the session if
                // this did not.
                GC.KeepAlive(ex);
            }
        });
    }

    /// <summary>
    /// Disposes object
    /// </summary>
    /// <param name="disposing">Flag indicating whether managed resources should be disposed</param>
    private void Dispose(bool disposing)
    {
        Log.Quietly(() => Log.SessionTrace(_logger, (ulong)_sessionId, "Dispose2"));

        if (_loan is not null)
        {
            ReturnLoan(_loan);
            return;
        }

        // Releasing the handle issues C_CloseSession, so disposal has to hold the same lock every
        // native-touching method holds: session ids cross the P/Invoke boundary by value, and the
        // SafeHandle's ref-counting protects the handle object, not the session behind it. Without
        // this, a Dispose on one thread closes the session out from under a C_Sign in flight on
        // another — undefined behaviour at the boundary.
        //
        // It waits for the lock rather than going through AcquireExclusive, which throws on
        // cross-thread contention. Dispose usually runs from a `using` that is already unwinding,
        // where a throw would replace the exception that started the unwind with one about closing
        // a session — the same reason ReadOnlyDisposableList records its release failures instead
        // of throwing them. Waiting is bounded in practice: the lock is only ever held for the
        // length of one native call, and the sole nesting is _busyLock -> the library's session
        // tracker, never the reverse, so there is no ordering cycle to deadlock on. The lock is
        // reentrant, so disposing from inside an operation on this thread still closes.
        _busyLock.Enter();
        try
        {

            if (_disposed)
                return;

            // Managed cleanup — release the session handle (SafeHandle releases via C_CloseSession).
            if (disposing)
            {
                _sessionHandle?.Dispose();
                _sessionHandle = null!;
            }

            // No unmanaged resources owned by Session directly — Pkcs11SessionHandle owns the
            // session ID, and Pkcs11ModuleHandle (held transitively via _pkcs11Library) owns the
            // library module. Both are SafeHandles and run their own critical finalizers.
            _disposed = true;
        }
        finally
        {
            _busyLock.Exit();
        }
    }

    // NOTE: ~Session() finalizer intentionally removed.
    // Pkcs11SessionHandle is a SafeHandle (CriticalFinalizerObject) and runs its own critical
    // finalizer after regular finalizers, which is exactly the correct order for native-handle
    // cleanup.  The Pkcs11SessionHandle also holds a strong reference to LowLevelPkcs11Library,
    // keeping the library's Pkcs11ModuleHandle reachable for as long as any session handle lives.

    #endregion
}
