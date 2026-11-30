using Microsoft.Extensions.Logging;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

// Operation tracking: the operations in flight on the token, by epoch, that a login or logout waits for.
internal sealed partial class TokenLoginRecord
{
    // The writes of the thread's depth: static, as the depth is the thread's, across all records.
    private static void EnterOperationOnThread() => t_operationsOnThread++;

    private static void ExitOperationOnThread() => t_operationsOnThread--;

    /// <summary>
    /// Counts an operation that relies on the login until the returned ticket is disposed: the final logout waits for
    /// it (see the class remarks). Never waits, never allocates. Dispose it on the thread that took it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Not counted: an operation on the thread that holds the transition semaphore (the record's own sends, which no
    /// logout can race, as a logout needs that semaphore), and one that starts while the login is ending (its last
    /// holder gone): such an operation finds private handles refused, so the logout need not wait for it.
    /// </para>
    /// <para>
    /// Nor counted again: an operation nested in one this thread is already inside on this record (a key's own lease,
    /// then the session operation's, then the key-strength read's). It only deepens the thread's depth: the outer one
    /// already counts on the gate, holds its epoch and fixed the login stamp, and it ends after the nested one, as
    /// every lease is given back in the reverse of the order taken. No lock, no epoch entry.
    /// </para>
    /// <para>
    /// The ticket is a value, so it can be copied; giving it back is decided by this record's per-thread state, not by
    /// the copy, so a second copy given back does nothing (see <see cref="OperationTicket"/>).
    /// </para>
    /// </remarks>
    public OperationTicket EnterOperation()
    {
        if (Volatile.Read(ref _transitionOwner) == Environment.CurrentManagedThreadId)
            return default;

        OperationsOnThread onThread = _onThread.Value;
        if (onThread.Depth > 0)
        {
            int depth = onThread.Depth + 1;
            _onThread.Value = onThread with { Depth = depth };
            return OperationTicket.Nested(this, depth);
        }

        bool counted;
        int epoch;
        long ticket;
        LoginStamp stamp;
        lock (_lock)
        {
            counted = !_ending;
            if (counted)
                _activeOperations++;
            epoch = _operationEpoch;
            _operationsByEpoch[epoch] = _operationsByEpoch.GetValueOrDefault(epoch) + 1;
            stamp = StampLocked();
            ticket = ++_operationTickets;
        }
        _onThread.Value = new OperationsOnThread(1, stamp, ticket);
        EnterOperationOnThread();
        return OperationTicket.Outer(this, counted, epoch, ticket);
    }

    // Under the transition semaphore, before a first login: with operations in flight on the token's sessions, starts a
    // new epoch and returns the one they began in or before, for the login to wait for; null when none is in flight.
    private int? StartOperationEpoch()
    {
        lock (_lock)
            return _operationsByEpoch.Count == 0 ? null : _operationEpoch++;
    }

    // Outside the transition semaphore: waits until every operation that began in epoch or an epoch before it has ended.
    // Bounded by those operations alone: one that starts later is in a later epoch.
    private void WaitForOperationsBefore(int epoch)
    {
        WhileWaitingForOperations?.Invoke();
        while (true)
        {
            Task ended;
            lock (_lock)
            {
                bool any = false;
                foreach (int began in _operationsByEpoch.Keys)
                    any |= began <= epoch;
                if (!any)
                    return;
                _operationsEnded ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                ended = _operationsEnded.Task;
            }
            ended.Wait();
        }
    }

    // The end of an operation: the last counted one to end sends a logout left pending, and the logout of a login left
    // on the token.
    private void ExitOperation(bool counted, int epoch)
    {
        ExitOperationOnThread();

        TakenAnchor? taken = null;
        bool logOutLeftBehind = false;
        ILogger logger;
        lock (_lock)
        {
            // The last operation of its epoch: a first login waiting for it looks again.
            if (--_operationsByEpoch[epoch] == 0)
            {
                _operationsByEpoch.Remove(epoch);
                _operationsEnded?.TrySetResult();
                _operationsEnded = null;
            }
            if (!counted)
                return;

            _activeOperations--;
            if (_activeOperations == 0)
            {
                if (_pendingLogout is { } generation)
                {
                    _pendingLogout = null;
                    taken = TakeAnchorForLogoutLocked(generation);
                    SignalIfNoLogoutLocked();
                }
                logOutLeftBehind = _leftBehindLogoutPending;
                _leftBehindLogoutPending = false;
            }
            logger = _logger;
        }

        if (taken is { } logout)
            LogOut(logout, logger);
        if (logOutLeftBehind)
            UnderTransitionOrPost(LogOutLeftBehind);
    }

    // Gives back an outer operation's ticket: only while it is still this thread's outer operation on this record.
    private void ExitOuterOperation(bool counted, int epoch, long ticket)
    {
        OperationsOnThread onThread = _onThread.Value;
        if (onThread.Depth == 0 || onThread.Ticket != ticket)
            return; // Given back already: a copy of the ticket.
        // Nested operations still open under this one (given back out of order) end with it: their tickets then find
        // the depth below theirs and do nothing.
        _onThread.Value = onThread with { Depth = 0 };
        ExitOperation(counted, epoch);
    }

    // Gives back a nested operation's ticket, taken at depth: shallows the thread's depth to below it.
    private void ExitNestedOperation(int depth)
    {
        OperationsOnThread onThread = _onThread.Value;
        int now = onThread.Depth;
        // The outer operation is still open, so the depth is 1 or more here: 0 means this is given back after its outer
        // operation, a bug in the library that ended the outer operation's count under it.
        if (now == 0)
        {
            throw new InvalidOperationException(
                "A nested operation's ticket must be given back on the thread that took it, before the operation it is nested in.");
        }
        if (now >= depth)
            _onThread.Value = onThread with { Depth = depth - 1 };
        // Below depth: given back already, a copy of the ticket.
    }

    /// <summary>
    /// An operation's count on the record's gate (<see cref="EnterOperation"/>), given back by <see cref="Dispose"/> on
    /// the thread that took it. A value, so a lease holds it without allocating.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Copy-safe: whether giving it back does anything is decided by the record's state for this thread, not by the
    /// ticket. An outer ticket gives the gate back only while it is still the thread's outer operation (its ticket
    /// number); a nested one shallows the depth only while the depth reaches its own. So a copy given back a second
    /// time, after its operation ended, does nothing, and the gate is never given back twice: a final logout cannot
    /// run under an operation still in flight.
    /// </para>
    /// <para>
    /// <see langword="default"/> counts nothing (an operation on the thread holding the transition semaphore).
    /// </para>
    /// </remarks>
    internal readonly struct OperationTicket : IDisposable
    {
        private readonly TokenLoginRecord? _record;
        private readonly long _ticket;
        private readonly int _epoch;
        private readonly int _thread;
        private readonly int _depth;
        private readonly bool _counted;

        private OperationTicket(TokenLoginRecord record, long ticket, int epoch, int depth, bool counted)
        {
            _record = record;
            _ticket = ticket;
            _epoch = epoch;
            _depth = depth;
            _counted = counted;
            _thread = Environment.CurrentManagedThreadId;
        }

        internal static OperationTicket Outer(TokenLoginRecord record, bool counted, int epoch, long ticket)
            => new(record, ticket, epoch, depth: 1, counted);

        internal static OperationTicket Nested(TokenLoginRecord record, int depth)
            => new(record, ticket: 0, epoch: 0, depth, counted: false);

        /// <summary>Whether this ticket counts on a record's gate, as the outer operation (not nested, not <see langword="default"/>).</summary>
        internal bool IsOuter => _record is not null && _depth == 1;

        public void Dispose() => Release();

        /// <summary>
        /// Gives the count back: what <see cref="Dispose"/> does, for a lease that releases the ticket at its place
        /// among the other things it gives back rather than at the end of a <c>using</c>.
        /// </summary>
        // A ticket given back on another thread would unbalance the per-thread operation depth and stamp the next
        // operation with a stale login: that is a bug in the library, refused loudly rather than absorbed.
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Major Code Smell", "S3877:Exceptions should not be thrown from unexpected methods",
            Justification = "Disposal on a foreign thread, or of a nested ticket after its outer one, is an internal invariant violation, never caller-reachable.")]
        internal void Release()
        {
            if (_record is null)
                return;
            if (Environment.CurrentManagedThreadId != _thread)
            {
                throw new InvalidOperationException(
                    "An operation's count on the token's gate must be given back on the thread that took it.");
            }
            if (_depth == 1)
                _record.ExitOuterOperation(_counted, _epoch, _ticket);
            else
                _record.ExitNestedOperation(_depth);
        }
    }

    // The operations a thread is inside on a record: how deep, and the outermost one's login stamp and ticket number.
    private readonly record struct OperationsOnThread(int Depth, LoginStamp Stamp, long Ticket);
}
