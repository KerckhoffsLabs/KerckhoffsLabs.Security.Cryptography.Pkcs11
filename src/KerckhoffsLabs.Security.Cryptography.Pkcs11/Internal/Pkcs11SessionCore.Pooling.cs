using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

// What a session pool (Pkcs11SessionPool) asks of a session handed back to it: whether the next borrower would find it
// as a freshly opened one.
internal sealed partial class Pkcs11SessionCore
{
    /// <summary>
    /// Why this session cannot be handed to another user as it is, or <see langword="null"/> when it can: it is open, not
    /// lost, no operation is left on it, no policy override or read-back is open on it, and nobody is using it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every operation of this library ends within the call that started it (<see cref="OperationScope"/>), so an
    /// operation still active here is one the module could not cancel after a failure (it has no
    /// <c>C_SessionCancel</c>): the next <c>C_*Init</c> of its kind would answer <c>CKR_OPERATION_ACTIVE</c>. Closing the
    /// session is the only way to end it, so the pool closes it rather than hand it on.
    /// </para>
    /// <para>
    /// A policy override (<see cref="UsePolicy"/>) is the session's, not the caller's: one left open would loosen the policy
    /// for the next borrower, who never asked for it. A busy session is one a caller still uses after handing it back,
    /// which is their bug; it is never handed on either.
    /// </para>
    /// </remarks>
    internal string? ReasonNotReusable()
    {
        if (_disposed)
            return "it was disposed";
        if (_loan is { IsEnded: true } or { IsReclaimed: true })
            return "the login whose own session it was lent ended";
        if (!_busyLock.TryEnter())
            return "it is still in use";
        try
        {
            if (_lostTo != CKR.CKR_OK)
                return $"the module reported it gone ({_lostTo})";
            if (_sessionHandle is null || _sessionHandle.IsClosed)
                return "it is closed";
            if ((_operationsAbandoned | _operationsInProgress) != 0)
                return "an operation the module could not cancel is still active on it";
            if (_readBack is not null)
                return "a read-back is still open on it";
            lock (_policyLock)
            {
                if (_policyLeases.Count > 0)
                    return "a policy override (UsePolicy) is still open on it";
            }
            return null;
        }
        finally
        {
            _busyLock.Exit();
        }
    }
}
