# Sharing a token between threads

A PKCS#11 session runs one operation at a time, and a `Pkcs11Session` serializes the calls made through it: two
threads that sign through one session take turns. To sign, verify or decrypt from several threads at once, give
each its own session. `Pkcs11SessionPool` does that for you: it keeps a bounded set of sessions of one login, lends
one per operation, and takes it back.

The examples use the namespaces `KerckhoffsLabs.Security.Cryptography.Pkcs11` and `.Algorithms`.

## A pool-bound adapter

The shortest way is a BCL-shaped adapter made with the pool. It is as safe to share between threads as the BCL type
it stands for: each call rents a session, runs on it, and returns it.

[!code-csharp[](../../samples/KerckhoffsLabs.Security.Cryptography.Pkcs11.Examples/Sessions/SessionPoolExamples.cs#SignFromManyThreads)]

Never hardcode the PIN: `readPin` reads it from your secret store each time it is called, and returns a new
`SecurePin`.

The adapters follow how the runtime itself shares cryptographic objects between threads:

| Adapter | Pool constructor | Why |
|---|---|---|
| `RSAPkcs11`, `ECDsaPkcs11`, `MLDsaPkcs11`, `SlhDsaPkcs11` | `(key, pool)` | Their BCL types keep no state between calls, and are used from many threads. |
| `HMACPkcs11`, `AesGcmPkcs11`, `AesCcmPkcs11`, `ChaCha20Poly1305Pkcs11`, the other symmetric and hash adapters | none | Their BCL types (`HMAC`, `AesGcm`) keep the state of one computation, and are not thread-safe either: make one per computation, on a lease. |
| `DSAPkcs11`, `ECDiffieHellmanPkcs11`, `MLKemPkcs11` | none | Use them on a lease. |

## A lease

For anything else, rent a session yourself. A `Pkcs11SessionLease` holds one session of the pool until it is
disposed; `Bind` gives a key, opened through any session of the same login, that runs its calls on the leased
session and is disposed with the lease.

[!code-csharp[](../../samples/KerckhoffsLabs.Security.Cryptography.Pkcs11.Examples/Sessions/SessionPoolExamples.cs#MacOnALease)]

Always dispose a lease, in a `using`. An operation left unfinished on its session, a policy override left open, or a
session the lease disposed, closes the session at its return: the pool never lends a session in the middle of
something.

## Creating a pool

| | |
|---|---|
| `login.CreateSessionPool(options)` | Sessions of a login, read/write where the token allows it. The pool shares the login: it stays logged in until both the pool and every other share are disposed. |
| `slot.CreateSessionPool(options)` | Sessions without a login, read-only by default: public objects and the token's public services (NSS's crypto token, a verifier that only holds public keys). |

`Pkcs11SessionPoolOptions`:

| Option | Default | |
|---|---|---|
| `MaxSessions` | `Environment.ProcessorCount` | The most sessions the pool opens. The token's own limit caps it: `ulMaxSessionCount`, and `ulMaxRwSessionCount` for a read/write pool, when the token reports them. A token that reports nothing and answers `CKR_SESSION_COUNT` makes the pool keep the sessions it has, and log a warning. |
| `WaitTimeout` | 30 seconds | How long a rent waits for a session to come back before it throws `TimeoutException`. `Timeout.InfiniteTimeSpan` waits forever. Each `Rent` and `RentAsync` also takes its own timeout and a `CancellationToken`. |
| `Access` | the login's default | `SessionAccess.ReadOnly` or `ReadWrite`. |
| `LoginCredential` | none | How to log in again if the token drops the login. Only for a normal-user login. |

Sessions are opened as they are first needed, not when the pool is made.

## When something goes wrong

The pool decides whether to lend a returned session again from what the session saw and from what you report:

- A session the module reported gone (`CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_CLOSED`, `CKR_DEVICE_REMOVED`, …)
  is closed, and the next rent opens another.
- `lease.ReportFailure(ex)` records the [traits](error-handling.md) of an exception thrown while the lease was held.
  `InvalidatesSession` or `TokenGone` closes the session at its return. `InvalidatesLogin` makes the pool ask the
  token whether the login is still there: if it is not, the pool logs in again with its `LoginCredential` and closes
  the sessions of the old login as they come back; without a credential, every later rent fails with
  `Pkcs11LoginEndedException`, and a new pool has to be made from a new login. `ReportFailure` returns `false`, so
  it goes in an exception filter. The pool-bound adapters report for you.
- `lease.Discard()` closes the session at its return, whatever happened.

A PIN the token refused is never sent again: if the credential's PIN is wrong, the re-login fails and so does the
rent.

## Disposing the pool

`Dispose` closes the idle sessions and fails the rents still waiting with `ObjectDisposedException`; later rents
fail the same way. A lease still out when the pool is disposed stays usable until it is disposed, then its session
closes. The pool's share of the login ends once the last of them is closed. Dispose the pool before the login it was
made from, and the login before the library.

## Things to know

- **Do not rent while holding a lease of the same pool, if the pool may be full.** The second rent waits for a
  session to come back, and the one it waits for may be the one you hold. Making a pool-bound adapter rents too (to
  read the key's size or curve), so with `MaxSessions = 1`, make it before renting, not inside a `using` lease.
- **Session objects.** A key generated with `persistOnToken: false` is a session object: it is destroyed when the
  session that made it closes. Make one through a session you hold, and keep that session open while a pool uses the
  key; a key whose session has closed is refused with `ObjectDisposedException`. A session object made through a
  leased session is refused by `Bind` and by the adapters, since the pool may close that session at any return.
- **`ContextAuthentication`.** Each rent sets the leased session's `ContextAuthentication` back to the login's, as it
  was when the pool was made, so a change one lease made does not reach the next.
- **Logging.** With a logger on the library, the pool logs a closed session at `Debug`, and a capacity cut or a
  login lost or made again at `Warning`. It never logs a PIN.
