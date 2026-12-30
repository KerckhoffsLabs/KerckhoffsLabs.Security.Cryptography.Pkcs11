using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Examples;

/// <summary>docs/guide/session-pool.md: several threads on one token, through a session pool.</summary>
public static class SessionPoolExamples
{
    public static byte[][] SignFromManyThreads(
        string modulePath, string tokenLabel, Func<SecurePin> readPin, string keyLabel, IReadOnlyList<byte[]> messages)
    {
        #region SignFromManyThreads
        // 1. Load the module and log in, or share the login this application already holds. readPin reads the
        //    PIN from your secret store each time it is called (see ReadPinFromEnvironment in Getting started),
        //    and returns a new SecurePin: the library disposes it once the token has it.
        using Pkcs11Library library = Pkcs11Library.Load(modulePath);
        Pkcs11Slot slot = library.GetSlotByTokenLabel(tokenLabel);
        LoginCredential credential = LoginCredential.FromPinSource(readPin);
        using Pkcs11Login login = slot.ShareOrLogin(credential);

        // 2. A pool of up to 8 sessions of that login, fewer if the token allows fewer. A rent waits at most
        //    5 seconds for a session to come back. With the credential, the pool logs in again if the token
        //    drops the login (an idle timeout, say); without it, every rent then fails until a new pool is made.
        using Pkcs11SessionPool pool = login.CreateSessionPool(new Pkcs11SessionPoolOptions
        {
            MaxSessions = 8,
            WaitTimeout = TimeSpan.FromSeconds(5),
            LoginCredential = credential,
        });

        // 3. Open the key through one lease. A handle stays valid in every session of the application, so the
        //    key opened here is used through other sessions afterwards; the lease goes back at once.
        Pkcs11Key key;
        using (Pkcs11SessionLease lease = pool.Rent())
            key = lease.Session.OpenKey(keyLabel);

        // 4. An ECDsaPkcs11 made with the pool is safe to share between threads, like the BCL's ECDsa: each
        //    SignData rents a session, signs on it, and returns it. Made with a key alone, it is not.
        using (key)
        using (var ecdsa = new ECDsaPkcs11(key, pool))
        {
            byte[][] signatures = new byte[messages.Count][];
            Parallel.For(0, messages.Count, i => signatures[i] = ecdsa.SignData(messages[i], HashAlgorithmName.SHA256));
            return signatures;
        }
        // 5. The pool closes its sessions when disposed, before the login and the library.
        #endregion
    }

    public static byte[] MacOnALease(Pkcs11SessionPool pool, Pkcs11Key macKey, byte[] data)
    {
        #region MacOnALease
        // HMACPkcs11, like the BCL's HMAC, keeps the state of one computation, so it is no more thread-safe than
        // HMAC and gets no pool constructor. Rent a session for the computation instead, and bind the key, opened
        // once through any session of the pool's login, to it: the bound key runs its calls on the leased session,
        // and is disposed with the lease.
        using Pkcs11SessionLease lease = pool.Rent();
        try
        {
            using var hmac = new HMACPkcs11(lease.Bind(macKey), HashAlgorithmName.SHA256);
            return hmac.ComputeHash(data);
        }
        // A failure that leaves the session or the login in doubt (CKR_SESSION_HANDLE_INVALID, CKR_DEVICE_REMOVED,
        // CKR_USER_NOT_LOGGED_IN) is reported to the lease: the pool then closes the session at its return rather
        // than lend it again, or logs in again. ReportFailure returns false, so the exception goes on its way.
        catch (Exception ex) when (lease.ReportFailure(ex))
        {
            throw;
        }
        #endregion
    }
}
