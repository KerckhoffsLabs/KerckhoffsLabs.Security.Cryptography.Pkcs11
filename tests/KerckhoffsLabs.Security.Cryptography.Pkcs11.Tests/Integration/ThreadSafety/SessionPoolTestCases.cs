using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.ThreadSafety;

/// <summary>
/// Backend-agnostic <see cref="Pkcs11SessionPool"/> cases on a real token: one pool-bound BCL adapter shared by many
/// threads that sign and verify at once, and a pool sized against the token's own session limit, which the token may
/// advertise (<c>ulMaxSessionCount</c>), or only enforce with <c>CKR_SESSION_COUNT</c>.
/// </summary>
/// <remarks>
/// The pool is made from the backend's login where it needs one, or from its slot (NSS softoken's public crypto
/// services, pkcs11-mock). The key is made through a session the case holds open, as a token object where the backend
/// keeps them and a session object otherwise: a pool-bound adapter accepts either, as long as the session that made a
/// session object stays open.
/// </remarks>
internal static class SessionPoolTestCases
{
    private const int ThreadCount = 8;

    /// <summary>
    /// <see cref="ThreadCount"/> threads × <paramref name="operations"/> each sign with one shared
    /// <see cref="ECDsaPkcs11"/> made over a pool, verify through it, and verify with the BCL's own ECDSA: every
    /// signature verifies, none fails for concurrent use, and the pool never holds more sessions than it may.
    /// </summary>
    /// <param name="backend">The backend.</param>
    /// <param name="operations">The signatures each thread makes.</param>
    /// <param name="verifiesConcurrently">
    /// False for a module that cannot verify with one key in several sessions at once: the signatures are then
    /// verified by the BCL alone, and the token only signs.
    /// </param>
    internal static void Assert_PoolBoundECDsa_SignsAndVerifiesFromManyThreadsAtOnce(IPkcs11Backend backend, int operations = 25, bool verifiesConcurrently = true)
    {
        backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDSA);

        using Pkcs11Session keeper = backend.OpenSession();
        using Pkcs11SessionPool pool = CreatePool(backend, maxSessions: 4);
        using Pkcs11Key key = keeper.GenerateEcSigningKeyPair(Pkcs11ECCurve.NamedCurves.NistP256,
            label: $"pool-{Guid.NewGuid():N}", persistOnToken: backend.SupportsTokenObjects);
        try
        {
            using var shared = new ECDsaPkcs11(key, pool);
            using ECDsa bcl = ECDsa.Create(shared.ExportParameters(includePrivateParameters: false));
            int signatures = 0;

            RunTogether(ThreadCount, t =>
            {
                for (int i = 0; i < operations; i++)
                {
                    byte[] data = RandomNumberGenerator.GetBytes(32 + t + i);
                    byte[] signature = shared.SignData(data, HashAlgorithmName.SHA256);
                    Assert.True(bcl.VerifyData(data, signature, HashAlgorithmName.SHA256), $"thread {t}, op {i}: the BCL's verify");
                    if (verifiesConcurrently)
                    {
                        Assert.True(shared.VerifyData(data, signature, HashAlgorithmName.SHA256), $"thread {t}, op {i}: the adapter's own verify");
                        data[0] ^= 1;
                        Assert.False(shared.VerifyData(data, signature, HashAlgorithmName.SHA256), $"thread {t}, op {i}: a changed message");
                    }
                    Interlocked.Increment(ref signatures);
                }
            });

            Assert.Equal(ThreadCount * operations, signatures);
            Assert.InRange(pool.MaxSessions, 1, 4);
        }
        finally
        {
            if (backend.SupportsTokenObjects)
                key.Destroy();
        }
    }

    /// <summary>
    /// A pool allowed far more sessions than tokens have holds no more than the token allows: what it advertises, or,
    /// where it advertises nothing or more than it gives, as many as were open when it first answered
    /// <c>CKR_SESSION_COUNT</c>. Renting that many at once succeeds; one more waits, and times out.
    /// </summary>
    internal static void Assert_Pool_HoldsNoMoreSessionsThanTheTokenAllows(IPkcs11Backend backend)
    {
        const int asked = 64;
        TokenInfo token = backend.Slot.GetTokenInfo();
        using Pkcs11SessionPool pool = CreatePool(backend, maxSessions: asked, waitTimeout: TimeSpan.FromMilliseconds(250));
        if (Advertised(token.MaxSessionCount) is { } limit)
            Assert.True((ulong)pool.MaxSessions <= limit, $"the pool holds {pool.MaxSessions}, the token advertises {limit}");

        var leases = new List<Pkcs11SessionLease>();
        try
        {
            // Rent until the pool says there is none to be had, a bounded number of times.
            int target = Math.Min(pool.MaxSessions, 24);
            while (leases.Count < target)
            {
                try
                {
                    leases.Add(pool.Rent(TestContext.Current.CancellationToken));
                }
                catch (TimeoutException)
                {
                    break;
                }
                target = Math.Min(pool.MaxSessions, 24);
            }

            Assert.NotEmpty(leases);
            Assert.True(leases.Count <= pool.MaxSessions);
            foreach (Pkcs11SessionLease lease in leases)
                _ = lease.Session.GetSessionInfo();
            if (leases.Count == pool.MaxSessions)
                Assert.Throws<TimeoutException>(() => pool.Rent(TestContext.Current.CancellationToken));
        }
        finally
        {
            foreach (Pkcs11SessionLease lease in leases)
                lease.Dispose();
        }

        // Every session came back, and is rented again without opening another.
        using Pkcs11SessionLease again = pool.Rent(TestContext.Current.CancellationToken);
        Assert.Equal(CKR.CKR_OK, again.Session.Core.LostTo);
    }

    private static ulong? Advertised(ulong reported)
        => reported == 0 || CK.IsCkInformationUnavailable(reported) ? null : reported;

    // The backend's login's pool where it needs one; its slot's otherwise, read/write as the backend's own sessions are.
    private static Pkcs11SessionPool CreatePool(IPkcs11Backend backend, int maxSessions, TimeSpan? waitTimeout = null)
    {
        var options = new Pkcs11SessionPoolOptions
        {
            MaxSessions = maxSessions,
            WaitTimeout = waitTimeout ?? TimeSpan.FromSeconds(60),
            Access = SessionAccess.ReadWrite,
        };
        if (!backend.RequiresUserLogin)
            return backend.Slot.CreateSessionPool(options);

        using Pkcs11Login login = backend.Slot.ShareOrLogin(LoginCredential.FromPinSource(() => new SecurePin(backend.UserPin.Span)));
        return login.CreateSessionPool(options);
    }

    // Each worker on a thread of its own, so they really run at once; what any throws reaches the test.
    private static void RunTogether(int count, Action<int> body)
    {
        using var start = new Barrier(count);
        Task[] workers =
        [
            .. Enumerable.Range(0, count).Select(index => Task.Factory.StartNew(() =>
            {
                start.SignalAndWait(TestContext.Current.CancellationToken);
                body(index);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)),
        ];
        Task.WaitAll(workers, TestContext.Current.CancellationToken);
    }
}
