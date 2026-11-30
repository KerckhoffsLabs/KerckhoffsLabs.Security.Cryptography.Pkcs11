using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

// A session's lease is a value: it allocates nothing, and a copy of it given back twice gives back the lock, the
// handle's reference and the token gate's count once. Each test runs on a session of its own (an ordinary core) and on
// one lent by the login (an anchor-side core, which takes the gate before the lock and gives it back after).
[Collection(FakeModuleCollection.Name)]
public sealed class ExclusiveLeaseTests : IDisposable
{
    private static readonly TimeSpan Bounded = TimeSpan.FromSeconds(30);

    private readonly LoginTokenModule _module = new();
    private readonly Pkcs11Library _library;
    private readonly SecurePin _pin;

    public ExclusiveLeaseTests()
    {
        _library = _module.Load();
        _pin = new SecurePin(_module.ExpectedPin);
    }

    public void Dispose()
    {
        _pin.Dispose();
        _library.Dispose();
        _module.Dispose();
    }

    private TokenLoginRecord Record => TokenLoginRegistry.Of(_library.LowLevelLibrary!.Module).For((NativeCULong)LoginTokenModule.SlotId);

    // A login, and a session under it: lent by the login (its anchor) when the token allows one session.
    private (Pkcs11Login Login, Pkcs11Session Session) LogIn(bool lent)
    {
        if (lent)
            _module.MaxSessions = 1;
        Pkcs11Login login = Assert.Single(_library.GetSlotList()).Login(TokenUser.User, _pin);
        Pkcs11Session session = login.OpenSession();
        Assert.Equal(lent, session.Core.IsAnchorSide);
        return (login, session);
    }

    // Whether another thread is refused the session: its lock is held.
    private static bool RefusedElsewhere(Pkcs11SessionCore core)
    {
        BackgroundWork other = BackgroundWork.Run(() => core.AcquireExclusive().Dispose());
        Assert.True(other.Join(Bounded));
        return other.Failure is InvalidOperationException;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Lease_AllocatesNothing(bool lent)
    {
        var (login, session) = LogIn(lent);
        using (login)
        using (session)
        {
            Pkcs11SessionCore core = session.Core;
            core.AcquireExclusive().Dispose(); // warm
            using (core.AcquireExclusive())
                core.AcquireExclusive().Dispose();

            long before = GC.GetAllocatedBytesForCurrentThread();
            using (core.AcquireExclusive())
                core.AcquireExclusive().Dispose();
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(0, allocated);
        }
    }

    // The security condition: two copies of a nested lease given back must not give the outer lease's lock, reference
    // or gate count back with them. The gate still counts the outer operation, so no final logout can land under it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NestedLease_DisposedTwice_GivesBackOnce(bool lent)
    {
        var (login, session) = LogIn(lent);
        using (login)
        using (session)
        {
            Pkcs11SessionCore core = session.Core;
            using (core.AcquireExclusive())
            {
                Pkcs11SessionCore.ExclusiveLease nested = core.AcquireExclusive();
                Pkcs11SessionCore.ExclusiveLease copy = nested;
                nested.Dispose();
                copy.Dispose();
                nested.Dispose();

                Assert.Equal(1, Record.ActiveOperations);
                Assert.True(RefusedElsewhere(core), "the outer lease's lock was given back");
            }

            Assert.Equal(0, Record.ActiveOperations);
            Assert.False(RefusedElsewhere(core), "the lock is still held");
            // The handle's reference was given back once: the session is still open.
            core.AcquireExclusive().Dispose();
        }
    }

    // A copy of a lease given back after a later lease was taken does nothing to the later one.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StaleCopy_DisposedUnderALaterLease_DoesNothing(bool lent)
    {
        var (login, session) = LogIn(lent);
        using (login)
        using (session)
        {
            Pkcs11SessionCore core = session.Core;
            Pkcs11SessionCore.ExclusiveLease first = core.AcquireExclusive();
            Pkcs11SessionCore.ExclusiveLease copy = first;
            first.Dispose();

            using (core.AcquireExclusive())
            {
                Pkcs11SessionCore.ExclusiveLease nested = core.AcquireExclusive();
                copy.Dispose();

                Assert.Equal(1, Record.ActiveOperations);
                Assert.True(RefusedElsewhere(core), "the later lease's lock was given back");
                nested.Dispose();
                copy.Dispose();
                Assert.Equal(1, Record.ActiveOperations);
            }

            Assert.Equal(0, Record.ActiveOperations);
            Assert.False(RefusedElsewhere(core), "the lock is still held");
        }
    }

    // Out of order: refused, and nothing given back, so the lease taken after it still holds the session.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Lease_GivenBackBeforeALeaseTakenAfterIt_Throws_AndGivesBackNothing(bool lent)
    {
        var (login, session) = LogIn(lent);
        using (login)
        using (session)
        {
            Pkcs11SessionCore core = session.Core;
            Pkcs11SessionCore.ExclusiveLease outer = core.AcquireExclusive();
            Pkcs11SessionCore.ExclusiveLease nested = core.AcquireExclusive();

            Assert.Throws<InvalidOperationException>(outer.Dispose);
            Assert.Equal(1, Record.ActiveOperations);

            nested.Dispose();
            outer.Dispose();
            Assert.Equal(0, Record.ActiveOperations);
            Assert.False(RefusedElsewhere(core), "the lock is still held");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Lease_GivenBackOnAnotherThread_Throws_AndStaysHeld(bool lent)
    {
        var (login, session) = LogIn(lent);
        using (login)
        using (session)
        {
            Pkcs11SessionCore core = session.Core;
            Pkcs11SessionCore.ExclusiveLease lease = core.AcquireExclusive();

            BackgroundWork other = BackgroundWork.Run(lease.Dispose);
            Assert.True(other.Join(Bounded));

            Assert.IsType<InvalidOperationException>(other.Failure);
            Assert.Equal(1, Record.ActiveOperations);
            lease.Dispose();
            Assert.Equal(0, Record.ActiveOperations);
        }
    }

    [Fact]
    public void DefaultLease_DisposesToNothing()
    {
        default(Pkcs11SessionCore.ExclusiveLease).Dispose();
    }
}
