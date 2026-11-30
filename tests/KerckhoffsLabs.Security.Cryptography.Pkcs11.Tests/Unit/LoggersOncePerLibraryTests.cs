using System.Collections.Concurrent;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

// A library asks its logger factory for each category once, the first time it is used, whatever it then opens: slots,
// sessions, logins and the sessions a login lends. The categories stay the type names they always were.
[Collection(FakeModuleCollection.Name)]
public sealed class LoggersOncePerLibraryTests : IDisposable
{
    private readonly CountingLoggerFactory _factory = new();
    private readonly LoginTokenModule _module = new();
    private readonly Pkcs11Library _library;
    private readonly SecurePin _pin;

    public LoggersOncePerLibraryTests()
    {
        _library = _module.Load(new Pkcs11LibraryOptions { LoggerFactory = _factory });
        _pin = new SecurePin(_module.ExpectedPin);
    }

    public void Dispose()
    {
        _pin.Dispose();
        _library.Dispose();
        _module.Dispose();
    }

    [Fact]
    public void SlotsSessionsAndLogins_AskTheFactoryOncePerCategory()
    {
        for (int i = 0; i < 3; i++)
        {
            Pkcs11Slot slot = Assert.Single(_library.GetSlotList());
            using (slot.OpenSession(SessionAccess.ReadOnly)) { }
            using Pkcs11Login login = slot.Login(TokenUser.User, _pin);
            using (login.OpenSession(SessionAccess.ReadOnly)) { }
        }

        Assert.Equal(1, _factory.Created[typeof(Pkcs11Library).FullName!]);
        Assert.Equal(1, _factory.Created[typeof(Pkcs11Slot).FullName!]);
        Assert.Equal(1, _factory.Created[typeof(Pkcs11SessionCore).FullName!]);
        Assert.Equal(1, _factory.Created[typeof(TokenLoginRecord).FullName!]);
        Assert.Equal(4, _factory.Created.Count);
    }

    [Fact]
    public void TwoLibraries_HaveTheirOwnLoggers()
    {
        var other = new CountingLoggerFactory();
        using Pkcs11Library library = _module.Load(new Pkcs11LibraryOptions { LoggerFactory = other });

        using (Assert.Single(library.GetSlotList()).OpenSession(SessionAccess.ReadOnly)) { }

        Assert.Equal(1, other.Created[typeof(Pkcs11SessionCore).FullName!]);
        Assert.False(_factory.Created.ContainsKey(typeof(Pkcs11SessionCore).FullName!));
    }

    [Fact]
    public void WithoutAFactory_EveryCategoryIsTheNullLogger()
    {
        Pkcs11Loggers none = Pkcs11Loggers.For(null);

        Assert.Same(Pkcs11Loggers.None, none);
        Assert.Same(NullLogger.Instance, none.Library);
        Assert.Same(NullLogger.Instance, none.Slot);
        Assert.Same(NullLogger.Instance, none.Session);
        Assert.Same(NullLogger.Instance, none.Login);
    }

    // A factory that throws keeps nothing: the next use asks again, so a fault the factory recovers from is not cached.
    [Fact]
    public void AFactoryThatThrows_IsAskedAgainNextTime()
    {
        var flaky = new CountingLoggerFactory { ThrowTimes = 1 };
        var loggers = new Pkcs11Loggers(flaky);

        Assert.Throws<InvalidOperationException>(() => loggers.Session);
        ILogger logger = loggers.Session;

        Assert.Same(logger, loggers.Session);
        Assert.Equal(2, flaky.Asked);
    }

    private sealed class CountingLoggerFactory : ILoggerFactory
    {
        public ConcurrentDictionary<string, int> Created { get; } = new(StringComparer.Ordinal);

        public int ThrowTimes { get; init; }

        public int Asked;

        public ILogger CreateLogger(string categoryName)
        {
            if (Interlocked.Increment(ref Asked) <= ThrowTimes)
                throw new InvalidOperationException("The factory failed.");
            Created.AddOrUpdate(categoryName, 1, (_, n) => n + 1);
            return NullLogger.Instance;
        }

        public void AddProvider(ILoggerProvider provider) { }

        public void Dispose() { }
    }
}
