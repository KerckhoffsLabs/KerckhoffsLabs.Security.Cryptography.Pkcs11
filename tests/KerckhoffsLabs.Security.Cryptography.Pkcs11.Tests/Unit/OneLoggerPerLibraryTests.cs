using System.Collections.Concurrent;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

// A library asks its logger factory for one logger, once, when it is constructed, whatever it then opens: slots,
// sessions, logins and the sessions a login lends all log to it, under one category.
[Collection(FakeModuleCollection.Name)]
public sealed class OneLoggerPerLibraryTests : IDisposable
{
    private const string Category = "KerckhoffsLabs.Security.Cryptography.Pkcs11";

    private readonly CountingLoggerFactory _factory = new();
    private readonly LoginTokenModule _module = new();
    private readonly Pkcs11Library _library;
    private readonly SecurePin _pin;

    public OneLoggerPerLibraryTests()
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
    public void SlotsSessionsAndLogins_AskTheFactoryOnce_ForTheLibrarysCategory()
    {
        for (int i = 0; i < 3; i++)
        {
            Pkcs11Slot slot = Assert.Single(_library.GetSlotList());
            using (slot.OpenSession(SessionAccess.ReadOnly)) { }
            using Pkcs11Login login = slot.Login(TokenUser.User, _pin);
            using (login.OpenSession(SessionAccess.ReadOnly)) { }
        }

        Assert.Equal(Category, Assert.Single(_factory.Created).Key);
        Assert.Equal(1, _factory.Created[Category]);
    }

    [Fact]
    public void TwoLibraries_HaveTheirOwnLogger()
    {
        var other = new CountingLoggerFactory();
        using Pkcs11Library library = _module.Load(new Pkcs11LibraryOptions { LoggerFactory = other });

        using (Assert.Single(library.GetSlotList()).OpenSession(SessionAccess.ReadOnly)) { }

        Assert.Equal(1, other.Created[Category]);
        Assert.Equal(1, _factory.Created[Category]);
    }

    [Fact]
    public void WithoutAFactory_TheLoggerIsTheNullLogger()
    {
        using Pkcs11Library library = _module.Load(new Pkcs11LibraryOptions());

        Assert.Same(NullLogger.Instance, library.Logger);
    }

    // The factory runs before the module is loaded: its throw leaves nothing to release, and the next load succeeds.
    [Fact]
    public void AFactoryThatThrows_FailsTheLibrarysConstructor()
    {
        var flaky = new CountingLoggerFactory { ThrowTimes = 1 };

        Assert.Throws<InvalidOperationException>(() => _module.Load(new Pkcs11LibraryOptions { LoggerFactory = flaky }));
        using Pkcs11Library library = _module.Load(new Pkcs11LibraryOptions { LoggerFactory = flaky });

        using (Assert.Single(library.GetSlotList()).OpenSession(SessionAccess.ReadOnly)) { }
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
