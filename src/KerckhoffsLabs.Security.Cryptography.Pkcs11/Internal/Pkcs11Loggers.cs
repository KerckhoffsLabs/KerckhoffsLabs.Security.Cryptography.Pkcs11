using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

/// <summary>
/// A library's category loggers, each created from its <see cref="Pkcs11LibraryOptions.LoggerFactory"/> the first
/// time it is used and then kept: a slot, session or login takes its logger from here instead of asking the factory
/// again. The categories are unchanged (<c>CreateLogger&lt;T&gt;</c>).
/// </summary>
/// <remarks>
/// <para>
/// Asking the factory once per slot, session and login cost a <c>Logger&lt;T&gt;</c>, its category name and, with
/// a real factory, the factory's process-wide lock on every open. Now each category costs that once per library.
/// </para>
/// <para>
/// A logger is created on first use, not with the library, so a factory that throws for a category still throws where
/// that logger is first needed: in a session's constructor, whose ownership guard closes the session just opened. Two
/// threads that first use a category together may each ask the factory; one logger is kept.
/// </para>
/// <para>
/// Internal and per library, never static and exported: the library exports no logging configuration.
/// </para>
/// </remarks>
internal sealed class Pkcs11Loggers
{
    private readonly ILoggerFactory? _factory;
    private ILogger? _library;
    private ILogger? _slot;
    private ILogger? _session;
    private ILogger? _login;

    /// <summary>Loggers created from <paramref name="factory"/>; <see cref="NullLogger.Instance"/> for each when it is <see langword="null"/>.</summary>
    /// <param name="factory">The factory, or <see langword="null"/> for no logging.</param>
    internal Pkcs11Loggers(ILoggerFactory? factory) => _factory = factory;

    /// <summary>No logging: every category is <see cref="NullLogger.Instance"/>, and no factory is asked.</summary>
    internal static Pkcs11Loggers None { get; } = new(null);

    /// <summary>The loggers for <paramref name="factory"/>: <see cref="None"/> when it is <see langword="null"/>.</summary>
    /// <param name="factory">The factory, or <see langword="null"/>.</param>
    /// <returns>The loggers.</returns>
    internal static Pkcs11Loggers For(ILoggerFactory? factory) => factory is null ? None : new(factory);

    /// <summary>The <see cref="Pkcs11Library"/> category.</summary>
    internal ILogger Library => Volatile.Read(ref _library) ?? Create<Pkcs11Library>(ref _library);

    /// <summary>The <see cref="Pkcs11Slot"/> category.</summary>
    internal ILogger Slot => Volatile.Read(ref _slot) ?? Create<Pkcs11Slot>(ref _slot);

    /// <summary>The <see cref="Pkcs11SessionCore"/> category.</summary>
    internal ILogger Session => Volatile.Read(ref _session) ?? Create<Pkcs11SessionCore>(ref _session);

    /// <summary>The <see cref="TokenLoginRecord"/> category.</summary>
    internal ILogger Login => Volatile.Read(ref _login) ?? Create<TokenLoginRecord>(ref _login);

    // Runs the caller's factory, which may throw; nothing is kept then, and the next use asks again.
    private ILogger Create<TCategory>(ref ILogger? field)
    {
        ILogger logger = _factory is null ? NullLogger.Instance : _factory.CreateLogger<TCategory>();
        return Interlocked.CompareExchange(ref field, logger, null) ?? logger;
    }
}
