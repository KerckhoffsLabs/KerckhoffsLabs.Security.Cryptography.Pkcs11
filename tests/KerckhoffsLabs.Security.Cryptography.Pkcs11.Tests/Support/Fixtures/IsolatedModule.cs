using System.Runtime.InteropServices;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

/// <summary>
/// A private instance of a backend's module, for a case that restarts it (<c>C_Finalize</c>, then <c>C_Initialize</c>)
/// without touching the fixture's: a copy of the library at a path of its own, which <c>dlopen</c> loads as an
/// independent instance (as <see cref="SoftHsmGateBackendFixture"/>'s copy of SoftHSM2), with a token store of its own in
/// a fresh directory. Each <see cref="Start"/> initializes it; disposing what it returns finalizes it.
/// </summary>
/// <remarks>
/// The copy is loaded once more and never freed, for the reason <see cref="FreeHsmBackendFixture"/> keeps its module
/// loaded: unloading a module whose OpenSSL context pool threads still hold state crashes them when they retire. So a
/// restart is <c>C_Finalize</c> and <c>C_Initialize</c> of the same instance, which must reload the token's state from its
/// store.
/// </remarks>
internal sealed partial class IsolatedModule : IDisposable
{
    private readonly string _copyPath;
    private readonly IReadOnlyDictionary<string, string> _environment;

    /// <param name="libraryPath">The fixture's library.</param>
    /// <param name="configure">
    /// Writes the instance's configuration into the directory it is given, and returns the environment variables that
    /// point the module at it. They are set only while <see cref="Start"/> runs, and put back after: the modules read
    /// them at <c>C_Initialize</c> or at the first slot listing, and the fixture's instance has done both.
    /// </param>
    internal IsolatedModule(string libraryPath, Func<string, IReadOnlyDictionary<string, string>> configure)
    {
        StateDirectory = Directory.CreateTempSubdirectory("kl-isolated-").FullName;
        _copyPath = Path.Join(StateDirectory, Path.GetFileName(libraryPath));
        File.Copy(libraryPath, _copyPath);
        _environment = configure(StateDirectory);
        NativeLibrary.Load(_copyPath);
    }

    /// <summary>The instance's own directory: its library copy, configuration and token store.</summary>
    internal string StateDirectory { get; }

    /// <summary><c>C_Initialize</c> of the instance, under its environment. Disposing the library sends <c>C_Finalize</c>.</summary>
    internal Pkcs11Library Start()
    {
        Dictionary<string, string?> previous = _environment.Keys.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        foreach ((string name, string value) in _environment)
            SetEnv(name, value);
        try
        {
            Pkcs11Library library = Pkcs11Library.Load(_copyPath);
            try
            {
                // FreeHSM reads its token directory at the first slot listing, not at C_Initialize.
                _ = library.GetSlotList(tokenPresent: false);
                return library;
            }
            catch
            {
                library.Dispose();
                throw;
            }
        }
        finally
        {
            foreach ((string name, string? value) in previous)
                SetEnv(name, value);
        }
    }

    public void Dispose()
    {
        try { Directory.Delete(StateDirectory, recursive: true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best-effort: throwaway test state */ }
    }

    // Environment.SetEnvironmentVariable does not reach native getenv() on Linux, so libc's too.
    private static void SetEnv(string name, string? value)
    {
        Environment.SetEnvironmentVariable(name, value);
        if (value is null)
            _ = UnsetEnv(name);
        else
            KryopticBackendFixture.SetNativeEnv(name, value);
    }

    [LibraryImport("libc", EntryPoint = "unsetenv", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int UnsetEnv(string name);
}
