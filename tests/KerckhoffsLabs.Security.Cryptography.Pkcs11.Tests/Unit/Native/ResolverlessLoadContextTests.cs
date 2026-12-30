using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Native;

/// <summary>
/// A host that resolves no RID-specific assets (a PowerShell module, a plugin <see cref="AssemblyLoadContext"/>
/// without an <see cref="AssemblyDependencyResolver"/>, an app deployed without its <c>.deps.json</c>) loads
/// each assembly from its folder by name. This loads the library and KerckhoffsLabs.Runtime.InteropServices
/// that way, into a context of their own, and calls into a fake module through it. Up to
/// KerckhoffsLabs.Runtime.InteropServices 1.6.0 such a host got the 8-byte <c>lib/net10.0</c> build on 64-bit
/// Windows, where CK_ULONG is 4 bytes; from 1.7.0 there is one build, and its width comes from the BCL's
/// <c>CULong</c>.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class ResolverlessLoadContextTests
{
    private const string LibraryAssembly = "KerckhoffsLabs.Security.Cryptography.Pkcs11";
    private const string InteropAssembly = "KerckhoffsLabs.Runtime.InteropServices";

    private sealed class InfoModule : FakeModule
    {
        protected override CKR C_GetInfo(ref CK_INFO info)
        {
            info.CryptokiVersion = new CK_VERSION { Major = 3, Minor = 2 };
            NativeTestStructs.FillPadded(info.ManufacturerId, "Width Probe");
            NativeTestStructs.FillPadded(info.LibraryDescription, "Resolver-less load");
            info.LibraryVersion = new CK_VERSION { Major = 7, Minor = 9 };
            return CKR.CKR_OK;
        }
    }

    /// <summary>
    /// Loads the two KerckhoffsLabs assemblies from the application folder by name and leaves everything
    /// else (the BCL, Microsoft.Extensions.Logging) to the default context, as a plugin host without a
    /// dependency resolver does.
    /// </summary>
    private sealed class FolderLoadContext() : AssemblyLoadContext("resolver-less", isCollectible: false)
    {
        protected override Assembly? Load(AssemblyName assemblyName)
            => assemblyName.Name is LibraryAssembly or InteropAssembly
                ? LoadFromAssemblyPath(Path.Join(AppContext.BaseDirectory, assemblyName.Name + ".dll"))
                : null;
    }

    [Fact]
    public void TheLibrary_LoadedWithoutAResolver_HasTheRightWidth_AndReadsAModulesInfo()
    {
        var context = new FolderLoadContext();
        Assembly library = context.LoadFromAssemblyName(new AssemblyName(LibraryAssembly));
        Assembly interop = context.LoadFromAssemblyName(new AssemblyName(InteropAssembly));
        Assert.NotSame(typeof(Pkcs11Library).Assembly, library);
        Assert.Same(context, AssemblyLoadContext.GetLoadContext(interop));

        Type nativeCULong = interop.GetType(InteropAssembly + ".NativeCULong", throwOnError: true)!;
        int width = (int)typeof(Unsafe).GetMethod(nameof(Unsafe.SizeOf))!.MakeGenericMethod(nativeCULong).Invoke(null, null)!;
        Assert.Equal(OperatingSystem.IsWindows() ? sizeof(uint) : IntPtr.Size, width);

        // CK_INFO carries a CK_ULONG (flags) between the manufacturer and the description, so a wrong width
        // shifts the description and the library version.
        using var module = new InfoModule();
        Type libraryType = library.GetType(LibraryAssembly + ".Pkcs11Library", throwOnError: true)!;
        ConstructorInfo ctor = libraryType.GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic)
            .Single(c => c.GetParameters() is [{ ParameterType: var p }, _] && p == typeof(Func<string, IntPtr>));
        // Declared after the module, so it is disposed first: the library finalizes before the module goes away.
        using var loaded = (IDisposable)ctor.Invoke([module.Exports, null]);
        object info = libraryType.GetMethod(nameof(Pkcs11Library.GetInfo))!.Invoke(loaded, null)!;
        Assert.Equal("Width Probe", Read<string>(info, nameof(LibraryInfo.ManufacturerId)));
        Assert.Equal("Resolver-less load", Read<string>(info, nameof(LibraryInfo.LibraryDescription)));
        Assert.Equal(new Version(7, 9), Read<Version>(info, nameof(LibraryInfo.LibraryVersion)));
        Assert.Equal(new Version(3, 2), Read<Version>(info, nameof(LibraryInfo.CryptokiVersion)));
    }

    private static T Read<T>(object instance, string property)
        => (T)instance.GetType().GetProperty(property)!.GetValue(instance)!;
}
