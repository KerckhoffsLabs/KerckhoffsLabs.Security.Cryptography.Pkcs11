using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Native;

public sealed class LowLevelPkcs11LibraryCoreTests
{
    // CK_ULONG is C's unsigned long: 4 bytes on Windows (LLP64) and on 32-bit Unix (ILP32), pointer-sized on
    // 64-bit Unix (LP64). NativeCULong wraps the BCL's CULong, which CoreLib compiles per OS, so the width
    // comes from the runtime and not from which build of KerckhoffsLabs.Runtime.InteropServices was
    // resolved. The expectation is derived from the platform, not from CULong, so it runs on every CI leg
    // and would catch a wrong width there. Unsafe.SizeOf is the layout the delegate* unmanaged signatures
    // use under DisableRuntimeMarshalling; Marshal.SizeOf is the one the generated structs are pinned by.
    [Fact]
    public void NativeCULong_HasTheWidthOfCsUnsignedLong()
    {
        int expected = OperatingSystem.IsWindows() ? sizeof(uint) : IntPtr.Size;

        Assert.Equal(expected, Unsafe.SizeOf<NativeCULong>());
        Assert.Equal(expected, Marshal.SizeOf<NativeCULong>());
    }

    // A missing path is the caller's mistake, named as such, before anything reaches the loader.
    [Fact]
    public void Constructor_NullOrEmptyPath_Throws()
    {
        Assert.Equal("libraryPath", Assert.Throws<ArgumentNullException>(() => new LowLevelPkcs11Library((string)null!)).ParamName);
        Assert.Equal("libraryPath", Assert.Throws<ArgumentException>(() => new LowLevelPkcs11Library("")).ParamName);
    }
}
