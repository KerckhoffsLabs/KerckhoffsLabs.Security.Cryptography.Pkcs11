using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// The interface each backend is bound through (<see cref="Pkcs11Library.InterfaceVersion"/>), the v3.x function
/// groups its table has (<see cref="Pkcs11Library.ApiSet"/>), and the same module loaded again with
/// <see cref="Pkcs11LibraryOptions.MaximumInterfaceVersion"/> 2.40.
/// </summary>
internal static class InterfaceVersionTestCases
{
    /// <summary>Every group a complete v3.2 table has.</summary>
    internal const Pkcs11ApiSet V32 = V30 | Pkcs11ApiSet.Kem | Pkcs11ApiSet.AuthenticatedWrap | Pkcs11ApiSet.VerifySignature
        | Pkcs11ApiSet.ValidationFlags | Pkcs11ApiSet.AsyncCompletion;

    /// <summary>Every group a complete v3.0 (or v3.1) table has.</summary>
    internal const Pkcs11ApiSet V30 = Pkcs11ApiSet.InterfaceDiscovery | Pkcs11ApiSet.LoginUser | Pkcs11ApiSet.SessionCancel
        | Pkcs11ApiSet.MessageEncryption | Pkcs11ApiSet.MessageSigning;

    // The library binds the interface version and table recorded for the backend. The version the module reports in
    // C_GetInfo is printed beside it: the two need not agree.
    internal static void Assert_BindsTheExpectedInterface(IPkcs11Backend backend, Version expectedVersion, Pkcs11ApiSet expectedApiSet)
    {
        Pkcs11Library library = backend.Library;
        TestContext.Current.SendDiagnosticMessage(
            $"Bound v{library.InterfaceVersion} with [{library.ApiSet}]; C_GetInfo reports v{library.GetInfo().CryptokiVersion}.");

        Assert.Equal(expectedVersion, library.InterfaceVersion);
        Assert.Equal(expectedApiSet, library.ApiSet);
        Assert.Equal(expectedVersion.Major >= 3, library.LowLevelLibrary!.IsBoundThroughV3Interface);
    }

    // A second load capped at 2.40 binds C_GetFunctionList's table beside the fixture's load: it reports 2.40 and no
    // v3.x group, refuses a v3.x call before the module, and still runs v2.40 calls on the token. The fixture's load
    // keeps its own binding and keeps working.
    internal static void Assert_CappedAtV240_BindsTheFunctionList(IPkcs11Backend backend)
    {
        Version uncapped = backend.Library.InterfaceVersion;
        using (var capped = Pkcs11Library.Load(backend.LibraryPath, new Pkcs11LibraryOptions { MaximumInterfaceVersion = new Version(2, 40) }))
        {
            Assert.Equal(new Version(2, 40), capped.InterfaceVersion);
            Assert.Equal(Pkcs11ApiSet.None, capped.ApiSet);
            Assert.False(capped.LowLevelLibrary!.IsBoundThroughV3Interface);

            var listed = Assert.Throws<Pkcs11NotSupportedException>(capped.GetInterfaces);
            Assert.Equal(Pkcs11ErrorOrigin.Library, listed.Origin);
            Assert.Equal(Pkcs11ApiSet.InterfaceDiscovery, listed.RequiredApi);

            Pkcs11Slot slot = Assert.Single(capped.GetSlotList(), s => (NativeCULong)s.SlotId.Value == backend.SlotId);
            using Pkcs11Session session = slot.OpenSession(SessionAccess.ReadOnly);
            Assert.Equal(16, session.GenerateRandom(16).Length);

            var cancel = Assert.Throws<Pkcs11NotSupportedException>(() => session.Core.CancelOperations(CKF.CKF_SIGN));
            Assert.Equal(Pkcs11ErrorOrigin.Library, cancel.Origin);
            Assert.Equal(Pkcs11ApiSet.SessionCancel, cancel.RequiredApi);
        }

        Assert.Equal(uncapped, backend.Library.InterfaceVersion);
        using var fixtureSession = backend.OpenSession();
        Assert.Equal(16, fixtureSession.GenerateRandom(16).Length);
    }
}
