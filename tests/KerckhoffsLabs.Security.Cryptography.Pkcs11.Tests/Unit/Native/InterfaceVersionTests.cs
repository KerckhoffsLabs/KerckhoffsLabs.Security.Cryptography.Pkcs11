using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Native;

/// <summary>
/// <see cref="Pkcs11Library.InterfaceVersion"/> and <see cref="Pkcs11Library.ApiSet"/> over a fake module at each
/// interface version, <see cref="Pkcs11LibraryOptions.MaximumInterfaceVersion"/> capping the negotiation, and the
/// <see cref="Pkcs11NotSupportedException"/> a call the bound table lacks raises before the module.
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class InterfaceVersionTests
{
    // Implements one function of each kind the tests call: v3.0 (C_GetInterfaceList, C_SessionCancel, C_LoginUser) and
    // v3.2 (C_GetSessionValidationFlags), each answering CKR_OK. A v3.0 or v3.1 module leaves the v3.2 one out.
    private class V3Module : SessionTestModule
    {
        private readonly Version? _cap;

        public V3Module(byte minor, Version? cap = null)
            : base(minor)
            => _cap = cap;

        protected override Version? MaximumInterfaceVersion => _cap;

        protected override CKR C_GetInterfaceList(bool listIsNull, Span<CK_INTERFACE> interfaces, ref NativeCULong count)
        {
            count = (NativeCULong)0UL;
            return CKR.CKR_OK;
        }

        protected override CKR C_SessionCancel(NativeCULong session, NativeCULong flags) => SessionCancelAnswer;

        protected virtual CKR SessionCancelAnswer => CKR.CKR_OK;

        protected override CKR C_LoginUser(NativeCULong session, NativeCULong userType, ReadOnlySpan<byte> pin, ReadOnlySpan<byte> username) => CKR.CKR_OK;

        protected override CKR C_GetSessionValidationFlags(NativeCULong session, NativeCULong type, ref NativeCULong flags)
        {
            flags = (NativeCULong)0UL;
            return CKR.CKR_OK;
        }
    }

    // A v3.2 module that has C_SessionCancel in its table and answers it CKR_FUNCTION_NOT_SUPPORTED.
    private sealed class RefusingCancelModule() : V3Module(2)
    {
        protected override CKR SessionCancelAnswer => CKR.CKR_FUNCTION_NOT_SUPPORTED;
    }

    // Implements only v2.40 functions, so it exports no C_GetInterface.
    private sealed class V240Module : SessionTestModule;

    private const Pkcs11ApiSet V30Groups = Pkcs11ApiSet.InterfaceDiscovery | Pkcs11ApiSet.SessionCancel | Pkcs11ApiSet.LoginUser;

    public static TheoryData<byte, Pkcs11ApiSet> V3Versions => new()
    {
        { 0, V30Groups },
        { 1, V30Groups },
        { 2, V30Groups | Pkcs11ApiSet.ValidationFlags },
    };

    [Theory]
    [MemberData(nameof(V3Versions))]
    public void V3Module_ReportsTheVersionBound_AndTheGroupsItsTableHas(byte minor, Pkcs11ApiSet expected)
    {
        using var module = new V3Module(minor);
        using Pkcs11Library library = module.Load();

        Assert.Equal(new Version(3, minor), library.InterfaceVersion);
        Assert.Equal(expected, library.ApiSet);
    }

    [Fact]
    public void V240Module_ReportsV240_AndNoV3Group()
    {
        using var module = new V240Module();
        using Pkcs11Library library = module.Load();

        Assert.Equal(new Version(2, 40), library.InterfaceVersion);
        Assert.Equal(Pkcs11ApiSet.None, library.ApiSet);
        Assert.Equal(0, module.CallCount("C_GetInterface"));
    }

    // The cap skips the newer interfaces: a v3.1 module capped at 3.0 offers no v3.0 table, so it is bound through
    // C_GetFunctionList, as a module offering nothing at or below the cap is.
    public static TheoryData<byte, string, string> Caps => new()
    {
        { 2, "3.2", "3.2" },
        { 2, "4.0", "3.2" },
        { 1, "3.1", "3.1" },
        { 1, "3.2", "3.1" },
        { 0, "3.1", "3.0" },
        { 2, "3.1", "2.40" },
        { 1, "3.0", "2.40" },
        { 2, "2.40", "2.40" },
        { 0, "2.99", "2.40" },
    };

    [Theory]
    [MemberData(nameof(Caps))]
    public void MaximumInterfaceVersion_CapsTheNegotiation(byte minor, string cap, string bound)
    {
        using var module = new V3Module(minor);
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions { MaximumInterfaceVersion = Version.Parse(cap) });

        Assert.Equal(Version.Parse(bound), library.InterfaceVersion);
        if (library.InterfaceVersion.Major == 2)
            Assert.Equal(Pkcs11ApiSet.None, library.ApiSet);
    }

    [Fact]
    public void CapBelowV30_NeverCallsCGetInterface()
    {
        using var module = new V3Module(2);
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions { MaximumInterfaceVersion = new Version(2, 40) });

        Assert.Equal(0, module.CallCount("C_GetInterface"));
    }

    [Fact]
    public void CappedLibrary_RefusesInterfaceDiscovery_BeforeTheModule()
    {
        using var module = new V3Module(2);
        using Pkcs11Library library = module.Load(new Pkcs11LibraryOptions { MaximumInterfaceVersion = new Version(2, 40) });

        var listed = Assert.Throws<Pkcs11NotSupportedException>(library.GetInterfaces);
        AssertRefusedBeforeTheModule(listed, Pkcs11ApiSet.InterfaceDiscovery, "C_GetInterfaceList");
        var named = Assert.Throws<Pkcs11NotSupportedException>(() => library.GetInterface("PKCS 11"));
        AssertRefusedBeforeTheModule(named, Pkcs11ApiSet.InterfaceDiscovery, "C_GetInterface");
        Assert.Equal(0, module.CallCount("C_GetInterfaceList"));
    }

    [Fact]
    public void UncappedLibrary_SendsInterfaceDiscovery()
    {
        using var module = new V3Module(2);
        using Pkcs11Library library = module.Load();

        Assert.Empty(library.GetInterfaces());
        Assert.Equal(1, module.CallCount("C_GetInterfaceList"));
    }

    // A function the module implements but the table bound does not carry: the cap leaves C_SessionCancel out, and the
    // call is refused without reaching the module.
    [Fact]
    public void CappedSession_RefusesSessionCancel_BeforeTheModule()
    {
        using var module = new V3Module(2, cap: new Version(2, 40));
        using Pkcs11SessionCore session = module.CreateSession();

        var ex = Assert.Throws<Pkcs11NotSupportedException>(() => session.CancelOperations(CKF.CKF_SIGN));
        AssertRefusedBeforeTheModule(ex, Pkcs11ApiSet.SessionCancel, "C_SessionCancel");
        Assert.Equal(0, module.CallCount("C_SessionCancel"));
    }

    [Fact]
    public void V240Session_RefusesSessionCancel_BeforeTheModule()
    {
        using var module = new V240Module();
        using Pkcs11SessionCore session = module.CreateSession();

        var ex = Assert.Throws<Pkcs11NotSupportedException>(() => session.CancelOperations(CKF.CKF_SIGN));
        AssertRefusedBeforeTheModule(ex, Pkcs11ApiSet.SessionCancel, "C_SessionCancel");
        Assert.Equal(0, module.CallCount("C_SessionCancel"));
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)1)]
    public void PreV32Session_RefusesValidationFlags_BeforeTheModule(byte minor)
    {
        using var module = new V3Module(minor);
        using Pkcs11SessionCore session = module.CreateSession();

        session.CancelOperations(CKF.CKF_SIGN);
        var ex = Assert.Throws<Pkcs11NotSupportedException>(() => session.GetSessionValidationFlags(CksValidationFlagsType.CKS_LAST_VALIDATION_OK));
        AssertRefusedBeforeTheModule(ex, Pkcs11ApiSet.ValidationFlags, "C_GetSessionValidationFlags");
        Assert.Equal(1, module.CallCount("C_SessionCancel"));
        Assert.Equal(0, module.CallCount("C_GetSessionValidationFlags"));
    }

    [Fact]
    public void V32Session_SendsValidationFlags()
    {
        using var module = new V3Module(2);
        using Pkcs11SessionCore session = module.CreateSession();

        Assert.Equal(0UL, session.GetSessionValidationFlags(CksValidationFlagsType.CKS_LAST_VALIDATION_OK));
        Assert.Equal(1, module.CallCount("C_GetSessionValidationFlags"));
    }

    // A v3.2 module with the one-shot C_VerifySignature functions and no C_VerifySignatureUpdate/Final: the group is
    // clear, yet a call is refused only for a function it goes through that the table lacks.
    private sealed class OneShotVerifySignatureModule() : V3Module(2)
    {
        protected override CKR C_VerifySignatureInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key, ReadOnlySpan<byte> signature) => CKR.CKR_OK;

        protected override CKR C_VerifySignature(NativeCULong session, ReadOnlySpan<byte> data) => CKR.CKR_OK;
    }

    [Fact]
    public void PartialGroup_SendsTheCallItHas_AndRefusesTheOneItLacks_NamingTheMissingFunction()
    {
        using var module = new OneShotVerifySignatureModule();
        using Pkcs11SessionCore session = module.CreateSession();
        var mechanism = new Mechanism(CKM.CKM_SHA256_RSA_PKCS);

        Assert.Equal(0, (int)(module.LowLevel.ApiSet & Pkcs11ApiSet.VerifySignature));
        Assert.True(session.VerifySignature(mechanism, new ObjectHandle(1), [9, 9], [1, 2, 3]));
        Assert.Equal(1, module.CallCount("C_VerifySignatureInit"));

        using var input = new MemoryStream([1, 2, 3]);
        var ex = Assert.Throws<Pkcs11NotSupportedException>(() => session.VerifySignature(mechanism, new ObjectHandle(1), [9, 9], input));
        AssertRefusedBeforeTheModule(ex, Pkcs11ApiSet.VerifySignature, "C_VerifySignatureUpdate");
        Assert.Equal(1, module.CallCount("C_VerifySignatureInit"));
    }

    // The function is in the table and the module refuses it: the same type, with the module as its origin and no
    // group named, since the table had it.
    [Fact]
    public void ModulesFunctionNotSupported_IsTheSameType_FromTheModule()
    {
        using var module = new RefusingCancelModule();
        using Pkcs11SessionCore session = module.CreateSession();

        var ex = Assert.Throws<Pkcs11NotSupportedException>(() => session.CancelOperations(CKF.CKF_SIGN));
        Assert.Equal(Pkcs11ErrorOrigin.Module, ex.Origin);
        Assert.Equal(CKR.CKR_FUNCTION_NOT_SUPPORTED, ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorCategory.NotSupported, ex.Category);
        Assert.Null(ex.RequiredApi);
        Assert.Equal(1, module.CallCount("C_SessionCancel"));
    }

    [Fact]
    public void DisposedLibrary_ThrowsObjectDisposed()
    {
        using var module = new V3Module(2);
        Pkcs11Library library = module.Load();
        library.Dispose();

        Assert.Throws<ObjectDisposedException>(() => library.InterfaceVersion);
        Assert.Throws<ObjectDisposedException>(() => library.ApiSet);
    }

    [Theory]
    [InlineData("2.20")]
    [InlineData("1.0")]
    public void MaximumInterfaceVersion_BelowV240_IsRefused(string version)
        => Assert.Throws<ArgumentOutOfRangeException>(() => new Pkcs11LibraryOptions { MaximumInterfaceVersion = Version.Parse(version) });

    [Theory]
    [InlineData("3.0.0")]
    [InlineData("3.1.0.0")]
    public void MaximumInterfaceVersion_WithBuildOrRevision_IsRefused(string version)
        => Assert.Throws<ArgumentException>(() => new Pkcs11LibraryOptions { MaximumInterfaceVersion = Version.Parse(version) });

    [Fact]
    public void MaximumInterfaceVersion_DefaultsToNone()
        => Assert.Null(new Pkcs11LibraryOptions().MaximumInterfaceVersion);

    private static void AssertRefusedBeforeTheModule(Pkcs11NotSupportedException ex, Pkcs11ApiSet group, string method)
    {
        Assert.Equal(Pkcs11ErrorOrigin.Library, ex.Origin);
        Assert.Equal(CKR.CKR_FUNCTION_NOT_SUPPORTED, ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorCategory.NotSupported, ex.Category);
        Assert.Equal(group, ex.RequiredApi);
        Assert.Equal(method, ex.Method);
        Assert.Contains(method, ex.Message, StringComparison.Ordinal);
        Assert.Contains(group.ToString(), ex.Message, StringComparison.Ordinal);
    }
}
