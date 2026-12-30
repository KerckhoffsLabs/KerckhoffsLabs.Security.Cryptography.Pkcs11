using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Exceptions;

/// <summary>
/// <see cref="Pkcs11Exception.Origin"/> says how to read <see cref="Pkcs11Exception.ReturnValue"/>: the module's answer,
/// or a code the library chose for a failure it found itself. And the two library-raised shapes this adds: a module
/// that broke its contract, and a context login that cannot be made.
/// </summary>
public sealed class ErrorOriginTests
{
    [Fact]
    public void MappedFromAModuleAnswer_IsModule()
    {
        Pkcs11Exception ex = Pkcs11Exception.Create(CKR.CKR_KEY_TYPE_INCONSISTENT, "C_SignInit");

        Assert.Equal(Pkcs11ErrorOrigin.Module, ex.Origin);
        Assert.Equal(CKR.CKR_KEY_TYPE_INCONSISTENT, ex.ReturnValue);
    }

    // The public constructors, as a test double raising the module's code would call them.
    [Fact]
    public void PublicCategoryConstructor_IsModule()
        => Assert.Equal(Pkcs11ErrorOrigin.Module, new Pkcs11SessionException(CKR.CKR_SESSION_HANDLE_INVALID, "C_Sign", null).Origin);

    [Fact]
    public void ExplainedModuleAnswer_IsModule()
        => Assert.Equal(Pkcs11ErrorOrigin.Module,
            Pkcs11Exception.Create(CKR.CKR_SESSION_READ_ONLY, "C_CreateObject", "The session is read-only.").Origin);

    // A refusal before the module keeps the type of the code it would have answered, and says it never reached it.
    [Fact]
    public void FromLibrary_KeepsTheCategoryType_IsLibrary()
    {
        Pkcs11Exception ex = Pkcs11Exception.FromLibrary(CKR.CKR_SESSION_EXISTS, "C_InitToken", "Close the sessions first.");

        Assert.IsType<Pkcs11SessionException>(ex);
        Assert.Equal(Pkcs11ErrorOrigin.Library, ex.Origin);
        Assert.Equal(CKR.CKR_SESSION_EXISTS, ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorCategory.Session, ex.Category);
        Assert.Equal("Close the sessions first.", ex.Message);
    }

    public static TheoryData<Pkcs11Exception, CKR> LibraryRaisedTypes => new()
    {
        { new Pkcs11ObjectNotFoundException("C_FindObjects", null), CKR.CKR_OK },
        { new Pkcs11AmbiguousObjectException("C_FindObjects", null), CKR.CKR_OK },
        { new Pkcs11AmbiguousTokenException("C_GetTokenInfo", null, [new SlotId(1), new SlotId(2)]), CKR.CKR_OK },
        { new Pkcs11LoginEndedException("C_Sign", null), CKR.CKR_USER_NOT_LOGGED_IN },
        { new Pkcs11ForeignLoginException(CKR.CKR_USER_ALREADY_LOGGED_IN, "C_Login", null), CKR.CKR_USER_ALREADY_LOGGED_IN },
        { new Pkcs11ContextAuthenticationException("C_Login", null), CKR.CKR_USER_NOT_LOGGED_IN },
    };

    [Theory]
    [MemberData(nameof(LibraryRaisedTypes))]
    public void LibraryRaisedType_IsLibrary(Pkcs11Exception ex, CKR returnValue)
    {
        Assert.Equal(Pkcs11ErrorOrigin.Library, ex.Origin);
        Assert.Equal(returnValue, ex.ReturnValue);
    }

    // The ambiguous-token constructor still keeps the slots it was given (it lost its primary constructor here).
    [Fact]
    public void AmbiguousToken_KeepsSlotIds()
        => Assert.Equal([new SlotId(1), new SlotId(2)],
            new Pkcs11AmbiguousTokenException("C_GetTokenInfo", null, [new SlotId(1), new SlotId(2)]).SlotIds);

    // -----------------------------------------------------------------------
    // Pkcs11ContextAuthenticationException
    // -----------------------------------------------------------------------

    // A missing ContextAuthentication is the caller's configuration: its traits say so, not CKR_USER_NOT_LOGGED_IN's
    // InvalidatesLogin, which would send a caller (or a pool) to log in again for nothing.
    [Fact]
    public void ContextAuthentication_IsAnAuthenticationFault_OfTheCaller()
    {
        var ex = new Pkcs11ContextAuthenticationException("C_Login", "Set Pkcs11Session.ContextAuthentication.");

        Assert.IsType<Pkcs11AuthenticationException>(ex, exactMatch: false);
        Assert.IsType<CryptographicException>(ex, exactMatch: false);
        Assert.Equal(Pkcs11ErrorCategory.Authentication, ex.Category);
        Assert.Equal(Pkcs11ErrorTraits.CallerError, ex.Traits);
        Assert.False(ex.Traits.HasFlag(Pkcs11ErrorTraits.InvalidatesLogin));
        Assert.Equal("C_Login", ex.Method);
    }

    // The ended login it is modelled on keeps the code's traits: its login has ended.
    [Fact]
    public void LoginEnded_KeepsInvalidatesLogin()
        => Assert.True(new Pkcs11LoginEndedException("C_Sign", null).Traits.HasFlag(Pkcs11ErrorTraits.InvalidatesLogin));

    // -----------------------------------------------------------------------
    // Pkcs11ModuleContractException
    // -----------------------------------------------------------------------

    [Fact]
    public void ModuleContract_IsTheModulesGeneralFault()
    {
        var ex = new Pkcs11ModuleContractException("C_Sign", null);

        Assert.IsType<Pkcs11Exception>(ex, exactMatch: false);
        Assert.IsType<CryptographicException>(ex, exactMatch: false);
        Assert.Equal(Pkcs11ErrorOrigin.Module, ex.Origin);
        Assert.Equal(CKR.CKR_OK, ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorCategory.General, ex.Category);
        Assert.Equal(Pkcs11ErrorTraits.None, ex.Traits);
        Assert.Equal("C_Sign", ex.Method);
    }

    [Fact]
    public void ModuleContract_WrongLength_NamesTheFunctionAndBothLengths()
    {
        Pkcs11ModuleContractException ex = Pkcs11ModuleContractException.WrongLength("C_Sign", "HMAC", 31, 32);

        Assert.Equal("C_Sign", ex.Method);
        Assert.StartsWith("C_Sign: the module returned a 31-byte HMAC; expected 32 bytes.", ex.Message, StringComparison.Ordinal);
        Assert.Contains("fault of the module", ex.Message, StringComparison.Ordinal);
    }

    // The adapters word it alike, through the public constructor (Algorithms reaches nothing internal elsewhere).
    [Fact]
    public void ModuleContract_FromAnAdapter_IsWordedAlike()
        => Assert.Equal(Pkcs11ModuleContractException.WrongLength("C_Sign", "HMAC", 31, 32).Message,
            ModuleOutput.WrongLength("C_Sign", "HMAC", 31, 32).Message);

    [Fact]
    public void ModuleContract_TooLong_NamesTheLimit()
        => Assert.StartsWith("C_Encrypt: the module needed more than 48 bytes for the AES-GCM ciphertext and tag",
            ModuleOutput.TooLong("C_Encrypt", "AES-GCM ciphertext and tag", 48).Message, StringComparison.Ordinal);

    [Fact]
    public void ModuleContract_Misreported_NamesTheFunction()
        => Assert.StartsWith("C_GetSlotList: the module reported writing 3 into a buffer of 2.",
            Pkcs11ModuleContractException.Misreported("C_GetSlotList", "reported writing 3 into a buffer of 2").Message,
            StringComparison.Ordinal);

    [Fact]
    public void ModuleContract_Exceeds_NamesTheLimit()
        => Assert.StartsWith("C_Decrypt: the module returned a 40-byte unwrapped key; at most 32 bytes are possible.",
            ModuleOutput.Exceeds("C_Decrypt", "unwrapped key", 40, 32).Message, StringComparison.Ordinal);
}
