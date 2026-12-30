using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Exceptions;

public sealed class ExceptionMapperTests
{
    // CKR_OK is not an error, and CKR_VENDOR_DEFINED marks where the vendor range starts: neither is a code a module
    // fails with by name, so neither has an entry. Every other member must.
    private static readonly CKR[] NotErrors = [CKR.CKR_OK, CKR.CKR_VENDOR_DEFINED];

    private static IEnumerable<CKR> ErrorCodes() => Enum.GetValues<CKR>().Except(NotErrors);

    public static TheoryData<CKR> AllErrorCodes() => [.. ErrorCodes()];

    // A spec bump that adds a CKR member fails here until the member is classified, rather than raising
    // Pkcs11UnclassifiedException with no category in silence.
    [Fact]
    public void Table_ClassifiesEveryCkrMember()
    {
        CKR[] missing = [.. ErrorCodes().Where(static rv => !ExceptionMapper.Table.ContainsKey(rv))];

        Assert.True(missing.Length == 0, $"CKR members with no entry in ExceptionMapper.Table: {string.Join(", ", missing)}");
    }

    [Fact]
    public void Table_HasNoEntryForCodesThatAreNotErrors()
        => Assert.All(NotErrors, static rv => Assert.False(ExceptionMapper.Table.ContainsKey(rv), $"{rv} has an entry"));

    // An entry for an undefined value would be dead: every key must be a CKR member.
    [Fact]
    public void Table_HasOnlyDefinedCodes()
        => Assert.All(ExceptionMapper.Table.Keys, static rv => Assert.True(Enum.IsDefined(rv), $"0x{(ulong)rv:X8}"));

    [Theory]
    [MemberData(nameof(AllErrorCodes))]
    public void Table_EveryEntryHasACategory_AndAWellFormedDescription(CKR rv)
    {
        CkrInfo info = ExceptionMapper.Table[rv];

        Assert.NotEqual(Pkcs11ErrorCategory.Unclassified, info.Category);
        Assert.True(Enum.IsDefined(info.Category));
        // Empty where the code's name says it all; otherwise it ends a sentence the message starts: lower case, no
        // final period, no surrounding space.
        if (info.Description.Length == 0)
            return;
        Assert.True(char.IsLower(info.Description[0]), info.Description);
        Assert.False(info.Description.EndsWith('.'), info.Description);
        Assert.Equal(info.Description.Trim(), info.Description);
    }

    [Fact]
    public void Map_DefaultMessage_WithNoDescription_EndsAtTheCode()
        => Assert.Equal("PKCS#11 method C_GenerateRandom returned CKR_RANDOM_NO_RNG.",
            ExceptionMapper.Map(CKR.CKR_RANDOM_NO_RNG, "C_GenerateRandom").Message);

    // Each code's exception type is its category's, or Pkcs11UnclassifiedException for a category with no type.
    [Theory]
    [MemberData(nameof(AllErrorCodes))]
    public void Map_RaisesTheTypeOfTheCodesCategory(CKR rv)
    {
        Pkcs11Exception ex = ExceptionMapper.Map(rv, "C_Sign");
        Pkcs11ErrorCategory category = ExceptionMapper.Table[rv].Category;

        Assert.Equal(rv, ex.ReturnValue);
        Assert.Equal("C_Sign", ex.Method);
        Assert.Equal(category, ex.Category);
        Assert.Equal(ExceptionMapper.Table[rv].Traits, ex.Traits);
        if (ex is Pkcs11UnclassifiedException)
            Assert.Equal(Pkcs11ErrorCategory.Unclassified, ExceptionMapper.CategoryOf(ex));
        else
            Assert.Equal(category, ExceptionMapper.CategoryOf(ex));
    }

    public static TheoryData<CKR, Type> TypeCases() => new()
    {
        // Every code an existing type already covered stays with it, so existing catch clauses still catch it.
        { CKR.CKR_PIN_INCORRECT, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_PIN_INVALID, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_PIN_LEN_RANGE, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_PIN_EXPIRED, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_PIN_LOCKED, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_PIN_TOO_WEAK, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_USER_ALREADY_LOGGED_IN, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_USER_NOT_LOGGED_IN, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_USER_PIN_NOT_INITIALIZED, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_USER_TYPE_INVALID, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_USER_ANOTHER_ALREADY_LOGGED_IN, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_USER_TOO_MANY_TYPES, typeof(Pkcs11AuthenticationException) },
        { CKR.CKR_SESSION_CLOSED, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_COUNT, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_HANDLE_INVALID, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_PARALLEL_NOT_SUPPORTED, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_READ_ONLY, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_EXISTS, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_READ_ONLY_EXISTS, typeof(Pkcs11SessionException) },
        { CKR.CKR_SESSION_READ_WRITE_SO_EXISTS, typeof(Pkcs11SessionException) },
        { CKR.CKR_TOKEN_NOT_PRESENT, typeof(Pkcs11TokenException) },
        { CKR.CKR_TOKEN_NOT_RECOGNIZED, typeof(Pkcs11TokenException) },
        { CKR.CKR_TOKEN_WRITE_PROTECTED, typeof(Pkcs11TokenException) },
        { CKR.CKR_TOKEN_RESOURCE_EXCEEDED, typeof(Pkcs11TokenException) },
        { CKR.CKR_DEVICE_ERROR, typeof(Pkcs11TokenException) },
        { CKR.CKR_DEVICE_MEMORY, typeof(Pkcs11TokenException) },
        { CKR.CKR_DEVICE_REMOVED, typeof(Pkcs11TokenException) },
        { CKR.CKR_MECHANISM_INVALID, typeof(Pkcs11MechanismException) },
        { CKR.CKR_MECHANISM_PARAM_INVALID, typeof(Pkcs11MechanismException) },
        { CKR.CKR_KEY_FUNCTION_NOT_PERMITTED, typeof(Pkcs11MechanismException) },
        { CKR.CKR_OBJECT_HANDLE_INVALID, typeof(Pkcs11ObjectException) },
        { CKR.CKR_KEY_HANDLE_INVALID, typeof(Pkcs11ObjectException) },
        { CKR.CKR_WRAPPING_KEY_HANDLE_INVALID, typeof(Pkcs11ObjectException) },
        { CKR.CKR_UNWRAPPING_KEY_HANDLE_INVALID, typeof(Pkcs11ObjectException) },
        { CKR.CKR_ATTRIBUTE_SENSITIVE, typeof(Pkcs11ObjectException) },
        { CKR.CKR_ARGUMENTS_BAD, typeof(Pkcs11ArgumentException) },
        { CKR.CKR_DATA_INVALID, typeof(Pkcs11ArgumentException) },
        { CKR.CKR_DATA_LEN_RANGE, typeof(Pkcs11ArgumentException) },
        { CKR.CKR_BUFFER_TOO_SMALL, typeof(Pkcs11ArgumentException) },
        { CKR.CKR_GENERAL_ERROR, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_FUNCTION_FAILED, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_HOST_MEMORY, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_CRYPTOKI_NOT_INITIALIZED, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_OPERATION_ACTIVE, typeof(Pkcs11UnclassifiedException) },

        // The attribute template codes moved to Pkcs11TemplateException, which derives from Pkcs11ObjectException.
        { CKR.CKR_ATTRIBUTE_READ_ONLY, typeof(Pkcs11TemplateException) },
        { CKR.CKR_ATTRIBUTE_TYPE_INVALID, typeof(Pkcs11TemplateException) },
        { CKR.CKR_ATTRIBUTE_VALUE_INVALID, typeof(Pkcs11TemplateException) },

        // Newly typed codes.
        { CKR.CKR_TEMPLATE_INCOMPLETE, typeof(Pkcs11TemplateException) },
        { CKR.CKR_TEMPLATE_INCONSISTENT, typeof(Pkcs11TemplateException) },
        { CKR.CKR_KEY_TYPE_INCONSISTENT, typeof(Pkcs11KeyException) },
        { CKR.CKR_KEY_SIZE_RANGE, typeof(Pkcs11KeyException) },
        { CKR.CKR_KEY_UNEXTRACTABLE, typeof(Pkcs11KeyException) },
        { CKR.CKR_KEY_NOT_WRAPPABLE, typeof(Pkcs11KeyException) },
        { CKR.CKR_WRAPPED_KEY_INVALID, typeof(Pkcs11KeyException) },
        { CKR.CKR_WRAPPED_KEY_LEN_RANGE, typeof(Pkcs11KeyException) },
        { CKR.CKR_WRAPPING_KEY_SIZE_RANGE, typeof(Pkcs11KeyException) },
        { CKR.CKR_WRAPPING_KEY_TYPE_INCONSISTENT, typeof(Pkcs11KeyException) },
        { CKR.CKR_UNWRAPPING_KEY_SIZE_RANGE, typeof(Pkcs11KeyException) },
        { CKR.CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, typeof(Pkcs11KeyException) },
        { CKR.CKR_KEY_EXHAUSTED, typeof(Pkcs11KeyException) },
        { CKR.CKR_ENCRYPTED_DATA_LEN_RANGE, typeof(Pkcs11ArgumentException) },
        { CKR.CKR_SLOT_ID_INVALID, typeof(Pkcs11TokenException) },
        { CKR.CKR_TOKEN_NOT_INITIALIZED, typeof(Pkcs11TokenException) },

        // The NotSupported category has a type of its own, the one a call refused before the module also raises.
        { CKR.CKR_FUNCTION_NOT_SUPPORTED, typeof(Pkcs11NotSupportedException) },
        { CKR.CKR_CURVE_NOT_SUPPORTED, typeof(Pkcs11NotSupportedException) },
        { CKR.CKR_PARAMETER_SET_NOT_SUPPORTED, typeof(Pkcs11NotSupportedException) },
        { CKR.CKR_OPERATION_NOT_VALIDATED, typeof(Pkcs11NotSupportedException) },
        { CKR.CKR_SIGNATURE_INVALID, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_SIGNATURE_LEN_RANGE, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_ENCRYPTED_DATA_INVALID, typeof(Pkcs11UnclassifiedException) },
        { CKR.CKR_OPERATION_NOT_INITIALIZED, typeof(Pkcs11UnclassifiedException) },
    };

    [Theory]
    [MemberData(nameof(TypeCases))]
    public void Map_RaisesTheExpectedType(CKR rv, Type expected)
        => Assert.IsType(expected, ExceptionMapper.Map(rv, "C_GenerateKey"));

    [Theory]
    [InlineData(CKR.CKR_TEMPLATE_INCOMPLETE)]
    [InlineData(CKR.CKR_ATTRIBUTE_VALUE_INVALID)]
    public void Map_TemplateCode_IsCaughtAsAnObjectException(CKR rv)
        => Assert.IsType<Pkcs11ObjectException>(ExceptionMapper.Map(rv, "C_CreateObject"), exactMatch: false);

    // Security: a retry loop that tests Transient must never replay a C_Login, since every refusal counts toward the
    // token's lockout (the reason RefusedPins exists).
    [Fact]
    public void Traits_NoAuthenticationCodeIsTransient()
        => Assert.All(
            ExceptionMapper.Table.Where(static e => e.Value.Category == Pkcs11ErrorCategory.Authentication),
            static e => Assert.False(e.Value.Traits.HasFlag(Pkcs11ErrorTraits.Transient), $"{e.Key} is Transient"));

    [Fact]
    public void Traits_TransientAndCallerErrorExcludeEachOther()
        => Assert.All(ExceptionMapper.Table, static e => Assert.False(
            e.Value.Traits.HasFlag(Pkcs11ErrorTraits.Transient | Pkcs11ErrorTraits.CallerError), $"{e.Key}"));

    // The library's session-loss rule (Pkcs11SessionCore.IsSessionLoss) is this trait: pinned to the five codes it
    // was written for, so a table change that would change which sessions are dropped fails here first.
    [Fact]
    public void Traits_InvalidatesSession_IsExactlyTheSessionLossCodes()
    {
        CKR[] expected =
        [
            CKR.CKR_SESSION_CLOSED, CKR.CKR_SESSION_HANDLE_INVALID, CKR.CKR_DEVICE_REMOVED, CKR.CKR_TOKEN_NOT_PRESENT,
            CKR.CKR_CRYPTOKI_NOT_INITIALIZED,
        ];

        Assert.Equal(expected.Order(), Having(Pkcs11ErrorTraits.InvalidatesSession).Order());
        Assert.All(ErrorCodes(), static rv => Assert.Equal(
            Having(Pkcs11ErrorTraits.InvalidatesSession).Contains(rv), Pkcs11SessionCore.IsSessionLoss(rv)));
    }

    // A session lost with the token is closed once by the library; one lost otherwise is closed by the module already.
    [Fact]
    public void Traits_TokenGone_IsTheRemovedTokenCodes()
        => Assert.Equal([CKR.CKR_DEVICE_REMOVED, CKR.CKR_TOKEN_NOT_PRESENT], Having(Pkcs11ErrorTraits.TokenGone).Order());

    [Fact]
    public void Traits_TokenGone_ImpliesTheSessionAndLoginAreGone()
        => Assert.All(Having(Pkcs11ErrorTraits.TokenGone), static rv => Assert.True(ExceptionMapper.Has(rv,
            Pkcs11ErrorTraits.InvalidatesSession | Pkcs11ErrorTraits.InvalidatesLogin), $"{rv}"));

    [Fact]
    public void Traits_InvalidatesLogin_IsTheLoginEndingCodes()
        => Assert.Equal(
            new[] { CKR.CKR_DEVICE_REMOVED, CKR.CKR_TOKEN_NOT_PRESENT, CKR.CKR_USER_NOT_LOGGED_IN, CKR.CKR_CRYPTOKI_NOT_INITIALIZED }
                .Order(),
            Having(Pkcs11ErrorTraits.InvalidatesLogin).Order());

    // A failed check on forged or corrupted data is not a fault of the call.
    [Fact]
    public void Traits_NoVerificationCodeIsACallerError()
        => Assert.All(
            ExceptionMapper.Table.Where(static e => e.Value.Category == Pkcs11ErrorCategory.Verification),
            static e => Assert.Equal(Pkcs11ErrorTraits.None, e.Value.Traits));

    private static IEnumerable<CKR> Having(Pkcs11ErrorTraits trait)
        => ExceptionMapper.Table.Where(e => e.Value.Traits.HasFlag(trait)).Select(static e => e.Key);

    [Fact]
    public void Map_DefaultMessage_NamesTheMethodTheCodeAndItsMeaning()
        => Assert.Equal(
            "PKCS#11 method C_SignInit returned CKR_KEY_TYPE_INCONSISTENT: the key's type is not one the mechanism accepts.",
            ExceptionMapper.Map(CKR.CKR_KEY_TYPE_INCONSISTENT, "C_SignInit").Message);

    [Fact]
    public void Map_ExplicitMessage_IsKept()
        => Assert.Equal("refused", ExceptionMapper.Map(CKR.CKR_KEY_TYPE_INCONSISTENT, "C_SignInit", "refused").Message);

    // Vendor-defined codes (≥ CKR_VENDOR_DEFINED) and codes newer than the CKR enum are
    // spec-legal on the return path. They must land in the typed hierarchy with the raw
    // code preserved and rendered as hex — not escape as a bare conversion error.
    [Theory]
    [InlineData(0x80000123u)]
    [InlineData(0xF0001000u)]
    public void Map_VendorDefinedCkr_ReturnsUnclassifiedWithRawCodeAndHexMessage(uint raw)
    {
        var ckr = (CKR)raw;

        var ex = ExceptionMapper.Map(ckr, "C_Sign");

        Assert.IsType<Pkcs11UnclassifiedException>(ex);
        Assert.Equal(raw, (uint)ex.ReturnValue);
        Assert.Equal("C_Sign", ex.Method);
        Assert.Equal(Pkcs11ErrorCategory.Unclassified, ex.Category);
        Assert.Equal(Pkcs11ErrorTraits.None, ex.Traits);
        Assert.Equal($"PKCS#11 method C_Sign returned vendor-defined CKR 0x{raw:X8}.", ex.Message);
    }

    // Exactly CKR_VENDOR_DEFINED is itself a named member (the range sentinel), so it prints
    // by name like any defined code — only values beyond it fall back to hex.
    [Fact]
    public void Map_VendorDefinedSentinel_PrintsEnumName()
        => Assert.Contains("CKR_VENDOR_DEFINED",
            ExceptionMapper.Map(CKR.CKR_VENDOR_DEFINED, "C_Sign").Message);

    [Fact]
    public void Map_UnrecognizedNonVendorCkr_ReturnsUnclassifiedWithRawCodeAndHexMessage()
    {
        var ckr = (CKR)0x0000FFFFu; // e.g. a code from a future spec revision

        var ex = ExceptionMapper.Map(ckr, "C_Sign");

        Assert.IsType<Pkcs11UnclassifiedException>(ex);
        Assert.Equal(0x0000FFFFu, (uint)ex.ReturnValue);
        Assert.Equal(Pkcs11ErrorCategory.Unclassified, ex.Category);
        Assert.Contains("unrecognized CKR 0x0000FFFF", ex.Message);
    }

    [Fact]
    public void ThrowIfError_VendorDefinedCkr_ThrowsTypedPkcs11Exception()
    {
        var ckr = (CKR)0x80000042u;

        var ex = Assert.ThrowsAny<Pkcs11Exception>(
            () => Pkcs11Exception.ThrowIfError(ckr, "C_GenerateKeyPair"));

        Assert.Equal(ckr, ex.ReturnValue);
    }

    // An exception the library raises without a module's code takes its type's category.
    [Fact]
    public void Category_OfALibraryRaisedLookupFailure_IsItsTypes()
    {
        Assert.Equal(Pkcs11ErrorCategory.Object, new Pkcs11ObjectNotFoundException("C_FindObjects", "none").Category);
        Assert.Equal(Pkcs11ErrorCategory.Object, new Pkcs11AmbiguousObjectException("C_FindObjects", "two").Category);
        Assert.Equal(Pkcs11ErrorCategory.Token,
            new Pkcs11AmbiguousTokenException("C_GetTokenInfo", "two", [new SlotId(1), new SlotId(2)]).Category);
        Assert.Equal(Pkcs11ErrorTraits.None, new Pkcs11ObjectNotFoundException("C_FindObjects", "none").Traits);
    }

    // An exception built with a code takes the code's category and traits, whatever its type.
    [Fact]
    public void Category_OfAnExceptionWithACode_IsTheCodes()
    {
        var lost = new Pkcs11SessionException(CKR.CKR_CRYPTOKI_NOT_INITIALIZED, "C_Sign", "lost");

        Assert.Equal(Pkcs11ErrorCategory.LibraryState, lost.Category);
        Assert.True(lost.Traits.HasFlag(Pkcs11ErrorTraits.InvalidatesSession));
        Assert.True(new Pkcs11LoginEndedException("C_Sign", "ended").Traits.HasFlag(Pkcs11ErrorTraits.InvalidatesLogin));
    }
}
