using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Vectors;

using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Auth;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Sessions;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per Craton HSM gap a gate on <see cref="CratonHsmBackendFixture"/> works around: each reproduces
/// it directly and asserts that it is still there. When a Craton bump brings the fix, the matching test
/// fails, telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("CratonHsm")]
public sealed class CratonHsmQuirkTests(CratonHsmBackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void PrivateObjectWithoutALogin_QuirkStillPresent()
    {
        Pkcs11Slot slot = _backend.Library.GetSlotList().First(s => (NativeCULong)s.SlotId.Value == _backend.SlotId);
        using var session = slot.OpenSessionCore();
        CKR logout = _backend.Library.LowLevelLibrary!.C_Logout((NativeCULong)session.SessionId);
        Assert.True(logout is CKR.CKR_OK or CKR.CKR_USER_NOT_LOGGED_IN, $"C_Logout returned {logout}.");

        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, $"quirk-private-{Guid.NewGuid():N}");
        ObjectHandle? made = null;
        Exception? ex = Record.Exception(() => made = session.CreateObject([attrClass, attrToken, attrPrivate, attrLabel]));
        if (made is { } handle)
        {
            // Since 0.11.5 C_DestroyObject of a private object needs the user: log in to clean up.
            using var pin = new SecurePin(_backend.UserPin.Span);
            session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
            try { session.DestroyObject(handle); }
            finally { session.SendLogout(); }
        }

        Assert.True(ex is null,
            "Craton HSM now refuses a private object with nobody logged in " +
            $"({(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name}): set " +
            "CratonHsmBackendFixture.CratonHsmRefusesPrivateObjectsWithoutALogin to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void PrivateSessionObjectAfterLogout_QuirkStillPresent()
    {
        Pkcs11Slot slot = _backend.Library.GetSlotList().First(s => (NativeCULong)s.SlotId.Value == _backend.SlotId);
        using var session = slot.OpenSessionCore();
        using var pin = new SecurePin(_backend.UserPin.Span);
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, $"quirk-logout-{Guid.NewGuid():N}");
        session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
        ObjectHandle handle = session.CreateObject([attrClass, attrToken, attrPrivate, attrLabel]);
        session.SendLogout();
        session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
        Exception? ex;
        try { ex = Record.Exception(() => { using var read = session.GetAttributeValue(handle, [CKA.CKA_CLASS]); }); }
        finally { session.SendLogout(); }

        Assert.True(ex is null,
            "A private session object no longer outlives C_Logout " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name}): set " +
            "CratonHsmBackendFixture.CratonHsmDestroysPrivateSessionObjectsOnLogout to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void SessionObjectInReadOnlySession_QuirkStillPresent()
    {
        Pkcs11Slot slot = _backend.Library.GetSlotList().First(s => (NativeCULong)s.SlotId.Value == _backend.SlotId);
        using var session = slot.OpenSessionCore(readWrite: false);
        using var pin = new SecurePin(_backend.UserPin.Span);
        session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, $"quirk-ro-{Guid.NewGuid():N}");
        Exception? ex;
        try { ex = Record.Exception(() => session.DestroyObject(session.CreateObject([attrClass, attrToken, attrLabel]))); }
        finally { session.SendLogout(); }

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_SESSION_READ_ONLY },
            "Craton HSM no longer refuses a session object in a read-only session with CKR_SESSION_READ_ONLY " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "CratonHsmBackendFixture.CratonHsmMakesSessionObjectsInReadOnlySessions to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void AllowedMechanismsCopy_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_CannotMakeThatChange(_backend, "CKA_ALLOWED_MECHANISMS, wider"));
        Assert.True(failure is XunitException and not SkipException,
            "Craton HSM no longer lets a copy change CKA_ALLOWED_MECHANISMS: set " +
            "CratonHsmBackendFixture.CratonHsmKeepsAllowedMechanismsOnACopy to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void DerivedKeyHistory_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => KeyProvenanceTestCases.Assert_DerivedKey_TakesItsHistoryFromTheBase(_backend, "ECDH"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKA_ALWAYS_SENSITIVE is False", StringComparison.Ordinal),
            $"An ECDH key from an always-sensitive base no longer reports CKA_ALWAYS_SENSITIVE FALSE ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmGivesADerivedKeyItsBasesHistory to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("C_WrapKey with a data object as the wrapping key")]
    [InlineData("C_UnwrapKey with a certificate as the unwrapping key")]
    public void WrappingKeyRefusal_QuirkStillPresent(string misuse)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_NonKeyObject_IsRefusedAsAKey(_backend, misuse));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_KEY_TYPE_INCONSISTENT", StringComparison.Ordinal),
            $"{misuse} is no longer refused with CKR_KEY_TYPE_INCONSISTENT ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmNamesTheWrappingKeyInARefusal to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void RestoredSignature_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_SignState_RestoredWithAnotherKey_IsKeyChanged(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_GENERAL_ERROR", StringComparison.Ordinal),
            $"A restored ECDSA signing state no longer fails its next C_SignUpdate with CKR_GENERAL_ERROR ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmContinuesARestoredSignature to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void PublicKeyWithoutALogin_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => SessionConformanceTestCases.Assert_PublicTokenObjects_WithoutALogin_AreMadeAndKept(_backend));
        Assert.True(failure is Pkcs11Exception { ReturnValue: CKR.CKR_USER_NOT_LOGGED_IN },
            $"Craton HSM no longer refuses a public key with nobody logged in ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmMakesPublicKeysWithoutALogin to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void PinCountFlags_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => TokenAdministrationTestCases.Assert_WrongPins_RaiseTheRetryFlags_UntilTheLock(_backend, tries: 10));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKF_SO_PIN_COUNT_LOW is not set after a wrong SO PIN", StringComparison.Ordinal),
            $"A wrong SO PIN now raises CKF_SO_PIN_COUNT_LOW ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmReportsThePinCountFlags to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("encrypt; empty")]
    [InlineData("wrapping key; names another")]
    [InlineData("unwrapping key; empty")]
    public void KeysAllowedMechanisms_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => KeyCapabilityEnforcementTestCases.Assert_AllowedMechanisms_AreEnforced(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was done", StringComparison.Ordinal),
            $"Craton HSM now holds a key to its CKA_ALLOWED_MECHANISMS ({row}: {failure?.Message ?? "the case passes"}): make " +
            "CratonHsmBackendFixture.CratonHsmEnforcesTheKeysAllowedMechanisms true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("C_WrapKey wrapping key")]
    [InlineData("C_WrapKey wrapped key")]
    [InlineData("C_UnwrapKey unwrapping key")]
    public void DestroyedKeyRole_QuirkStillPresent(string role)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, role));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as the {role} now gets the spec's code ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmNamesADestroyedKeysRole to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void MalformedEcPoint_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_MalformedEcPublicKey_IsRefused(_backend, "P-256: off the curve"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"A P-256 public key whose point is off the curve is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmValidatesAnImportedEcPoint to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void PqcKeyOfTheWrongLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, "ML-DSA-65", "a public key 1 byte short"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An ML-DSA-65 public key one byte short is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmChecksTheLengthOfAPqcKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void MlDsaBadSeed_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => PqcImportTestCases.Assert_PqcPrivateKey_BadSeed_IsRefused(_backend, "ML-DSA-65", "a seed 1 byte long"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An ML-DSA-65 private key from a 33-byte seed is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmChecksTheSeedOfAnImportedMlDsaKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void PssSaltLength_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_SHA256_RSA_PKCS_PSS);
        Dictionary<int, string> outcomes = [];
        WycheproofRsaPssTestCases.Run(_backend,
            WycheproofVectors.RsaPssVerifications.Where(v => v.File == "rsa_pss_2048_sha256_mgf1_0_test" && v.TcId is 1 or 69),
            "combined", (v, outcome) => outcomes[v.TcId] = outcome);
        Assert.True(outcomes[1] == WycheproofVerdicts.Refused && outcomes[69] == WycheproofVerdicts.Verified,
            $"Craton HSM now verifies under the salt length asked (sLen 0: tcId 1, valid, {outcomes[1]}; tcId 69, a 32-byte salt, " +
            $"{outcomes[69]}): set CratonHsmBackendFixture.CratonHsmVerifiesThePssSaltLengthAsked to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("CKM_AES_CBC")]
    [InlineData("CKM_AES_GCM")]
    [InlineData("CKM_RSA_PKCS_OAEP")]
    [InlineData("CKM_RSA_PKCS_PSS")]
    [InlineData("CKM_SHA256_RSA_PKCS_PSS")]
    public void MissingMechanismParameter_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_ParameterRequiredMechanism_WithNoParameter_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"Craton HSM now refuses a mechanism given no parameter ({row}: {failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmRefusesAMissingMechanismParameter to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("CKK_DES3")]
    [InlineData("CKK_DES")]
    [InlineData("CKK_AES with CKA_VALUE_LEN 32")]
    public void UnwrapAsAnotherShape_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 16-byte AES key no longer unwraps as a key of another type or length ({row}: {failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmChecksAnUnwrappedKeysShape to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("C_GenerateKey with a 1-byte CKA_VALUE_LEN")]
    public void ShortKeyGenValueLen_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Objects.ObjectConformanceTestCases.Assert_MalformedKeyGenAttribute_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A one-byte CKA_VALUE_LEN no longer generates a key ({row}: {failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmRefusesAShortKeyGenValueLen to true and delete this test.");
    }

    // === Nested template read-back ===

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void NestedTemplateReadBack_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => KekTemplateEnforcementTestCases.Assert_KekTemplates_ReadBackAsSet(_backend));
        Assert.True(failure is Pkcs11AttributeException { Attribute: CKA.CKA_WRAP_TEMPLATE },
            $"Craton HSM now reads back CKA_WRAP_TEMPLATE as a CK_ATTRIBUTE array ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmReadsBackANestedTemplate to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void DeriveTemplateDropped_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => KekTemplateEnforcementTestCases.Assert_DeriveTemplate_ReadsBackAsSet(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKA_DERIVE_TEMPLATE reads as unavailable", StringComparison.Ordinal),
            $"Craton HSM no longer drops CKA_DERIVE_TEMPLATE in C_GenerateKey ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmKeepsADeriveTemplate to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("AES-CBC-PAD")]
    [InlineData("AES-GCM")]
    public void AllZeroIv_QuirkStillPresent(string mode)
    {
        var ex = Record.Exception(() =>
        {
            if (mode == "AES-GCM")
                Algorithms.AesGcmPkcs11TestCases.Assert_EncryptDecrypt_FilledInputs_MatchBcl(_backend, 32, 0x00, 0x00, 0x00, 16, 0);
            else
                Algorithms.AesPkcs11TestCases.Assert_Cbc_FilledInputs_MatchBcl(_backend, 32, 0x00, 0x00, 0xFF, 31);
        });

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_MECHANISM_PARAM_INVALID },
            $"{mode} with an all-zero IV is no longer refused with CKR_MECHANISM_PARAM_INVALID " +
            $"(got {ex?.Message ?? "no exception"}): set CratonHsmBackendFixture.CratonHsmTakesAnAllZeroIv to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void UnwrapAPrivateKey_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_AesKeyWrap_ZeroPaddedPrivateKey_Unwraps(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("returned CKR_TEMPLATE_INCONSISTENT", StringComparison.Ordinal),
            $"C_UnwrapKey now makes a private key ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmUnwrapsPrivateKeys to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [InlineData("NotSensitive")]
    [InlineData("Sensitive")]
    [InlineData("SetAttributeValue")]
    [InlineData("CopyObject")]
    public void UnextractableWrapCode_QuirkStillPresent(string how)
    {
        Exception? failure = Record.Exception(() => WrapUnwrapKeyTestCases.Assert_WrapKey_RefusesEveryUnextractableKey(_backend, CKM.CKM_AES_KEY_WRAP, how));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_KEY_FUNCTION_NOT_PERMITTED", StringComparison.Ordinal),
            $"Craton HSM no longer refuses an unextractable key ({how}) with CKR_KEY_FUNCTION_NOT_PERMITTED ({failure?.Message ?? "the case passes"}): set " +
            "CratonHsmBackendFixture.CratonHsmReportsAnUnextractableKeyAsUnextractable to true and delete this test.");
    }
}
