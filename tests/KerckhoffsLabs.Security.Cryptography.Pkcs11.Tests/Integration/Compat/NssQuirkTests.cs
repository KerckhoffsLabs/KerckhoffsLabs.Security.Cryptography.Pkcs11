using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Mechanisms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Verify;
using Xunit.Sdk;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Compat;

/// <summary>
/// One test per NSS softoken bug a gate on <see cref="NssBackendFixture"/> works around: each reproduces
/// the bug directly and asserts that it is still there. When an NSS bump brings the upstream fix, the
/// matching test fails, telling us to remove the gate so the shared test cases run again.
/// </summary>
[Collection("Nss")]
public sealed class NssQuirkTests(NssBackendFixture backend)
{
    private readonly IPkcs11Backend _backend = backend;

    // https://bugzilla.mozilla.org/show_bug.cgi?id=2075845
    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CmacVerify_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_AES_CMAC);
        using var session = _backend.OpenSession();
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label($"quirk-cmac-{Guid.NewGuid():N}").Value(new byte[16]).Sign().Verify().Build();
        using var key = session.ImportKey(template);
        var cmac = new Mechanism(CKM.CKM_AES_CMAC);
        byte[] mac = key.Sign(cmac, [1, 2, 3]);

        var ex = Record.Exception(() => key.Verify(cmac, [1, 2, 3], mac));

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_MECHANISM_INVALID },
            "C_VerifyInit with CKM_AES_CMAC no longer gives CKR_MECHANISM_INVALID " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): set " +
            "NssBackendFixture.SupportsCmacVerify to true and delete this test.");
    }

    // https://bugzilla.mozilla.org/show_bug.cgi?id=2075840
    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void GeneratedKeyLocal_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        using var session = _backend.OpenSession();
        using var template = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Label($"quirk-local-{Guid.NewGuid():N}").ValueLen(32).Encrypt().Build();
        using var key = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template);
        using var attributes = key.GetAttributeValue(CKA.CKA_LOCAL);

        Assert.False(attributes[0].GetValueAsBool(),
            "A key NSS generates now reports CKA_LOCAL true: set NssBackendFixture.SupportsLocalOnGeneratedKeys " +
            "to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SecondKeyExtractable_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_KeyMadeFromAProtectedKey_KeepsItsProtection(_backend, "CONCATENATE_BASE_AND_KEY, protected second key; unextractable only"));
        Assert.True(failure is XunitException and not SkipException,
            "NSS now takes the second key's CKA_EXTRACTABLE in CKM_CONCATENATE_BASE_AND_KEY: make " +
            "NssBackendFixture.TakesTheSecondKeysExtractability true and delete this test.");
    }

    // The mechanism-coverage quirks below drive mechanisms outside the default policy on purpose, under a scoped
    // AllowInsecure lease; the compile-time policy analyzer flags them, so it is off for these tests only.
#pragma warning disable KLPKCS11008, KLPKCS11009
    private void WithInsecureSession(Action<Internal.Pkcs11SessionCore> body)
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        try
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            body(session);
        }
        finally { TestKeys.LogoutIfRequired(_backend, session); }
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Md2HmacBlockLength_QuirkStillPresent()
    {
        _backend.RequireMechanisms(CKM.CKM_MD2_HMAC, CKM.CKM_MD2);
        bool paddedTo64 = false;
        WithInsecureSession(session =>
        {
            byte[] key = [.. Enumerable.Range(0, 16).Select(i => (byte)(0x0B + i))];
            byte[] message = "probe"u8.ToArray();
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var sign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var value = new ObjectAttribute(CKA.CKA_VALUE, key);
            Internal.ObjectHandle handle = session.CreateObject([keyClass, keyType, token, sign, value]);
            try
            {
                byte[] mac = session.Sign(new Mechanism(CKM.CKM_MD2_HMAC), handle, message);
                byte[] Md2(byte[] data) => session.Digest(new Mechanism(CKM.CKM_MD2), data);
                byte[] padded = new byte[64];
                key.CopyTo(padded, 0);
                byte[] inner = Md2([.. padded.Select(b => (byte)(b ^ 0x36)), .. message]);
                paddedTo64 = Md2([.. padded.Select(b => (byte)(b ^ 0x5C)), .. inner]).AsSpan().SequenceEqual(mac);
            }
            finally { session.DestroyObject(handle); }
        });

        Assert.True(paddedTo64,
            "CKM_MD2_HMAC no longer pads the key to a 64-byte block: make " +
            "NssBackendFixture.NssRunsMd2HmacOverItsBlockSize true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CamelliaValueLen_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_CAMELLIA_KEY_GEN);
        Exception? ex = null;
        WithInsecureSession(session =>
        {
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, 16UL);
            using var encrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            Internal.ObjectHandle key = session.GenerateKey(new Mechanism(CKM.CKM_CAMELLIA_KEY_GEN), [keyClass, token, length, encrypt]);
            try
            {
                ex = Record.Exception(() =>
                {
                    using var read = session.GetAttributeValue(key, [CKA.CKA_VALUE_LEN]);
                    _ = read[0].GetValueAsUlong();
                });
            }
            finally { session.DestroyObject(key); }
        });

        Assert.True(ex is Pkcs11AttributeException,
            "CKA_VALUE_LEN of a generated Camellia key can now be read " +
            $"(got {ex?.GetType().Name ?? "a value"}): make NssBackendFixture.NssReadsAGeneratedCamelliaKeysLength true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void ExtractKeyFromKeyWrap_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_EXTRACT_KEY_FROM_KEY);
        Exception? ex = null;
        WithInsecureSession(session =>
        {
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var derive = new ObjectAttribute(CKA.CKA_DERIVE, true);
            using var value = new ObjectAttribute(CKA.CKA_VALUE, [0x32, 0x9F, 0x84, 0xA9]);
            Internal.ObjectHandle baseKey = session.CreateObject([keyClass, keyType, token, derive, value]);
            try
            {
                byte[] bit21 = new byte[Native.UnmanagedMemory.NativeULongSize];
                bit21[0] = 21; // little-endian CK_ULONG
                using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, 2UL);
                ex = Record.Exception(() =>
                    session.DestroyObject(session.DeriveKey(new Mechanism(CKM.CKM_EXTRACT_KEY_FROM_KEY, bit21), baseKey, [keyClass, keyType, token, length])));
            }
            finally { session.DestroyObject(baseKey); }
        });

        Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_MECHANISM_PARAM_INVALID },
            "CKM_EXTRACT_KEY_FROM_KEY from bit 21 of a 4-byte key no longer gives CKR_MECHANISM_PARAM_INVALID " +
            $"(got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "no exception"}): make " +
            "NssBackendFixture.NssExtractsAroundTheEndOfTheKey true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void GeneratedKeyMechanism_QuirkStillPresent()
    {
        Exception? ex = null;
        WithInsecureSession(session =>
        {
            using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
            using var encrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            Internal.ObjectHandle key = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [keyClass, token, length, encrypt]);
            try
            {
                ex = Record.Exception(() =>
                {
                    using var read = session.GetAttributeValue(key, [CKA.CKA_KEY_GEN_MECHANISM]);
                    _ = read[0].GetValueAsUlong();
                });
            }
            finally { session.DestroyObject(key); }
        });

        Assert.True(ex is Pkcs11AttributeException,
            $"A generated AES key now has a CKA_KEY_GEN_MECHANISM (got {ex?.GetType().Name ?? "a value"}): make " +
            "NssBackendFixture.NssRecordsAGeneratedKeysMechanism true and delete this test.");
    }
#pragma warning restore KLPKCS11008, KLPKCS11009

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SecondKeysAllowedMechanisms_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_SecondKeysAllowedMechanisms_AreEnforced(_backend, "excludes it"));
        Assert.True(failure is XunitException and not SkipException,
            "NSS now refuses CKM_CONCATENATE_BASE_AND_KEY with a second key whose CKA_ALLOWED_MECHANISMS leaves it out: make " +
            "NssBackendFixture.NssChecksTheSecondKeysAllowedMechanisms true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.OneByteDerivations), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void OneByteKeyDigest_QuirkStillPresent(string derivation)
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_OneByteKeyFromAProtectedKey_GivesNoByteAway(_backend, derivation));
        Assert.True(failure is XunitException and not SkipException,
            $"NSS no longer gives a byte of a protected key away through a one-byte key ({derivation}): make " +
            "NssBackendFixture.NssKeepsAProtectedKeysBytesFromADigest true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void DsaDigestLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_Dsa_DigestOfAnotherLength_IsDataLenRange(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("of a 33-byte digest returned CKR_OK", StringComparison.Ordinal),
            $"NSS no longer signs a 33-byte CKM_DSA digest ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssHoldsDsaToItsDigestLengths true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SigningStateUnsaveable_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_SignState_RestoredWithAnotherKey_IsKeyChanged(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKR_OPERATION_NOT_INITIALIZED", StringComparison.Ordinal),
            $"NSS no longer answers C_GetOperationState during a signature with CKR_OPERATION_NOT_INITIALIZED ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssReportsASigningStateAsUnsaveable true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void DsaDomainParameters_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_DsaDomainParameters_AreMadeAndGenerated(_backend));
        Assert.True(failure is Pkcs11Exception { ReturnValue: CKR.CKR_FUNCTION_FAILED },
            $"NSS no longer refuses DSA domain parameters with CKR_FUNCTION_FAILED ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssMakesDsaDomainParametersFromTheirValues true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData(CKM.CKM_AES_ECB_ENCRYPT_DATA)]
    [InlineData(CKM.CKM_AES_CBC_ENCRYPT_DATA)]
    public void ShortEncryptData_QuirkStillPresent(CKM mechanism)
    {
        Exception? failure = Record.Exception(() => MechanismCoverageTestCases.Assert_AesEncryptData_OfDataShorterThanTheKey_IsDataLenRange(_backend, mechanism));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_MECHANISM_PARAM_INVALID", StringComparison.Ordinal),
            $"NSS no longer refuses short {mechanism} data with CKR_MECHANISM_PARAM_INVALID ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssRefusesShortEncryptDataAsDataLenRange true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void OverlongRawRsaSign_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => AlgorithmConformanceTestCases.Assert_RsaX509_Sign_OfDataLongerThanTheModulus_IsDataLenRange(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_DEVICE_ERROR", StringComparison.Ordinal),
            $"NSS no longer answers an over-long raw RSA C_Sign with CKR_DEVICE_ERROR ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssRefusesOverlongRawRsaSignData true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void PrivateSecondKey_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_PrivateKeyAsTheSecondKey_IsRefused(_backend, "EC"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("holds the private key's bytes", StringComparison.Ordinal),
            $"NSS no longer puts an EC private key into CKM_CONCATENATE_BASE_AND_KEY's result ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssRefusesAPrivateSecondKey true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(BaseKeyProtectionTestCases.ParameterKeysThatMayNotDerive), MemberType = typeof(BaseKeyProtectionTestCases))]
    public void ParameterKeyWithDeriveFalse_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => BaseKeyProtectionTestCases.Assert_ParameterKeyWithDeriveFalse_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("made a key", StringComparison.Ordinal),
            $"NSS no longer derives with a parameter key whose CKA_DERIVE is FALSE ({row}: {failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssChecksTheParameterKeysDerive true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("encrypt; empty")]
    [InlineData("sign; names another")]
    [InlineData("derive base; names another")]
    [InlineData("wrapping key; empty")]
    [InlineData("unwrapping key; names another")]
    public void KeysAllowedMechanisms_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => KeyCapabilityEnforcementTestCases.Assert_AllowedMechanisms_AreEnforced(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was done", StringComparison.Ordinal),
            $"NSS now holds a key to its CKA_ALLOWED_MECHANISMS ({row}: {failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssEnforcesTheKeysAllowedMechanisms true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void WrapWithTrusted_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("gave the wrapped key", StringComparison.Ordinal),
            $"NSS no longer wraps a CKA_WRAP_WITH_TRUSTED key under an untrusted KEK ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssHoldsAWrapWithTrustedKeyToATrustedKek true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("C_WrapKey wrapping key")]
    [InlineData("C_UnwrapKey unwrapping key")]
    public void DestroyedKeyRole_QuirkStillPresent(string role)
    {
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_DestroyedKeyInARole_IsReportedByItsRole(_backend, role));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("was expected to return", StringComparison.Ordinal),
            $"A destroyed key's handle as the {role} now gets the spec's code ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssNamesADestroyedKeysRole to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("CKA_ALLOWED_MECHANISMS, wider")]
    [InlineData("CKA_ALLOWED_MECHANISMS, narrower")]
    public void AllowedMechanismsInACopy_QuirkStillPresent(string change)
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_CannotMakeThatChange(_backend, change));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("A copy changed CKA_ALLOWED_MECHANISMS", StringComparison.Ordinal),
            $"NSS no longer lets a copy change CKA_ALLOWED_MECHANISMS ({change}: {failure?.Message ?? "the case passes"}): lift that " +
            "row's gate in ObjectConformanceTests_Nss.CopyObject_CannotMakeThatChange and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SlotListLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => BufferConventionTestCases.Assert_GetSlotList_OneShort_WritesNothingPastIt(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("(it returned CKR_OK) wrote past the declared count", StringComparison.Ordinal),
            $"NSS no longer writes its whole slot list past a list one short ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssChecksTheSlotListLength true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("HMAC-SHA256")]
    [InlineData("AES-CMAC")]
    public void ShortMacBuffer_QuirkStillPresent(string operation)
    {
        Exception? failure = Record.Exception(() => OperationContractTestCases.Assert_SingleCall_BufferTooSmall_ReportsAUsableLength(_backend, operation));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("result returned CKR_OK", StringComparison.Ordinal),
            $"NSS no longer truncates a {operation} C_Sign into a 1-byte buffer ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssRefusesAMacIntoAShortBuffer true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void TruncatedHmacVerify_QuirkStillPresent()
    {
        // Since 3.126 (68af90f46); NSS 3.51 refuses the truncated MAC.
        ((NssBackendFixture)_backend).RequireSoftoken(3, 126, "NSS before 3.126 refuses a truncated HMAC in C_Verify");
        Exception? failure = Record.Exception(() => SignatureLengthTestCases.Assert_Mac_OfAnotherLength_IsRefusedByTheToken(_backend, "HMAC-SHA256"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("of a 16-byte MAC (the MAC is 32 bytes) returned CKR_OK", StringComparison.Ordinal),
            $"NSS no longer verifies half an HMAC as the HMAC ({failure?.Message ?? "the case passes"}): make " +
            "NssBackendFixture.NssChecksAnHmacLengthOnVerify true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void EcParamsDerLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_MalformedEcPublicKey_IsRefused(_backend, "P-256: an OID with a bad DER length"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"A P-256 public key whose OID claims a byte too many is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssChecksTheDerLengthOfCkaEcParams to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void EdwardsPointOffTheCurve_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_MalformedEcPublicKey_IsRefused(_backend, "Ed25519: off the curve"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An Ed25519 public key whose point is off the curve is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssChecksAnImportedEdwardsPointIsOnTheCurve to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void PqcKeyOfTheWrongLength_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => PqcImportTestCases.Assert_PqcKey_MalformedValue_IsRefused(_backend, "ML-KEM-768", "a public key 1 byte long"));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("C_CreateObject made the key", StringComparison.Ordinal),
            $"An ML-KEM-768 public key one byte long is no longer made ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssChecksTheLengthOfAPqcKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void HmacAsTheHkdfPrf_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_HKDF_DERIVE);
        var (rv, valueLen) = Derive.HkdfTestCases.DeriveHkdfWithFault(_backend, "prfHashMechanism CKM_SHA256_HMAC");

        Assert.True(rv == CKR.CKR_OK && valueLen == 42,
            $"C_DeriveKey(CKM_HKDF_DERIVE) with prfHashMechanism CKM_SHA256_HMAC no longer makes a key (got {rv}): set " +
            "NssBackendFixture.NssRefusesAnHmacAsTheHkdfPrf to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void DhPeerOutOfRange_QuirkStillPresent()
    {
        _backend.RequireMechanism(CKM.CKM_DH_PKCS_DERIVE);
        var (rv, _) = Derive.DhDeriveTestCases.DeriveDhWithPeer(_backend, "p − 1");

        Assert.True(rv == CKR.CKR_HOST_MEMORY,
            $"C_DeriveKey(CKM_DH_PKCS_DERIVE) with the peer value p − 1 no longer answers CKR_HOST_MEMORY (got {rv}): set " +
            "NssBackendFixture.NssRefusesAnOutOfRangeDhPeerAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX")]
    [InlineData("C_DeriveKey(CKM_ECDH1_DERIVE) CK_ULONG_MAX / 8 + 1")]
    public void HugeEcdhKeyLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.MechanismParameterTestCases.Assert_HugeValueLen_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_HOST_MEMORY", StringComparison.Ordinal),
            $"An ECDH CKA_VALUE_LEN near CK_ULONG_MAX no longer gets CKR_HOST_MEMORY ({row}: {failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssRefusesAHugeEcdhKeyLengthAsInvalid to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("CKK_AES with CKA_VALUE_LEN 32")]
    public void UnwrapAsAnotherLength_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Mechanisms.AlgorithmConformanceTestCases.Assert_AesKeyWrap_UnwrapAsAnotherShape_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 16-byte AES key no longer unwraps for a CKA_VALUE_LEN of 32 ({row}: {failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssChecksAnUnwrappedKeysLength to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("C_GenerateKey with a 4-byte CKA_TOKEN")]
    [InlineData("C_GenerateKeyPair with a 4-byte CKA_TOKEN in the public template")]
    [InlineData("C_GenerateKeyPair with a 4-byte CKA_TOKEN in the private template")]
    public void OverlongKeyGenBool_QuirkStillPresent(string row)
    {
        Exception? failure = Record.Exception(() => Objects.ObjectConformanceTestCases.Assert_MalformedKeyGenAttribute_IsRefused(_backend, row));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("returned CKR_OK", StringComparison.Ordinal),
            $"A 4-byte CKA_TOKEN no longer generates a key ({row}: {failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssRefusesAnOverlongKeyGenBool to true and delete this test.");
    }

    // === Nested template read-back ===

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void NestedTemplateReadBack_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => KekTemplateEnforcementTestCases.Assert_KekTemplates_ReadBackAsSet(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("CKA_SENSITIVE=00", StringComparison.Ordinal),
            $"NSS now writes a nested template's member values on a read back ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssReadsBackANestedTemplate to true and delete this test.");
    }

    // === C_*Init with a NULL mechanism (BL-225) ===

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void NullMechanismInit_QuirkStillPresent()
    {
        if (!_backend.Library.LowLevelLibrary!.IsBoundThroughV3Interface)
            Assert.Skip("The module is bound through its v2.40 function list.");
        Exception? failure = Record.Exception(() => OperationStateTestCases.Assert_NullMechanismInit_EndsTheOperation(_backend, "Digest"));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("C_DigestInit with a NULL mechanism", StringComparison.Ordinal),
            $"NSS softoken now ends a digest on a C_DigestInit with a NULL mechanism ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssEndsAnOperationOnANullMechanism to true and delete this test.");
    }

    // === C_GetObjectSize of a handle that names nothing (BL-226) ===

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void ObjectSizeOfNoObject_QuirkStillPresent()
    {
        using var session = TestKeys.OpenLoggedInSession(_backend);
        try
        {
            CKR rv = _backend.Library.LowLevelLibrary!.C_GetObjectSize((NativeCULong)session.SessionId, (NativeCULong)0UL, out NativeCULong _);
            Assert.True(rv == CKR.CKR_OK,
                $"C_GetObjectSize of CK_INVALID_HANDLE now answers {rv}: set NssBackendFixture.NssChecksTheHandleInGetObjectSize to true and delete this test.");
        }
        finally { TestKeys.LogoutIfRequired(_backend, session); }
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CbcPadUpdateInOneBuffer_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => OperationContractTestCases.Assert_Update_InOneBuffer_MatchesBcl(_backend, CKM.CKM_AES_CBC_PAD));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("in one buffer per part differ", StringComparison.Ordinal),
            $"A CKM_AES_CBC_PAD C_EncryptUpdate into its own input buffer no longer writes a wrong ciphertext ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssEncryptsACbcPadPartInPlace to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CopyMadeExtractable_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_KeepsTheProtection(_backend));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("made an unextractable key extractable", StringComparison.Ordinal),
            $"NSS no longer makes an extractable copy of an unextractable key ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssKeepsACopyUnextractable to true and delete this test.");
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [InlineData("NotSensitive")]
    [InlineData("Sensitive")]
    [InlineData("SetAttributeValue")]
    [InlineData("CopyObject")]
    public void WrapOfAnUnextractableKey_QuirkStillPresent(string how)
    {
        ((NssBackendFixture)_backend).RequireSoftoken(3, 52, "NSS 3.51 has no CKM_AES_KEY_WRAP (C_WrapKey answers CKR_MECHANISM_INVALID), so the case cannot reach the wrap");
        Exception? failure = Record.Exception(() => WrapUnwrapKeyTestCases.Assert_WrapKey_RefusesEveryUnextractableKey(_backend, CKM.CKM_AES_KEY_WRAP, how));
        Assert.True(failure is XunitException and not SkipException && failure.Message.Contains("No exception was thrown", StringComparison.Ordinal),
            $"NSS now refuses to wrap an unextractable key ({how}: {failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssRefusesToWrapAnUnextractableKey to true and delete this test.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void PublicAlwaysAuthenticateCopy_QuirkStillPresent()
    {
        Exception? failure = Record.Exception(() => ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(_backend));
        if (failure is SkipException)
            throw failure;
        Assert.True(failure is XunitException && failure.Message.Contains("made a public, always-authenticate copy", StringComparison.Ordinal),
            $"C_CopyObject no longer makes a public copy of an always-authenticate key ({failure?.Message ?? "the case passes"}): set " +
            "NssBackendFixture.NssRefusesAPublicAlwaysAuthenticateCopy to true and delete this test.");
    }
}
