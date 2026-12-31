using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;

/// <summary>ObjectConformance over NSS softoken — thin wrapper over <see cref="ObjectConformanceTestCases"/>.</summary>
[Collection("Nss")]
public sealed class ObjectConformanceTests_Nss(NssBackendFixture backend)
{
    private readonly NssBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SetAttributeValue_LabelAndId_RoundTrip() => ObjectConformanceTestCases.Assert_SetAttributeValue_LabelAndId_RoundTrip(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void UnmodifiableObject_RefusesChanges() => ObjectConformanceTestCases.Assert_UnmodifiableObject_RefusesChanges(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void UndestroyableObject_RefusesDestruction()
    {
        Assert.Skip("NSS softoken ignores CKA_DESTROYABLE: C_DestroyObject destroys the object.");
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void ProvenanceAttributes_TellGeneratedFromImported()
    {
        // NSS softoken does not report CKA_KEY_GEN_MECHANISM.
        ObjectConformanceTestCases.Assert_ProvenanceAttributes_TellGeneratedFromImported(_backend, [CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE]);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void LibraryGenerators_NeverGrantDerive() => ObjectConformanceTestCases.Assert_LibraryGenerators_NeverGrantDerive(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void MixedRead_FillsTheReadableAttributes() => ObjectConformanceTestCases.Assert_MixedRead_FillsTheReadableAttributes(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void Application_RoundTripsAndIsSearchable() => ObjectConformanceTestCases.Assert_Application_RoundTripsAndIsSearchable(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void KeyDates_RoundTrip() => ObjectConformanceTestCases.Assert_KeyDates_RoundTrip(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.ReadOnlyKeyAttributes), MemberType = typeof(ObjectConformanceTestCases))]
    public void SetAttributeValue_ReadOnlyKeyAttribute_IsRefused(CKA attribute)
    {
        if (attribute == CKA.CKA_LOCAL)
            Assert.Skip("NSS softoken lets C_SetAttributeValue change CKA_LOCAL.");
        ObjectConformanceTestCases.Assert_SetAttributeValue_ReadOnlyKeyAttribute_IsRefused(_backend, attribute);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.OneWayFlags), MemberType = typeof(ObjectConformanceTestCases))]
    public void OneWayFlag_CannotBeUndone(CKA flag) => ObjectConformanceTestCases.Assert_OneWayFlag_CannotBeUndone(_backend, flag);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.DataValueLengths), MemberType = typeof(ObjectConformanceTestCases))]
    public void DataValue_RoundTrips(int length) => ObjectConformanceTestCases.Assert_DataValue_RoundTrips(_backend, length);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedTemplate_CreatesNothing(string malformed) => ObjectConformanceTestCases.Assert_MalformedTemplate_CreatesNothing(_backend, malformed);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.SensitivePrivateKeyTypes), MemberType = typeof(ObjectConformanceTestCases))]
    public void SensitivePrivateKey_HidesItsSecretParts(string keyType) => ObjectConformanceTestCases.Assert_SensitivePrivateKey_HidesItsSecretParts(_backend, keyType);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.IncompleteTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void IncompleteTemplate_IsTemplateIncomplete(string incomplete) => ObjectConformanceTestCases.Assert_IncompleteTemplate_IsTemplateIncomplete(_backend, incomplete);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.InconsistentTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void InconsistentTemplate_IsTemplateInconsistent(string inconsistent)
    {
        if (inconsistent is not ("private key of type CKK_AES" or "data object from an HKDF derive") && !NssBackendFixture.NssChecksTheTemplatesClassAndKeyType)
            Assert.Skip("NSS makes objects whose class or key type contradicts the mechanism");
        if (inconsistent == "data object from an HKDF derive" && !NssBackendFixture.NssRefusesADataObjectFromHkdfAsInconsistent)
            Assert.Skip("NSS refuses a data object from HKDF with CKR_TEMPLATE_INCOMPLETE");
        ObjectConformanceTestCases.Assert_InconsistentTemplate_IsTemplateInconsistent(_backend, inconsistent);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void UniqueId_IsTheTokensAndReadOnly() => ObjectConformanceTestCases.Assert_UniqueId_IsTheTokensAndReadOnly(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.KeyComponents), MemberType = typeof(ObjectConformanceTestCases))]
    public void KeyComponent_IsReadOnly(string component)
    {
        if (component == "EC CKA_EC_POINT" && !NssBackendFixture.NssKeepsTheEcPointReadOnly)
            Assert.Skip("NSS lets C_SetAttributeValue change CKA_EC_POINT");
        ObjectConformanceTestCases.Assert_KeyComponent_IsReadOnly(_backend, component);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.ProvenanceTemplateRefusalAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS takes CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE in a template")]
    [MemberData(nameof(ObjectConformanceTestCases.ProvenanceInATemplate), MemberType = typeof(ObjectConformanceTestCases))]
    public void ProvenanceAttributeInATemplate_IsReadOnly(string row) => ObjectConformanceTestCases.Assert_ProvenanceAttributeInATemplate_IsReadOnly(_backend, row);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedAttributes), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedAttribute_IsRefusedHarmlessly(string malformed)
    {
        if ((malformed.StartsWith("C_CreateObject", StringComparison.Ordinal) || malformed == "C_SetAttributeValue with a 4-byte CKA_SIGN")
            && !NssBackendFixture.NssRefusesMalformedAttributeValues)
            Assert.Skip("NSS creates objects from malformed attribute values");
        ObjectConformanceTestCases.Assert_MalformedAttribute_IsRefusedHarmlessly(_backend, malformed);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CopyObject_KeepsCkaToken() => ObjectConformanceTestCases.Assert_CopyObject_KeepsCkaToken(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CopyObject_KeepsADataObjectsFields() => ObjectConformanceTestCases.Assert_CopyObject_KeepsADataObjectsFields(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.CopyLooseningChanges), MemberType = typeof(ObjectConformanceTestCases))]
    public void CopyObject_Loosening_AnswersAsRecorded(string change) =>
        ObjectConformanceTestCases.Assert_CopyObject_Loosening_AnswersAsRecorded(_backend, change, refused: false);

    // See NssBackendFixture.NssRefusesAPublicAlwaysAuthenticateCopy.
    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CopyObject_AlwaysAuthenticateToPublic_IsRefused()
    {
        if (!NssBackendFixture.NssRefusesAPublicAlwaysAuthenticateCopy)
            Assert.Skip("NSS makes a public, always-authenticate copy (NssBackendFixture.NssRefusesAPublicAlwaysAuthenticateCopy).");
        ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(_backend);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.CopyChangesNotAllowed), MemberType = typeof(ObjectConformanceTestCases))]
    public void CopyObject_CannotMakeThatChange(string change)
    {
        if (change.StartsWith("CKA_ALLOWED_MECHANISMS", StringComparison.Ordinal) && !NssBackendFixture.NssEnforcesTheKeysAllowedMechanisms)
            Assert.Skip("NSS does not enforce CKA_ALLOWED_MECHANISMS, and lets a copy change it.");
        ObjectConformanceTestCases.Assert_CopyObject_CannotMakeThatChange(_backend, change);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.CopyableAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS has no CKA_COPYABLE")]
    public void UncopyableObject_StaysUncopyable() => ObjectConformanceTestCases.Assert_UncopyableObject_StaysUncopyable(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.CopyableAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS has no CKA_COPYABLE")]
    public void StorageControls_DefaultToTrue() => ObjectConformanceTestCases.Assert_StorageControls_DefaultToTrue(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.RefusedKeyPairs), MemberType = typeof(ObjectConformanceTestCases))]
    public void RefusedKeyPairGeneration_LeavesNothing(string refused)
    {
        if (refused.StartsWith("CKA_UNIQUE_ID", StringComparison.Ordinal) && !NssBackendFixture.NssRefusesAUniqueIdInATemplate)
            Assert.Skip("NSS takes CKA_UNIQUE_ID in a key pair template");
        ObjectConformanceTestCases.Assert_RefusedKeyPairGeneration_LeavesNothing(_backend, refused);
    }

    [Fact(SkipUnless = nameof(NssBackendFixture.CopyableAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS has no CKA_COPYABLE")]
    public void UncopyableObject_RefusesCopies() => ObjectConformanceTestCases.Assert_UncopyableObject_RefusesCopies(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MismatchedCurve25519Keys), MemberType = typeof(ObjectConformanceTestCases))]
    public void MismatchedCurve25519Key_IsRefused(string row) => ObjectConformanceTestCases.Assert_MismatchedCurve25519Key_IsRefused(_backend, row);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.SensitiveCopyGuesses), MemberType = typeof(ObjectConformanceTestCases))]
    public void CopyWithAGuess_AnswersTheSameForARightAndAWrongGuess(string guess) => ObjectConformanceTestCases.Assert_CopyWithAGuess_AnswersTheSameForARightAndAWrongGuess(_backend, guess);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void SearchBySensitiveValue_AnswersAsRecorded() => ObjectConformanceTestCases.Assert_SearchBySensitiveValue_AnswersAsRecorded(_backend, matchesTheSensitiveValue: true);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void UniqueId_OfDerivedAndUnwrappedKeys_IsTheirOwn() => ObjectConformanceTestCases.Assert_UniqueId_OfDerivedAndUnwrappedKeys_IsTheirOwn(_backend);

    // NSS refuses a restated CKA_MODULUS (CKR_ATTRIBUTE_READ_ONLY) but copies a public key whose template restates its
    // CKA_EC_POINT unchanged: lenient, not wrong.
    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.PublicKeyCopies), MemberType = typeof(ObjectConformanceTestCases))]
    public void PublicKeyCopy_PlainAndRestated_AnswerAsRecorded(string row)
        => ObjectConformanceTestCases.Assert_PublicKeyCopy_PlainAndRestated_AnswerAsRecorded(_backend, row,
            row == "EC CKA_EC_POINT" ? ObjectConformanceTestCases.PublicKeyCopyAnswer.BothCopied : ObjectConformanceTestCases.PublicKeyCopyAnswer.RestatedRefused);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void EcPublicKey_IsFoundByItsParamsAndByItsPoint() => ObjectConformanceTestCases.Assert_EcPublicKey_IsFoundByItsParamsAndByItsPoint(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CopyObject_KeepsTheUsage() => ObjectConformanceTestCases.Assert_CopyObject_KeepsTheUsage(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CheckValue_IdentifiesTheValue() => ObjectConformanceTestCases.Assert_CheckValue_IdentifiesTheValue(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.DsaDomainParametersAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS refuses DSA domain parameters without its vendor seed (CKR_FUNCTION_FAILED)")]
    public void DsaDomainParameters_AreMadeAndGenerated() => ObjectConformanceTestCases.Assert_DsaDomainParameters_AreMadeAndGenerated(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.TrustedByTheUser), MemberType = typeof(ObjectConformanceTestCases))]
    public void TrustedKeyByTheUser_IsRefused(string call) => ObjectConformanceTestCases.Assert_TrustedKeyByTheUser_IsRefused(_backend, call);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey()
    {
        if (!NssBackendFixture.NssHoldsAWrapWithTrustedKeyToATrustedKek)
            Assert.Skip("NSS wraps a CKA_WRAP_WITH_TRUSTED key under an untrusted KEK (NssBackendFixture.NssHoldsAWrapWithTrustedKeyToATrustedKek).");
        ObjectConformanceTestCases.Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey(_backend);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.ConflictingDuplicates), MemberType = typeof(ObjectConformanceTestCases))]
    public void ConflictingDuplicate_IsRefusedOrKeepsTheProtection(string row) => ObjectConformanceTestCases.Assert_ConflictingDuplicate_IsRefusedOrKeepsTheProtection(_backend, row);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedEcPublicKeys), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedEcPublicKey_IsRefused(string row) =>
        ObjectConformanceTestCases.Assert_MalformedEcPublicKey_IsRefused(_backend, row,
            acceptedBecause: !NssBackendFixture.NssChecksTheDerLengthOfCkaEcParams && row.StartsWith("P-", StringComparison.Ordinal) && row.EndsWith("an OID with a bad DER length", StringComparison.Ordinal)
                ? "NSS stores an EC public key whose CKA_EC_PARAMS OID claims one byte more than it has."
                : !NssBackendFixture.NssChecksAnImportedEdwardsPointIsOnTheCurve && row is "Ed25519: off the curve" or "Ed25519: the identity point"
                ? "NSS stores an Ed25519 public key whose point is not on the curve, or is the identity."
                : null);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedKeyGenAttributes), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedKeyGenAttribute_IsRefused(string malformed)
    {
        if (malformed.Contains("CKA_TOKEN", StringComparison.Ordinal) && !NssBackendFixture.NssRefusesAnOverlongKeyGenBool)
            Assert.Skip("NSS generates a key from a 4-byte CKA_TOKEN");
        if (malformed.Contains("CKA_VALUE_LEN", StringComparison.Ordinal) && !NssBackendFixture.NssChecksAKeyGenUlongLength)
            Assert.Skip("NSS reads a 1-byte CKA_VALUE_LEN as a CK_ULONG, past the end of the value (BL-228)");
        if (malformed.Contains("CKA_VALUE_LEN", StringComparison.Ordinal))
            _backend.RequireSoftoken(3, 53, "NSS 3.52 and older free an uninitialised pbe_param when C_GenerateKey refuses a key length, and can crash");
        ObjectConformanceTestCases.Assert_MalformedKeyGenAttribute_IsRefused(_backend, malformed);
    }

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.EcPointCurves), MemberType = typeof(ObjectConformanceTestCases))]
    public void EcPoint_IsADerOctetString(string curve) => ObjectConformanceTestCases.Assert_EcPoint_IsADerOctetString(_backend, curve);

    [Theory(SkipUnless = nameof(NssBackendFixture.NestedTemplateReadBackAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS keeps a nested template as the creating call's bytes")]
    [MemberData(nameof(ObjectConformanceTestCases.NestedTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void FindObjects_ByANestedTemplate_FindsTheKey(CKA nested) => ObjectConformanceTestCases.Assert_FindObjects_ByANestedTemplate_FindsTheKey(_backend, nested);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.LongValueLengths), MemberType = typeof(ObjectConformanceTestCases))]
    public void FindObjects_ByALongValue_FindsTheObject(int length) => ObjectConformanceTestCases.Assert_FindObjects_ByALongValue_FindsTheObject(_backend, length);

    [Theory(SkipUnless = nameof(NssBackendFixture.NestedTemplateReadBackAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS keeps a nested template as the creating call's bytes")]
    [MemberData(nameof(ObjectConformanceTestCases.NestedTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void GetAttributeValue_NestedEntryTooSmall_IsBufferTooSmall(CKA nested) => ObjectConformanceTestCases.Assert_GetAttributeValue_NestedEntryTooSmall_IsBufferTooSmall(_backend, nested);

    [Fact(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    public void CopyObject_KeepsTheAllowedMechanisms() => ObjectConformanceTestCases.Assert_CopyObject_KeepsTheAllowedMechanisms(_backend);

    [Fact(SkipUnless = nameof(NssBackendFixture.UnextractableCopyAvailable), SkipType = typeof(NssBackendFixture), Skip = "NSS lets a copy of an unextractable key be extractable")]
    public void CopyObject_KeepsTheProtection() => ObjectConformanceTestCases.Assert_CopyObject_KeepsTheProtection(_backend);

    [Theory(SkipUnless = nameof(NssBackendFixture.NssAvailable), SkipType = typeof(NssBackendFixture), Skip = "Requires " + nameof(NssBackendFixture.NssAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.PublicKeyTypes), MemberType = typeof(ObjectConformanceTestCases))]
    public void PublicKey_HasCkaValueOnlyWhereItsTypeDefinesIt(string keyType) =>
        ObjectConformanceTestCases.Assert_PublicKey_HasCkaValueOnlyWhereItsTypeDefinesIt(_backend, keyType);
}
