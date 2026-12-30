using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;

/// <summary>ObjectConformance over Craton HSM — thin wrapper over <see cref="ObjectConformanceTestCases"/>.</summary>
[Collection("CratonHsm")]
public sealed class ObjectConformanceTests_CratonHsm(CratonHsmBackendFixture backend)
{
    private readonly CratonHsmBackendFixture _backend = backend;

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void SetAttributeValue_LabelAndId_RoundTrip() => ObjectConformanceTestCases.Assert_SetAttributeValue_LabelAndId_RoundTrip(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void UnmodifiableObject_RefusesChanges() => ObjectConformanceTestCases.Assert_UnmodifiableObject_RefusesChanges(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CopyableAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Craton HSM ignores CKA_COPYABLE")]
    public void UncopyableObject_RefusesCopies() => ObjectConformanceTestCases.Assert_UncopyableObject_RefusesCopies(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void UndestroyableObject_RefusesDestruction()
    {
        // Craton HSM refuses to destroy an undestroyable object with CKR_ATTRIBUTE_READ_ONLY.
        ObjectConformanceTestCases.Assert_UndestroyableObject_RefusesDestruction(_backend, CKR.CKR_ATTRIBUTE_READ_ONLY);
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CopyObject_KeepsTheProtection() => ObjectConformanceTestCases.Assert_CopyObject_KeepsTheProtection(_backend);

    // Since 0.11.6 (GHSA-2c7v-9mpc-h89j): C_CopyObject refuses both with CKR_ATTRIBUTE_READ_ONLY; 0.11.5 made both copies.
    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.CopyLooseningChanges), MemberType = typeof(ObjectConformanceTestCases))]
    public void CopyObject_Loosening_AnswersAsRecorded(string change) =>
        ObjectConformanceTestCases.Assert_CopyObject_Loosening_AnswersAsRecorded(_backend, change, refused: true);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CopyObject_AlwaysAuthenticateToPublic_IsRefused() =>
        ObjectConformanceTestCases.Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(_backend);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.CopyChangesNotAllowed), MemberType = typeof(ObjectConformanceTestCases))]
    public void CopyObject_CannotMakeThatChange(string change)
    {
        if (change.StartsWith("CKA_ALLOWED_MECHANISMS", StringComparison.Ordinal) && !CratonHsmBackendFixture.AllowedMechanismsCopyAvailable)
            Assert.Skip("Craton HSM lets a copy change CKA_ALLOWED_MECHANISMS.");
        ObjectConformanceTestCases.Assert_CopyObject_CannotMakeThatChange(_backend, change);
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void ProvenanceAttributes_TellGeneratedFromImported()
    {
        // Craton HSM reports CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE (since 0.11.3), not CKA_KEY_GEN_MECHANISM.
        ObjectConformanceTestCases.Assert_ProvenanceAttributes_TellGeneratedFromImported(_backend, [CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE]);
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void LibraryGenerators_NeverGrantDerive() => ObjectConformanceTestCases.Assert_LibraryGenerators_NeverGrantDerive(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void Application_RoundTripsAndIsSearchable() => ObjectConformanceTestCases.Assert_Application_RoundTripsAndIsSearchable(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void KeyDates_RoundTrip() => ObjectConformanceTestCases.Assert_KeyDates_RoundTrip(_backend);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.ReadOnlyKeyAttributes), MemberType = typeof(ObjectConformanceTestCases))]
    public void SetAttributeValue_ReadOnlyKeyAttribute_IsRefused(CKA attribute) => ObjectConformanceTestCases.Assert_SetAttributeValue_ReadOnlyKeyAttribute_IsRefused(_backend, attribute);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.OneWayFlags), MemberType = typeof(ObjectConformanceTestCases))]
    public void OneWayFlag_CannotBeUndone(CKA flag) => ObjectConformanceTestCases.Assert_OneWayFlag_CannotBeUndone(_backend, flag);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.DataValueLengths), MemberType = typeof(ObjectConformanceTestCases))]
    public void DataValue_RoundTrips(int length)
    {
        // Craton HSM refuses a CKA_VALUE longer than 4 KiB here with CKR_ATTRIBUTE_VALUE_INVALID.
        ObjectConformanceTestCases.Assert_DataValue_RoundTrips(_backend, length, maxLength: 4096);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedTemplate_CreatesNothing(string malformed)
    {
        // Craton HSM creates an object of an undefined class, and an AES key with no value or of 13 bytes.
        ObjectConformanceTestCases.Assert_MalformedTemplate_CreatesNothing(_backend, malformed, acceptedByTheBackend: malformed != "no CKA_CLASS");
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void MixedRead_FillsTheReadableAttributes() => ObjectConformanceTestCases.Assert_MixedRead_FillsTheReadableAttributes(_backend);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.SensitivePrivateKeyTypes), MemberType = typeof(ObjectConformanceTestCases))]
    public void SensitivePrivateKey_HidesItsSecretParts(string keyType) => ObjectConformanceTestCases.Assert_SensitivePrivateKey_HidesItsSecretParts(_backend, keyType);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.IncompleteTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void IncompleteTemplate_IsTemplateIncomplete(string incomplete)
    {
        // C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN) without CKA_EC_PARAMS is refused as it should be; every other row is
        // CratonHsmRequiresTheKeyAttributes.
        if (incomplete != "EC key pair without CKA_EC_PARAMS" && !CratonHsmBackendFixture.IncompleteTemplateRefusalAvailable)
            Assert.Skip("Craton HSM makes keys from templates without the attributes they need");
        ObjectConformanceTestCases.Assert_IncompleteTemplate_IsTemplateIncomplete(_backend, incomplete);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.InconsistentTemplateRefusalAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Craton HSM makes objects whose class or key type contradicts the mechanism")]
    [MemberData(nameof(ObjectConformanceTestCases.InconsistentTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void InconsistentTemplate_IsTemplateInconsistent(string inconsistent) => ObjectConformanceTestCases.Assert_InconsistentTemplate_IsTemplateInconsistent(_backend, inconsistent);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void UniqueId_IsTheTokensAndReadOnly() => ObjectConformanceTestCases.Assert_UniqueId_IsTheTokensAndReadOnly(_backend);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.KeyComponents), MemberType = typeof(ObjectConformanceTestCases))]
    public void KeyComponent_IsReadOnly(string component) => ObjectConformanceTestCases.Assert_KeyComponent_IsReadOnly(_backend, component);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.ProvenanceInATemplate), MemberType = typeof(ObjectConformanceTestCases))]
    public void ProvenanceAttributeInATemplate_IsReadOnly(string row)
    {
        if (row.StartsWith("C_GenerateKey", StringComparison.Ordinal) && !CratonHsmBackendFixture.CratonHsmRefusesProvenanceAttributesInATemplate)
            Assert.Skip("Craton HSM takes CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE in a C_GenerateKey template");
        ObjectConformanceTestCases.Assert_ProvenanceAttributeInATemplate_IsReadOnly(_backend, row);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.TrustedByTheUser), MemberType = typeof(ObjectConformanceTestCases))]
    public void TrustedKeyByTheUser_IsRefused(string call) => ObjectConformanceTestCases.Assert_TrustedKeyByTheUser_IsRefused(_backend, call);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedAttributes), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedAttribute_IsRefusedHarmlessly(string malformed)
    {
        // A search with a {NULL, 4} CKA_LABEL and the C_SetAttributeValue rows are handled as they should be;
        // every other row is CratonHsmRefusesMalformedAttributeValues.
        if (malformed != "C_FindObjectsInit with CKA_LABEL NULL and ulValueLen 4" && !malformed.StartsWith("C_SetAttributeValue", StringComparison.Ordinal)
            && !CratonHsmBackendFixture.MalformedAttributeRefusalAvailable)
            Assert.Skip("Craton HSM takes malformed attribute values");
        ObjectConformanceTestCases.Assert_MalformedAttribute_IsRefusedHarmlessly(_backend, malformed);
    }

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CopyObject_KeepsCkaToken() => ObjectConformanceTestCases.Assert_CopyObject_KeepsCkaToken(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CopyObject_KeepsADataObjectsFields() => ObjectConformanceTestCases.Assert_CopyObject_KeepsADataObjectsFields(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CopyableAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Craton HSM ignores CKA_COPYABLE")]
    public void UncopyableObject_StaysUncopyable() => ObjectConformanceTestCases.Assert_UncopyableObject_StaysUncopyable(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void StorageControls_DefaultToTrue() => ObjectConformanceTestCases.Assert_StorageControls_DefaultToTrue(_backend);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.RefusedKeyPairs), MemberType = typeof(ObjectConformanceTestCases))]
    public void RefusedKeyPairGeneration_LeavesNothing(string refused)
    {
        if (refused == "CKA_UNIQUE_ID in the private key template" && !CratonHsmBackendFixture.CratonHsmRefusesAUniqueIdInATemplate)
            Assert.Skip("Craton HSM generates a key pair with a CKA_UNIQUE_ID in the private key's template");
        ObjectConformanceTestCases.Assert_RefusedKeyPairGeneration_LeavesNothing(_backend, refused);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MismatchedCurve25519Keys), MemberType = typeof(ObjectConformanceTestCases))]
    public void MismatchedCurve25519Key_IsRefused(string row) => ObjectConformanceTestCases.Assert_MismatchedCurve25519Key_IsRefused(_backend, row);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.SensitiveCopyGuesses), MemberType = typeof(ObjectConformanceTestCases))]
    public void CopyWithAGuess_AnswersTheSameForARightAndAWrongGuess(string guess) => ObjectConformanceTestCases.Assert_CopyWithAGuess_AnswersTheSameForARightAndAWrongGuess(_backend, guess);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void SearchBySensitiveValue_AnswersAsRecorded() => ObjectConformanceTestCases.Assert_SearchBySensitiveValue_AnswersAsRecorded(_backend, matchesTheSensitiveValue: false);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void UniqueId_OfDerivedAndUnwrappedKeys_IsTheirOwn() => ObjectConformanceTestCases.Assert_UniqueId_OfDerivedAndUnwrappedKeys_IsTheirOwn(_backend);

    // Craton HSM copies an RSA public key whose template restates its unchanged CKA_MODULUS: lenient, not wrong. Since
    // 0.11.6 a copy template may not hold CKA_EC_POINT (the copy deny list, which keeps the hybrid ML-DSA key's ECDSA
    // scalar), so the restated EC point is refused, as §4.1.3 reads.
    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.PublicKeyCopies), MemberType = typeof(ObjectConformanceTestCases))]
    public void PublicKeyCopy_PlainAndRestated_AnswerAsRecorded(string row)
        => ObjectConformanceTestCases.Assert_PublicKeyCopy_PlainAndRestated_AnswerAsRecorded(_backend, row,
            row.StartsWith("RSA", StringComparison.Ordinal) ? ObjectConformanceTestCases.PublicKeyCopyAnswer.BothCopied : ObjectConformanceTestCases.PublicKeyCopyAnswer.RestatedRefused);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void EcPublicKey_IsFoundByItsParamsAndByItsPoint() => ObjectConformanceTestCases.Assert_EcPublicKey_IsFoundByItsParamsAndByItsPoint(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CopyObject_KeepsTheUsage() => ObjectConformanceTestCases.Assert_CopyObject_KeepsTheUsage(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void CheckValue_IdentifiesTheValue() => ObjectConformanceTestCases.Assert_CheckValue_IdentifiesTheValue(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void DsaDomainParameters_AreMadeAndGenerated() => ObjectConformanceTestCases.Assert_DsaDomainParameters_AreMadeAndGenerated(_backend);

    [Fact(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    public void WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey()
    {
        // Craton HSM refuses the wrap with CKR_KEY_FUNCTION_NOT_PERMITTED.
        ObjectConformanceTestCases.Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey(_backend, refusedWith: CKR.CKR_KEY_FUNCTION_NOT_PERMITTED);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.ConflictingDuplicates), MemberType = typeof(ObjectConformanceTestCases))]
    public void ConflictingDuplicate_IsRefusedOrKeepsTheProtection(string row) => ObjectConformanceTestCases.Assert_ConflictingDuplicate_IsRefusedOrKeepsTheProtection(_backend, row);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedEcPublicKeys), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedEcPublicKey_IsRefused(string row) =>
        ObjectConformanceTestCases.Assert_MalformedEcPublicKey_IsRefused(_backend, row,
            acceptedBecause: !CratonHsmBackendFixture.CratonHsmValidatesAnImportedEcPoint
                    && (row.EndsWith("off the curve", StringComparison.Ordinal) || row.EndsWith("the point at infinity", StringComparison.Ordinal)
                        || row == "Ed25519: the identity point"
                        || row.StartsWith("P-", StringComparison.Ordinal) && (row.EndsWith("truncated", StringComparison.Ordinal) || row.EndsWith("a DER length that lies", StringComparison.Ordinal)))
                ? "Craton HSM stores an EC public key without checking its CKA_EC_POINT."
                : null);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.MalformedKeyGenAttributes), MemberType = typeof(ObjectConformanceTestCases))]
    public void MalformedKeyGenAttribute_IsRefused(string malformed)
    {
        if (malformed.Contains("CKA_VALUE_LEN", StringComparison.Ordinal) && !CratonHsmBackendFixture.CratonHsmRefusesAShortKeyGenValueLen)
            Assert.Skip("Craton HSM generates a key from a one-byte CKA_VALUE_LEN");
        ObjectConformanceTestCases.Assert_MalformedKeyGenAttribute_IsRefused(_backend, malformed);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.EcPointCurves), MemberType = typeof(ObjectConformanceTestCases))]
    public void EcPoint_IsADerOctetString(string curve) => ObjectConformanceTestCases.Assert_EcPoint_IsADerOctetString(_backend, curve);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.NestedTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void FindObjects_ByANestedTemplate_FindsTheKey(CKA nested)
    {
        if (nested == CKA.CKA_DERIVE_TEMPLATE && !CratonHsmBackendFixture.CratonHsmKeepsADeriveTemplate)
            Assert.Skip("Craton HSM keeps nothing of a CKA_DERIVE_TEMPLATE");
        ObjectConformanceTestCases.Assert_FindObjects_ByANestedTemplate_FindsTheKey(_backend, nested);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.LongValueLengths), MemberType = typeof(ObjectConformanceTestCases))]
    public void FindObjects_ByALongValue_FindsTheObject(int length) => ObjectConformanceTestCases.Assert_FindObjects_ByALongValue_FindsTheObject(_backend, length);

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.NestedTemplates), MemberType = typeof(ObjectConformanceTestCases))]
    public void GetAttributeValue_NestedEntryTooSmall_IsBufferTooSmall(CKA nested)
    {
        if (nested == CKA.CKA_DERIVE_TEMPLATE && !CratonHsmBackendFixture.CratonHsmKeepsADeriveTemplate)
            Assert.Skip("Craton HSM keeps nothing of a CKA_DERIVE_TEMPLATE");
        if (nested != CKA.CKA_DERIVE_TEMPLATE && !CratonHsmBackendFixture.CratonHsmReadsBackANestedTemplate)
            Assert.Skip("Craton HSM reads a nested template back in its own encoding");
        ObjectConformanceTestCases.Assert_GetAttributeValue_NestedEntryTooSmall_IsBufferTooSmall(_backend, nested);
    }

    [Theory(SkipUnless = nameof(CratonHsmBackendFixture.CratonHsmAvailable), SkipType = typeof(CratonHsmBackendFixture), Skip = "Requires " + nameof(CratonHsmBackendFixture.CratonHsmAvailable))]
    [MemberData(nameof(ObjectConformanceTestCases.PublicKeyTypes), MemberType = typeof(ObjectConformanceTestCases))]
    public void PublicKey_HasCkaValueOnlyWhereItsTypeDefinesIt(string keyType) =>
        ObjectConformanceTestCases.Assert_PublicKey_HasCkaValueOnlyWhereItsTypeDefinesIt(_backend, keyType);
}
