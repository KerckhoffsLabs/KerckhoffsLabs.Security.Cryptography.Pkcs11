using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Catalogue;

/// <summary>An allowed <see cref="Policy.HashUseRequest"/> hash: the operations it may be used for, and why it is allowed.</summary>
/// <param name="Operations">Operations approved for this hash (typically <see cref="CryptoOperation.Sign"/> and/or <see cref="CryptoOperation.Verify"/>).</param>
/// <param name="Rationale">Why the hash is allowed — for <c>NistApproved</c>, the NIST publication citation.</param>
internal sealed record AllowedHash(CryptoOperations Operations, string Rationale);

/// <summary>
/// The allow-list and documented deny list behind a restrictive <see cref="ICryptoPolicy"/>
/// (<c>NistApproved</c>, <c>Recommended</c>). Evaluated by <see cref="CatalogueEvaluator"/>.
/// </summary>
/// <remarks>
/// The <c>Allowed*</c> and <see cref="RsaKeyGeneration"/>, <see cref="KeyTemplate"/> and <see cref="KeyMaterialExport"/> members are enforced: a verdict is computed only from
/// them. The <c>DocumentedRefused*</c> members are documentation only — see <see cref="DocumentedRefusal"/> —
/// and never change a verdict, only the wording of a denial the allow-list check already reached, and
/// what the generated catalogue documentation renders for that policy's deny list.
/// </remarks>
internal sealed class PolicyCatalogue
{
    /// <summary>Standard (<see cref="CKM"/>-typed) mechanisms, keyed by their mechanism type.</summary>
    public required ReadOnlyTable<CKM, MechanismRule> AllowedMechanisms { get; init; }

    /// <summary>
    /// Vendor-defined mechanisms, keyed by their raw <c>CK_MECHANISM_TYPE</c> value. Populated only
    /// through <c>CryptoPolicyBuilder.AllowMechanism</c> with a vendor-defined value; empty for
    /// the built-in policies.
    /// </summary>
    public required ReadOnlyTable<ulong, MechanismRule> AllowedVendorMechanisms { get; init; }

    /// <summary>Allowed hashes for a <see cref="HashUseRequest"/>, keyed by <see cref="System.Security.Cryptography.HashAlgorithmName.Name"/>.</summary>
    public required ReadOnlyTable<string, AllowedHash> AllowedHashes { get; init; }

    /// <summary>Allowed EC curves for an <see cref="EcKeyGenerationRequest"/>, keyed by OID, mapped to a rationale.</summary>
    public required ReadOnlyTable<string, string> AllowedCurves { get; init; }

    /// <summary>Allowed KDFs for a <see cref="KeyAgreementKdfRequest"/>, mapped to a rationale.</summary>
    public required ReadOnlyTable<CKD, string> AllowedKdfs { get; init; }

    /// <summary>Allowed key types for a <see cref="KeyAgreementKeyRequest"/>, mapped to a rationale.</summary>
    public required ReadOnlyTable<CKK, string> AllowedKeyAgreementKeyTypes { get; init; }

    /// <summary>The rule applied to RSA key-pair generation once its mechanism is allowed.</summary>
    public required RsaKeyGenerationRule RsaKeyGeneration { get; init; }

    /// <summary>The rule applied to key templates.</summary>
    public required KeyTemplateRule KeyTemplate { get; init; }

    /// <summary>The rule applied to reading secret key material off the token.</summary>
    public required KeyMaterialExportRule KeyMaterialExport { get; init; }

    /// <summary>The rule applied to the strength of keys.</summary>
    public required KeyStrengthRule KeyStrength { get; init; }

    /// <summary>
    /// Appended to an "unlisted mechanism" denial, pointing at how to allow it; <see langword="null"/> for none.
    /// Takes the refusing policy's identity, so a derived policy's hint names it. Never appended to hash,
    /// curve or KDF denials.
    /// </summary>
    public Func<PolicyIdentity, string>? UnlistedMechanismHint { get; init; }

    /// <summary>
    /// The expression that reaches this built-in policy (<c>CryptoPolicy.Recommended</c>), which hints use to
    /// name it; <see langword="null"/> for any other policy, a copy of a built-in included.
    /// </summary>
    public string? BuiltInReference { get; init; }

    /// <summary>Which built-in's extra sections the docs generator renders; <see cref="PolicyDocumentation.None"/> for any other policy.</summary>
    public PolicyDocumentation Documentation { get; init; }

    /// <summary>
    /// Builds the documented refusals (documentation only; see the remarks on this type). It runs the first time
    /// a denial or the documentation reads them, not when the catalogue is built: a built-in passes a static
    /// holder's value, which its static constructor builds once. None when unset.
    /// </summary>
    public Func<PolicyRefusals> RefusalSource { get; init; } = static () => PolicyRefusals.Empty;

    /// <summary>
    /// Mechanisms <c>CryptoPolicyBuilder.RemoveMechanism</c> removed from the allow-list, denied as removed
    /// ("This policy removed it from its allow-list.") unless <see cref="RefusalSource"/> documents them.
    /// </summary>
    public ReadOnlyHashSet<CKM> RemovedMechanisms { get; init; } = ReadOnlyHashSet<CKM>.Empty;

    private PolicyRefusals? _refusals;

    /// <summary>The documented refusals, built from <see cref="RefusalSource"/> and <see cref="RemovedMechanisms"/> on first use.</summary>
    public PolicyRefusals Refusals
    {
        get
        {
            if (Volatile.Read(ref _refusals) is { } refusals)
                return refusals;
            PolicyRefusals built = RefusalSource().WithRemovedMechanisms(RemovedMechanisms, RemovedRefusal);
            return Interlocked.CompareExchange(ref _refusals, built, null) ?? built;
        }
    }

    /// <summary>The documented refusal a mechanism in <see cref="RemovedMechanisms"/> is denied with.</summary>
    internal static readonly DocumentedRefusal RemovedRefusal = new("This policy removed it from its allow-list.", null);

    /// <summary>Documented refusals for mechanisms, those removed from the allow-list included.</summary>
    public ReadOnlyTable<CKM, DocumentedRefusal> DocumentedRefusedMechanisms => Refusals.Mechanisms;

    /// <summary>Documented refusals for hashes.</summary>
    public ReadOnlyTable<string, DocumentedRefusal> DocumentedRefusedHashes => Refusals.Hashes;

    /// <summary>Documented refusals for EC curves, keyed by OID.</summary>
    public ReadOnlyTable<string, DocumentedRefusal> DocumentedRefusedCurves => Refusals.Curves;

    /// <summary>Documented refusals for KDFs.</summary>
    public ReadOnlyTable<CKD, DocumentedRefusal> DocumentedRefusedKdfs => Refusals.Kdfs;

    /// <summary>Documented refusals for key-agreement key types.</summary>
    public ReadOnlyTable<CKK, DocumentedRefusal> DocumentedRefusedKeyAgreementKeyTypes => Refusals.KeyAgreementKeyTypes;

    /// <summary>
    /// Documented refusals for KDF PRFs — the <c>CKP</c>/<c>CKM</c> pseudo-random function named inside
    /// PBKDF2 / SP 800-108 / HKDF parameters — keyed by that value's own <c>ToString()</c> (e.g.
    /// <c>"CKP_PKCS5_PBKD2_HMAC_SHA1"</c>, <c>"CKM_SHA_1_HMAC"</c>). The PRF parameter checks decide the
    /// verdict themselves; this table only supplies the reason and alternative when the wording names a
    /// documented refusal, and lets the generated catalogue documentation render each policy's PRF deny list.
    /// </summary>
    public ReadOnlyTable<string, DocumentedRefusal> DocumentedRefusedPrfs => Refusals.Prfs;
}

/// <summary>The built-in a catalogue documents, selecting the docs generator's policy-specific sections.</summary>
internal enum PolicyDocumentation
{
    /// <summary>A caller-built policy: no policy-specific sections.</summary>
    None,

    /// <summary>Recommended: the extension-point section and its known limits.</summary>
    Recommended,

    /// <summary>NistApproved: the FIPS 140-3 disclaimer, the NIST baseline and its known limit.</summary>
    NistApproved,

    /// <summary>Cnsa20: the not-a-certification disclaimer, the CNSA 2.0 baseline and its known limits.</summary>
    Cnsa20,
}
