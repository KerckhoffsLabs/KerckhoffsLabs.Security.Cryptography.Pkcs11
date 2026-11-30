using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Catalogue;

/// <summary>
/// A policy's documented refusals: the half of a <see cref="PolicyCatalogue"/> that only words a denial the
/// allow-list already reached, and renders the policy's deny list in the generated documentation. It never changes
/// a verdict (see <see cref="DocumentedRefusal"/>).
/// </summary>
/// <remarks>
/// A built-in policy builds its refusals in a static holder class of its own, the first time a denial needs
/// them, not at library load: a session that is never refused anything never builds them. The holder's static
/// constructor is lazy and thread-safe, and runs once per process.
/// </remarks>
internal sealed class PolicyRefusals
{
    /// <summary>No documented refusals: every denial is worded as unlisted.</summary>
    public static PolicyRefusals Empty { get; } = new();

    /// <summary>Documented refusals for mechanisms.</summary>
    public ReadOnlyTable<CKM, DocumentedRefusal> Mechanisms { get; init; } = ReadOnlyTable<CKM, DocumentedRefusal>.Empty;

    /// <summary>Documented refusals for hashes, keyed by <see cref="System.Security.Cryptography.HashAlgorithmName.Name"/>.</summary>
    public ReadOnlyTable<string, DocumentedRefusal> Hashes { get; init; } = ReadOnlyTable<string, DocumentedRefusal>.Empty;

    /// <summary>Documented refusals for EC curves, keyed by OID.</summary>
    public ReadOnlyTable<string, DocumentedRefusal> Curves { get; init; } = ReadOnlyTable<string, DocumentedRefusal>.Empty;

    /// <summary>Documented refusals for KDFs.</summary>
    public ReadOnlyTable<CKD, DocumentedRefusal> Kdfs { get; init; } = ReadOnlyTable<CKD, DocumentedRefusal>.Empty;

    /// <summary>Documented refusals for key-agreement key types.</summary>
    public ReadOnlyTable<CKK, DocumentedRefusal> KeyAgreementKeyTypes { get; init; } = ReadOnlyTable<CKK, DocumentedRefusal>.Empty;

    /// <summary>Documented refusals for KDF PRFs, keyed by the <c>CKP</c>/<c>CKM</c> value's own <c>ToString()</c>.</summary>
    public ReadOnlyTable<string, DocumentedRefusal> Prfs { get; init; } = ReadOnlyTable<string, DocumentedRefusal>.Empty;

    /// <summary>
    /// These refusals with <paramref name="removed"/> added as removed from the allow-list. A mechanism these
    /// refusals already document keeps its own refusal.
    /// </summary>
    /// <param name="removed">The mechanisms <c>CryptoPolicyBuilder.RemoveMechanism</c> removed.</param>
    /// <param name="removedRefusal">The refusal a removed mechanism is denied with.</param>
    /// <returns>This instance when <paramref name="removed"/> is empty; otherwise a copy with the mechanisms added.</returns>
    internal PolicyRefusals WithRemovedMechanisms(ReadOnlyHashSet<CKM> removed, DocumentedRefusal removedRefusal)
    {
        if (removed.Count == 0)
            return this;
        var mechanisms = new Dictionary<CKM, DocumentedRefusal>(Mechanisms);
        foreach (CKM mechanism in removed)
            mechanisms.TryAdd(mechanism, removedRefusal);
        return new PolicyRefusals
        {
            Mechanisms = new ReadOnlyTable<CKM, DocumentedRefusal>(mechanisms),
            Hashes = Hashes,
            Curves = Curves,
            Kdfs = Kdfs,
            KeyAgreementKeyTypes = KeyAgreementKeyTypes,
            Prfs = Prfs,
        };
    }
}
