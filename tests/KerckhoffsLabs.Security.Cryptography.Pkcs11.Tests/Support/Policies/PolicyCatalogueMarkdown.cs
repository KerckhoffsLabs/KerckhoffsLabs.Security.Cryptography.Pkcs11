using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.BuiltIn;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Catalogue;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Policy.Rules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;

/// <summary>
/// Renders a <see cref="PolicyCatalogue"/> to the Markdown catalogue documentation:
/// <c>docs/guide/policies/recommended.md</c>, <c>docs/guide/policies/nist-approved.md</c> and
/// <c>docs/guide/policies/cnsa-2.0.md</c> are the committed output of <see cref="Render"/> against
/// <c>CryptoPolicy.Recommended.Catalogue</c>, <c>CryptoPolicy.NistApproved.Catalogue</c> and
/// <c>CryptoPolicy.Cnsa20.Catalogue</c>, kept in sync by <c>PolicyDocsAreCurrentTests</c>.
/// </summary>
/// <remarks>
/// <para>
/// Deterministic by construction: every table is sorted with <see cref="StringComparer.Ordinal"/> (never
/// culture-sensitive comparison, and never raw dictionary enumeration order), every line ends with
/// <c>\n</c> (never <c>\r\n</c> — this type never calls <c>AppendLine</c> or uses
/// <see cref="Environment.NewLine"/>), and nothing here reads the clock, the machine, or any
/// environment/culture setting. The same catalogue renders byte-for-byte identically on every run and
/// every machine.
/// </para>
/// <para>
/// Mechanisms are grouped into a documentation-only "family" (AES, EC, RSA signature, …) derived purely
/// from the standard <c>CKM_*</c> name by <see cref="MechanismFamily"/> — a naming-based helper, not a
/// field on <see cref="MechanismRule"/>: with roughly 150 allow/deny-listed mechanisms already organised
/// by source-code region under a handful of recurring prefixes, pattern-matching the name is far less
/// invasive than threading a new required field through every <c>Allow</c>/<c>Refuse</c> call site in
/// both catalogues, and it can never drift out of sync with a rule's actual content the way a
/// hand-maintained field could. A family is documentation only: it never affects evaluation, only where
/// a mechanism is printed on the page and next to which other mechanisms.
/// </para>
/// </remarks>
internal static class PolicyCatalogueMarkdown
{
    private const string Footer = "Anything not listed above is denied by default.";

    /// <summary>Markdown header-separator row for a two-column table.</summary>
    private const string TwoColumnSeparator = "|---|---|";

    /// <summary>Markdown header-separator row for a three-column table.</summary>
    private const string ThreeColumnSeparator = "|---|---|---|";

    /// <summary>
    /// Rendered for a policy whose key-strength rule does not inspect keys.
    /// </summary>
    private const string KeysNotInspectedLimit =
        "The size and curve of keys already on the token are not inspected: using an existing key that would "
            + "not pass generation (a short RSA modulus, a weak curve, …) is not refused. Only an ECDH key's type "
            + "is checked.";

    /// <summary>
    /// Rendered for a policy that allows at least one of <see cref="RawDigestMechanisms"/>.
    /// </summary>
    private const string RawDigestLimit =
        "Raw `CKM_ECDSA`, `CKM_RSA_PKCS` and `CKM_RSA_PKCS_PSS` sign a caller-computed digest; the hash that "
            + "produced it is not visible to the policy.";

    private static readonly CKM[] RawDigestMechanisms = [CKM.CKM_ECDSA, CKM.CKM_RSA_PKCS, CKM.CKM_RSA_PKCS_PSS];

    /// <summary>
    /// Known limits of the Recommended family alone: NistApproved refuses <c>CKM_AES_KEY_WRAP_PAD</c> outright.
    /// </summary>
    private static readonly string[] RecommendedKnownLimits =
    [
        "`CKM_AES_KEY_WRAP_PAD` is allowed, but its padding is vendor-defined: some tokens implement RFC 5649 "
            + "(KWP), others KW over PKCS#7-padded input, so a key wrapped on one token may not unwrap on "
            + "another. Prefer `CKM_AES_KEY_WRAP_KWP` where the token supports it.",
    ];

    /// <summary>
    /// Known limits of NistApproved alone.
    /// </summary>
    private static readonly string[] FipsKnownLimits =
    [
        "NistApproved restricts what this library sends to the token. FIPS 140-3 compliance also requires a "
            + "validated cryptographic module operating in its approved mode.",
    ];

    /// <summary>
    /// Known limits of Cnsa20 alone.
    /// </summary>
    private static readonly string[] Cnsa20KnownLimits =
    [
        "Cnsa20 restricts what this library sends to the token; it is not a CNSA 2.0 certification or validation "
            + "of the application or the token.",
        "LMS (`CKM_HSS`) and XMSS (`CKM_XMSS`) are allowed for any signing. CNSA 2.0 allows them only for software "
            + "and firmware signing; the policy cannot see what is being signed, so restricting them to that use is the "
            + "application's job.",
        "LMS is used as a single-level HSS key (`CKM_HSS`, `CKA_HSS_LEVELS` = 1): PKCS#11 has no LMS mechanism of its "
            + "own. Its public key and signatures are in the HSS encoding (RFC 8554), which is the LMS encoding with a "
            + "4-byte prefix: the level count (1) before the public key, and the count of signed public keys (0) before "
            + "each signature. A verifier that expects raw LMS, such as some firmware boot code, strips those 4 bytes.",
        "It fails closed: a key whose type, length, parameter set or HSS levels the token does not report (absent, "
            + "sensitive or unavailable) is refused, so a token that hides these attributes cannot use a compliant key.",
        "Each keyed operation costs one extra `C_GetAttributeValue` call (up to three on a module that does not "
            + "answer every attribute of a read, as PKCS#11 requires), because the key is read again on every use "
            + "rather than cached.",
        "`C_SetOperationState` restores a saved operation whose own mechanism and key are not inspected; only the key "
            + "handles passed to it are.",
        "Keys returned through TLS/SSL3 key-and-MAC parameters are not judged after creation. Cnsa20 refuses those "
            + "mechanisms, but a policy derived from it that allows them again would not judge those keys.",
        "Some tokens (SoftHSM2) do not report `CKA_VALUE_LEN` on unwrapped secret keys; under Cnsa20 those unwraps are "
            + "refused.",
        "A custom policy that wraps Cnsa20 must forward `InspectsKeys`, or key sizes are no longer checked. "
            + "`DelegatingCryptoPolicy` forwards it, and a policy that judges key strength without it is refused when it "
            + "is installed; a rule that depends on state the install-time check does not reach (time, a counter) can "
            + "still slip past it.",
    ];

    /// <summary>Renders <paramref name="catalogue"/> as the full Markdown catalogue page for the policy named <paramref name="policyName"/>.</summary>
    /// <param name="catalogue">The allow-list, rules and documented deny list to render.</param>
    /// <param name="policyName">
    /// The policy's name, for the page title. The policy-specific sections follow
    /// <see cref="PolicyCatalogue.Documentation"/>: the <c>ToBuilder</c> extension-point paragraph for
    /// Recommended, the FIPS 140-3 disclaimer, NIST baseline and extra known limit for NistApproved, or the
    /// not-a-certification disclaimer, CNSA 2.0 baseline and known limits for Cnsa20. A key-strength rule
    /// that inspects keys adds its row to the rules table.
    /// </param>
    public static string Render(PolicyCatalogue catalogue, string policyName)
    {
        ArgumentNullException.ThrowIfNull(catalogue);
        ArgumentException.ThrowIfNullOrWhiteSpace(policyName);

        bool isRecommendedFamily = catalogue.Documentation == PolicyDocumentation.Recommended;
        bool isNistApproved = catalogue.Documentation == PolicyDocumentation.NistApproved;
        bool isCnsa20 = catalogue.Documentation == PolicyDocumentation.Cnsa20;

        var sb = new StringBuilder();
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line($"# {policyName} policy catalogue");
        Line();
        Line("*Generated from the `" + policyName + "` policy catalogue by `PolicyCatalogueMarkdown`; do not edit by hand.*");
        Line();

        if (isRecommendedFamily)
        {
            Line(
                "An allow-list of reviewed, modern mechanisms, hashes, curves, key-agreement KDFs and KDF PRFs. "
                + "Anything not on the list below — including every vendor-defined mechanism — is denied by "
                + "default, whether or not it also appears in the documented deny list further down this page.");
        }
        else if (isCnsa20)
        {
            Line(
                "An allow-list of the NSA CNSA 2.0 algorithms at their CNSA 2.0 sizes (see the baseline below), with "
                + "the size of every key checked when it is created and each time it is used. Anything not on the "
                + "list below — including every vendor-defined mechanism — is denied by default, whether or not it "
                + "also appears in the documented deny list further down this page.");
        }
        else
        {
            Line(
                "An allow-list of NIST-approved security functions, per a fixed snapshot of NIST guidance (see "
                + "the baseline below). Anything not on the list below — including every vendor-defined "
                + "mechanism — is denied by default, whether or not it also appears in the documented deny "
                + "list further down this page.");
        }
        Line();

        if (isNistApproved)
        {
            Line("> **`NistApproved` is not a FIPS 140-3 certification.** It restricts what this library sends to the " +
                 "token; FIPS 140-3 compliance also requires a validated cryptographic module operating in its " +
                 "approved mode.");
            Line(">");
            Line($"> Baseline: {Escape(NistApprovedDefinition.Baseline)}");
            Line();
        }

        if (isCnsa20)
        {
            Line("> **`Cnsa20` is not a certification.** It restricts what this library sends to the token; it does " +
                 "not certify or validate the application or the token for CNSA 2.0.");
            Line(">");
            Line($"> Baseline: {Escape(Cnsa20Definition.Baseline)}");
            Line();
        }

        RenderAllowedMechanisms(sb, catalogue);
        RenderAllowedHashes(sb, catalogue);
        RenderAllowedCurves(sb, catalogue);
        RenderAllowedKdfs(sb, catalogue);
        RenderAllowedKeyAgreementKeyTypes(sb, catalogue);
        RenderAllowedKdfPrfs(sb, catalogue);
        RenderRules(sb, catalogue);
        RenderDocumentedRefusals(sb, catalogue);

        if (isRecommendedFamily)
        {
            Line("## Extension point");
            Line();
            Line(
                "`CryptoPolicy.Recommended.ToBuilder(name)` returns a `CryptoPolicyBuilder` holding a copy of every rule on "
                + "this page; `AllowMechanism(...)` on it allows one more mechanism for the operations and reason you supply "
                + "— including a mechanism listed under Documented refusals above, and any vendor-defined mechanism — and "
                + "`Build()` returns the new policy under your name. Allowing an already-allowed mechanism adds operations and "
                + "keeps its parameter check. `AllowHash(...)`, `AllowCurve(...)` and `AllowKeyAgreementKdf(...)` "
                + "likewise allow one hash, one EC curve or one key-agreement KDF. "
                + "`ToBuilder` never modifies `CryptoPolicy.Recommended` itself.");
            Line();
        }

        RenderKnownLimits(sb, catalogue);

        Line("---");
        Line();
        Line(Footer);

        return sb.ToString();
    }

    // === Known limits ===

    private static void RenderKnownLimits(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Known limits");
        Line();
        if (!catalogue.KeyStrength.InspectsKeys)
            Line($"- {Escape(KeysNotInspectedLimit)}");
        if (RawDigestMechanisms.Any(catalogue.AllowedMechanisms.ContainsKey))
            Line($"- {Escape(RawDigestLimit)}");
        IEnumerable<string> policyLimits = catalogue.Documentation switch
        {
            PolicyDocumentation.Recommended => RecommendedKnownLimits,
            PolicyDocumentation.NistApproved => FipsKnownLimits,
            PolicyDocumentation.Cnsa20 => Cnsa20KnownLimits,
            _ => [],
        };
        foreach (string limit in policyLimits)
            Line($"- {Escape(limit)}");
        Line();
    }

    // === Allowed mechanisms ===

    private static void RenderAllowedMechanisms(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Allowed mechanisms");
        Line();

        foreach (var (family, entries) in GroupMechanismsByFamily(catalogue.AllowedMechanisms))
        {
            Line($"### {family}");
            Line();
            Line("| Mechanism | Operations | Legacy operations | Parameter check | Rationale |");
            Line("|---|---|---|---|---|");
            foreach (var (name, rule) in entries)
            {
                string operations = rule.Operations == CryptoOperations.None ? "—" : CatalogueEvaluator.FormatOperations(rule.Operations);
                string legacy = rule.LegacyOperations == CryptoOperations.None ? "—" : CatalogueEvaluator.FormatOperations(rule.LegacyOperations);
                string check = rule.ParameterCheck is null ? "—" : Escape(rule.ParameterCheck.Description);
                Line($"| `{name}` | {Escape(operations)} | {Escape(legacy)} | {check} | {Escape(rule.Rationale)} |");
            }
            Line();
        }

        if (catalogue.AllowedVendorMechanisms.Count > 0)
        {
            Line("### Vendor mechanisms");
            Line();
            Line("| Mechanism value | Operations | Legacy operations | Parameter check | Rationale |");
            Line("|---|---|---|---|---|");
            foreach ((ulong raw, MechanismRule rule) in catalogue.AllowedVendorMechanisms.OrderBy(kv => kv.Key))
            {
                string operations = rule.Operations == CryptoOperations.None ? "—" : CatalogueEvaluator.FormatOperations(rule.Operations);
                string legacy = rule.LegacyOperations == CryptoOperations.None ? "—" : CatalogueEvaluator.FormatOperations(rule.LegacyOperations);
                string check = rule.ParameterCheck is null ? "—" : Escape(rule.ParameterCheck.Description);
                string value = "0x" + raw.ToString("X", CultureInfo.InvariantCulture);
                Line($"| `{value}` | {Escape(operations)} | {Escape(legacy)} | {check} | {Escape(rule.Rationale)} |");
            }
            Line();
        }
    }

    // === Allowed hashes / curves / KDFs / KDF PRFs ===

    private static void RenderAllowedHashes(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Allowed hashes");
        Line();
        Line("| Hash | Operations | Rationale |");
        Line(ThreeColumnSeparator);
        foreach ((string name, AllowedHash hash) in catalogue.AllowedHashes.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            Line($"| `{Escape(name)}` | {Escape(CatalogueEvaluator.FormatOperations(hash.Operations))} | {Escape(hash.Rationale)} |");
        Line();
    }

    private static void RenderAllowedCurves(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Allowed EC curves");
        Line();
        Line("| Curve | OID | Rationale |");
        Line(ThreeColumnSeparator);
        foreach ((string oid, string rationale) in catalogue.AllowedCurves.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            Line($"| {Escape(CurveFriendlyName(oid))} | `{Escape(oid)}` | {Escape(rationale)} |");
        Line();
    }

    private static void RenderAllowedKdfs(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Allowed key-agreement KDFs");
        Line();
        Line("| KDF | Rationale |");
        Line(TwoColumnSeparator);
        foreach ((CKD kdf, string rationale) in catalogue.AllowedKdfs.OrderBy(kv => kv.Key.ToString(), StringComparer.Ordinal))
            Line($"| `{Escape(kdf.ToString())}` | {Escape(rationale)} |");
        Line();
    }

    private static void RenderAllowedKeyAgreementKeyTypes(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Allowed key-agreement key types");
        Line();
        Line("The `CKA_KEY_TYPE` of the existing key an ECDH derivation or KEM uses (`CKM_ECDH1_DERIVE` serves both kinds).");
        Line();
        Line("| Key type | Rationale |");
        Line(TwoColumnSeparator);
        foreach ((CKK keyType, string rationale) in catalogue.AllowedKeyAgreementKeyTypes.OrderBy(kv => KeyTypeNames.Of(kv.Key), StringComparer.Ordinal))
            Line($"| `{Escape(KeyTypeNames.Of(keyType))}` | {Escape(rationale)} |");
        Line();
    }

    private static void RenderAllowedKdfPrfs(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Allowed KDF PRFs");
        Line();
        Line("Per-family allow-list for the PRF named inside PBKDF2 / SP 800-108 / HKDF mechanism parameters.");
        Line();
        Line("| KDF family | Allowed PRFs |");
        Line(TwoColumnSeparator);
        foreach ((string family, FrozenSet<string> prfs) in AllowedKdfPrfs(catalogue).OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            string prfList = string.Join(", ", prfs.Order(StringComparer.Ordinal).Select(p => $"`{Escape(p)}`"));
            Line($"| {Escape(family)} | {prfList} |");
        }
        Line();
    }

    /// <summary>
    /// The allowed PRFs of every KDF PRF check among <paramref name="catalogue"/>'s standard and vendor
    /// mechanisms, keyed by the KDF family's documentation label: read from the checks that enforce them, so
    /// the page can never drift from what a verdict uses.
    /// </summary>
    internal static FrozenDictionary<string, FrozenSet<string>> AllowedKdfPrfs(PolicyCatalogue catalogue) =>
        catalogue.AllowedMechanisms.Values.Concat(catalogue.AllowedVendorMechanisms.Values)
            .Select(rule => rule.ParameterCheck).OfType<KdfPrfCheck>()
            .GroupBy(check => check.Family.DocumentationLabel, StringComparer.Ordinal)
            .ToFrozenDictionary(
                g => g.Key,
                g => g.SelectMany(check => check.AllowedPrfs).ToFrozenSet(StringComparer.Ordinal),
                StringComparer.Ordinal);

    // === Rules ===

    private static void RenderRules(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        bool inspectsKeys = catalogue.KeyStrength.InspectsKeys;

        Line("## Rules");
        Line();
        if (inspectsKeys)
        {
            Line(
                "Beyond the allow-lists above, four rules apply: the modulus rule to RSA key-pair generation "
                + "requests, the template rule to key templates the library creates keys from, the export rule to "
                + "every read of secret key material off the token, and the key-strength rule to every key template, "
                + "every key the token creates (a key that fails is destroyed) and every use of an existing key.");
        }
        else
        {
            Line(
                "Beyond the allow-lists above, three rules apply: the modulus rule to RSA key-pair generation "
                + "requests, the template rule to key templates the library creates keys from, and the export rule to "
                + "every read of secret key material off the token.");
        }
        Line();
        Line("| Rule | Rationale |");
        Line(TwoColumnSeparator);
        Line($"| RSA key-pair generation modulus | {Escape(catalogue.RsaKeyGeneration.Rationale)} |");
        Line($"| Key template (`CKA_SENSITIVE`) | {Escape(catalogue.KeyTemplate.Rationale)} |");
        Line($"| Key-material export | {Escape(catalogue.KeyMaterialExport.Rationale)} |");
        if (inspectsKeys)
            Line($"| Key strength | {Escape(catalogue.KeyStrength.Rationale)} |");
        Line();
    }

    // === Documented refusals ===

    private static void RenderDocumentedRefusals(StringBuilder sb, PolicyCatalogue catalogue)
    {
        void Line(string text = "") => sb.Append(text).Append('\n');

        Line("## Documented refusals");
        Line();
        Line(
            "Documentation only: every item below is refused because it is absent from the allow-lists above. "
            + "This table only explains *why* it was considered and refused, rather than simply never reviewed; "
            + "removing an entry here never allows the item.");
        Line();

        Line("### Mechanisms");
        Line();
        foreach (var (family, entries) in GroupRefusalsByFamily(catalogue.DocumentedRefusedMechanisms))
        {
            Line($"#### {family}");
            Line();
            Line("| Mechanism | Reason | Alternative |");
            Line(ThreeColumnSeparator);
            foreach (var (name, refusal) in entries)
                Line($"| `{name}` | {Escape(refusal.Reason)} | {RefusalAlternative(refusal)} |");
            Line();
        }

        Line("### Hashes");
        Line();
        Line("| Hash | Reason | Alternative |");
        Line(ThreeColumnSeparator);
        foreach ((string name, DocumentedRefusal refusal) in catalogue.DocumentedRefusedHashes.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            Line($"| `{Escape(name)}` | {Escape(refusal.Reason)} | {RefusalAlternative(refusal)} |");
        Line();

        Line("### EC curves");
        Line();
        Line("| Curve | OID | Reason | Alternative |");
        Line("|---|---|---|---|");
        foreach ((string oid, DocumentedRefusal refusal) in catalogue.DocumentedRefusedCurves.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            Line($"| {Escape(CurveFriendlyName(oid))} | `{Escape(oid)}` | {Escape(refusal.Reason)} | {RefusalAlternative(refusal)} |");
        Line();

        Line("### Key-agreement KDFs");
        Line();
        Line("| KDF | Reason | Alternative |");
        Line(ThreeColumnSeparator);
        foreach ((CKD kdf, DocumentedRefusal refusal) in catalogue.DocumentedRefusedKdfs.OrderBy(kv => kv.Key.ToString(), StringComparer.Ordinal))
            Line($"| `{Escape(kdf.ToString())}` | {Escape(refusal.Reason)} | {RefusalAlternative(refusal)} |");
        Line();

        if (catalogue.DocumentedRefusedKeyAgreementKeyTypes.Count > 0)
        {
            Line("### Key-agreement key types");
            Line();
            Line("| Key type | Reason | Alternative |");
            Line(ThreeColumnSeparator);
            foreach ((CKK keyType, DocumentedRefusal refusal) in catalogue.DocumentedRefusedKeyAgreementKeyTypes.OrderBy(kv => KeyTypeNames.Of(kv.Key), StringComparer.Ordinal))
                Line($"| `{Escape(KeyTypeNames.Of(keyType))}` | {Escape(refusal.Reason)} | {RefusalAlternative(refusal)} |");
            Line();
        }

        Line("### KDF PRFs");
        Line();
        Line("| PRF | Reason | Alternative |");
        Line(ThreeColumnSeparator);
        foreach ((string prf, DocumentedRefusal refusal) in catalogue.DocumentedRefusedPrfs.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            Line($"| `{Escape(prf)}` | {Escape(refusal.Reason)} | {RefusalAlternative(refusal)} |");
        Line();
    }

    private static string RefusalAlternative(DocumentedRefusal refusal)
        => refusal.Alternative is { } alternative ? Escape(alternative) : "—";

    // === Family grouping (documentation only; see the remarks on this type) ===

    private static IEnumerable<(string Family, IEnumerable<(string Name, MechanismRule Rule)> Entries)> GroupMechanismsByFamily(
        FrozenDictionary<CKM, MechanismRule> mechanisms)
        => mechanisms
            .Select(kv => (Name: MechanismNames.Of(kv.Key), Family: MechanismFamily(kv.Key), kv.Value))
            .GroupBy(e => e.Family, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => (g.Key, g.OrderBy(e => e.Name, StringComparer.Ordinal).Select(e => (e.Name, e.Value))));

    private static IEnumerable<(string Family, IEnumerable<(string Name, DocumentedRefusal Refusal)> Entries)> GroupRefusalsByFamily(
        FrozenDictionary<CKM, DocumentedRefusal> refusals)
        => refusals
            .Select(kv => (Name: MechanismNames.Of(kv.Key), Family: MechanismFamily(kv.Key), kv.Value))
            .GroupBy(e => e.Family, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => (g.Key, g.OrderBy(e => e.Name, StringComparer.Ordinal).Select(e => (e.Name, e.Value))));

    /// <summary>
    /// Ordered (most-specific-first) family rules for <see cref="MechanismFamily"/>: a name can contain
    /// several tokens (e.g. <c>CKM_SHA256_RSA_PKCS_PSS</c> contains both <c>SHA</c> and <c>RSA</c>), and
    /// the first matching rule wins. Table-driven so the family classifier itself stays a small loop —
    /// see the remarks on <see cref="PolicyCatalogueMarkdown"/> for why family is naming-based at all.
    /// </summary>
    private static readonly (Func<string, bool> Matches, string Family)[] FamilyRules =
    [
        (n => Has(n, "ML_KEM") || Has(n, "ML_DSA") || Has(n, "SLH_DSA") || Has(n, "CKM_HSS") || Has(n, "CKM_XMSS"), "Post-quantum"),
        (n => Has(n, "SP800_108") || Has(n, "HKDF") || Has(n, "PBKD2"), "KDF"),
        (n => Has(n, "KEY_DERIVATION") || Has(n, "KEY_DERIVE") || Has(n, "CONCATENATE") || Has(n, "XOR_BASE")
            || Has(n, "EXTRACT_KEY_FROM_KEY") || Has(n, "IKE"), "Key derivation"),
        (n => Has(n, "ECDSA") || Has(n, "EDDSA") || Has(n, "EC_KEY_PAIR_GEN") || Has(n, "EC_EDWARDS") || Has(n, "EC_MONTGOMERY") || Has(n, "ECDH"), "EC"),
        (n => Has(n, "CKM_DH_"), "DH"),
        (n => Has(n, "DSA"), "DSA"),
        (n => Has(n, "RSA") && Has(n, "KEY_PAIR_GEN"), "RSA key generation"),
        (n => Has(n, "RSA") && Has(n, "OAEP"), "RSA encryption"),
        (n => Has(n, "RSA"), "RSA signature"),
        (n => Has(n, "AES"), "AES"),
        (n => Has(n, "CHACHA20") || Has(n, "SALSA20"), "ChaCha20 / Salsa20"),
        (n => Has(n, "DES"), "DES / TDEA"),
        // GOST checked before the digest rule below: several GOST mechanisms embed a digest-looking
        // token in their own name (CKM_GOSTR3410_WITH_GOSTR3411 and CKM_GOSTR3411_HMAC contain
        // "GOSTR3411"; CKM_GOSTR3411 itself is exactly that token) despite being GOST signature/MAC
        // mechanisms, not generic digests — they must group with their CKM_GOST28147_*/CKM_GOSTR3410_*
        // siblings under "Legacy ciphers", not split off into "Digest / HMAC".
        (n => Has(n, "GOST"), "Legacy ciphers"),
        (n => Has(n, "SHA") || Has(n, "MD2") || Has(n, "MD5") || Has(n, "RIPEMD") || Has(n, "HMAC") || Has(n, "GENERIC_SECRET"), "Digest / HMAC"),
        (n => Has(n, "CAST") || Has(n, "RC2") || Has(n, "RC4") || Has(n, "RC5") || Has(n, "BLOWFISH") || Has(n, "IDEA") || Has(n, "SEED")
            || Has(n, "SKIPJACK"), "Legacy ciphers"),
    ];

    private static bool Has(string name, string token) => name.Contains(token, StringComparison.Ordinal);

    /// <summary>
    /// Assigns a documentation-only family label to a standard mechanism, purely from its <c>CKM_*</c>
    /// name, by evaluating <see cref="FamilyRules"/> in order — see the remarks on
    /// <see cref="PolicyCatalogueMarkdown"/> for why this is a naming-based helper rather than a field.
    /// </summary>
    internal static string MechanismFamily(CKM mechanism)
    {
        string name = MechanismNames.Of(mechanism);
        foreach ((Func<string, bool> matches, string family) in FamilyRules)
        {
            if (matches(name)) return family;
        }

        return "Other";
    }

    /// <summary>A curve's <c>Family (OID)</c>-style friendly cell for its OID, falling back to just the OID when unknown.</summary>
    private static string CurveFriendlyName(string oid)
    {
        Pkcs11ECCurve curve = Pkcs11ECCurve.CreateFromValue(oid);
        return curve.FriendlyName is { } name ? $"`{name}`" : "*(unnamed)*";
    }

    /// <summary>Escapes Markdown table-breaking characters: <c>|</c>, and any literal newline.</summary>
    private static string Escape(string text)
        => text.Replace("\r\n", " ", StringComparison.Ordinal)
               .Replace("\n", " ", StringComparison.Ordinal)
               .Replace("|", "\\|", StringComparison.Ordinal);
}
