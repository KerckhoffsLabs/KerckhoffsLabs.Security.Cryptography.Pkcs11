using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Quirks;

/// <summary>
/// Renders the module-behaviour matrix of <c>docs/guide/module-behavior.md</c> from what each backend fixture declares
/// (<c>DeclaredModuleBehavior</c>), the declarations <c>ModuleBehaviorTests_*</c> assert against each module: the
/// page cannot claim what the tests do not check.
/// </summary>
internal static class ModuleBehaviorMatrix
{
    /// <summary>The marker the generated block starts after.</summary>
    public const string Begin = "<!-- BEGIN GENERATED: module-behavior matrix (ModuleBehaviorDocsAreCurrentTests) -->";

    /// <summary>The marker the generated block ends before.</summary>
    public const string End = "<!-- END GENERATED: module-behavior matrix -->";

    /// <summary>Each backend's row: its name and version as tested, and its declaration.</summary>
    public static IReadOnlyList<(string Backend, Pkcs11ModuleBehavior Behavior)> Rows { get; } =
    [
        ("BouncyHSM", BouncyHsmBackendFixture.DeclaredModuleBehavior),
        ("Craton HSM", CratonHsmBackendFixture.DeclaredModuleBehavior),
        ("FreeHSM", FreeHsmBackendFixture.DeclaredModuleBehavior),
        ("Kryoptic", KryopticBackendFixture.DeclaredModuleBehavior),
        ("NSS softoken", NssBackendFixture.DeclaredModuleBehavior),
        ("NSS softoken 3.51", NssBackendFixture.DeclaredModuleBehaviorOnV240Leg),
        ("opencryptoki (soft token)", OpenCryptokiBackendFixture.DeclaredModuleBehavior),
        ("SoftHSMv2", SoftHsmBackendFixture.DeclaredModuleBehavior),
        ("SoftHSM 2.5", SoftHsmBackendFixture.DeclaredModuleBehaviorOnV240Leg),
        ("tpm2-pkcs11", Tpm2Pkcs11BackendFixture.DeclaredModuleBehavior),
        ("wolfPKCS11", WolfPkcs11BackendFixture.DeclaredModuleBehavior),
    ];

    /// <summary>The block between <see cref="Begin"/> and <see cref="End"/>, both markers included.</summary>
    public static string Render()
    {
        var md = new StringBuilder();
        md.Append(Begin).Append('\n');
        md.Append('\n');
        md.Append("| Module | `CK_GCM_PARAMS.ulIvBits` | ChaCha20-Poly1305 `ulNonceLen` | ML-KEM decapsulated key's `CKA_VALUE_LEN` | AES-GCM `C_Decrypt` output buffer | `CKM_PKCS5_PBKD2` parameter |\n");
        md.Append("|---|---|---|---|---|---|\n");
        foreach ((string backend, Pkcs11ModuleBehavior behavior) in Rows)
        {
            md.Append("| ").Append(backend)
                .Append(" | ").Append(behavior.GcmSendsIvBits is true ? "IV length in bits" : "0")
                .Append(" | ").Append(behavior.ChaCha20Poly1305NonceLengthInBits switch { true => "bits", false => "bytes", null => "—" })
                .Append(" | ").Append(behavior.MlKemDecapsulateTemplateIncludesValueLen switch { true => "given", false => "left out", null => "—" })
                .Append(" | ").Append(behavior.DecryptWantsInputSizedOutput is true ? "input-sized" : "—")
                .Append(" | ").Append(behavior.Pbkdf2ParametersLayout switch
                {
                    Pbkdf2ParametersLayout.PasswordLengthByReference => "`CK_PKCS5_PBKD2_PARAMS`",
                    Pbkdf2ParametersLayout.PasswordLengthByValue => "`CK_PKCS5_PBKD2_PARAMS2`",
                    _ => "—",
                })
                .Append(" |\n");
        }
        md.Append('\n');
        md.Append(End);
        return md.ToString();
    }
}
