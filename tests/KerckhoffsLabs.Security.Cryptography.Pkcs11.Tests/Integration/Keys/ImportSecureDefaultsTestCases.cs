using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>
/// A secret or private key imported with <c>C_CreateObject</c> from a template that leaves <c>CKA_SENSITIVE</c>
/// and <c>CKA_EXTRACTABLE</c> out comes out sensitive and unextractable, as a generated, unwrapped or derived one
/// does: the library supplies <c>CKA_SENSITIVE = TRUE</c> and <c>CKA_EXTRACTABLE = FALSE</c>, so the token's own
/// default for an omitted attribute (on SoftHSM and NSS a readable value, PKCS#11 v3.2 §4.9 and §4.10 leave it to
/// the token) never decides. An explicit value is the caller's and is kept.
/// </summary>
/// <remarks>
/// Each template is built with <see cref="ObjectTemplate.Empty"/>, which, unlike the typed builders, adds no
/// protection of its own: what the token receives beyond the caller's attributes is the library's defaults.
/// </remarks>
internal static class ImportSecureDefaultsTestCases
{
    /// <summary>
    /// What the import template says about protection: "omitted" names neither attribute; "extractable" names
    /// <c>CKA_EXTRACTABLE = TRUE</c> alone, which needs no opt-in (a wrappable key); "readable" names
    /// <c>CKA_SENSITIVE = FALSE</c> and <c>CKA_EXTRACTABLE = TRUE</c> under <see cref="CryptoPolicy.AllowInsecure"/>,
    /// the explicit opt-out.
    /// </summary>
    public static TheoryData<string> Templates => ["omitted", "extractable", "readable"];

    /// <summary>An AES key imported with <paramref name="template"/>'s protection.</summary>
    internal static void Assert_ImportedSecretKey_IsProtectedUnlessTheTemplateSaysOtherwise(IPkcs11Backend backend, string template)
    {
        byte[] value = RandomNumberGenerator.GetBytes(32);
        AssertImported(backend, template, value, builder => builder
            .Attribute(CKA.CKA_CLASS, (ulong)CKO.CKO_SECRET_KEY)
            .Attribute(CKA.CKA_KEY_TYPE, (ulong)CKK.CKK_AES)
            .Attribute(CKA.CKA_ENCRYPT, true)
            .Attribute(CKA.CKA_VALUE, value));
    }

    /// <summary>A P-256 private key imported with <paramref name="template"/>'s protection.</summary>
    internal static void Assert_ImportedPrivateKey_IsProtectedUnlessTheTemplateSaysOtherwise(IPkcs11Backend backend, string template)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] scalar = ec.ExportParameters(includePrivateParameters: true).D!;
        AssertImported(backend, template, scalar, builder => builder
            .Attribute(CKA.CKA_CLASS, (ulong)CKO.CKO_PRIVATE_KEY)
            .Attribute(CKA.CKA_KEY_TYPE, (ulong)CKK.CKK_EC)
            .Attribute(CKA.CKA_SIGN, true)
            .Attribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid)
            .Attribute(CKA.CKA_VALUE, scalar));
    }

    private static void AssertImported(IPkcs11Backend backend, string template, byte[] value, Func<GenericTemplateBuilder, GenericTemplateBuilder> key)
    {
        using var session = backend.OpenSession();
        using IDisposable? insecure = template == "readable" ? session.UsePolicy(CryptoPolicy.AllowInsecure) : null;

        using GenericTemplateBuilder builder = key(ObjectTemplate.Empty()).Label($"kl-import-defaults-{Guid.NewGuid():N}");
        switch (template)
        {
            case "omitted":
                break;
            case "extractable":
                builder.Attribute(CKA.CKA_EXTRACTABLE, true);
                break;
            case "readable":
                builder.Attribute(CKA.CKA_SENSITIVE, false).Attribute(CKA.CKA_EXTRACTABLE, true);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(template), template, "Unknown template.");
        }
        using ObjectTemplate built = builder.Build();

        using Pkcs11Key imported = session.ImportKey(built);
        try
        {
            using var read = imported.GetAttributeValue(CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE, CKA.CKA_VALUE);
            bool readable = template == "readable";
            Assert.Equal(!readable, read[0].GetValueAsBool());
            Assert.Equal(template != "omitted", read[1].GetValueAsBool());
            if (readable)
                Assert.Equal(value, read[2].GetValueAsByteArray());
            else
                Assert.True(read[2].CannotBeRead, "The CKA_VALUE of a key imported without CKA_SENSITIVE = FALSE can be read.");
        }
        finally
        {
            try { imported.Destroy(); } catch (Pkcs11Exception) { /* best-effort cleanup */ }
        }
    }
}
