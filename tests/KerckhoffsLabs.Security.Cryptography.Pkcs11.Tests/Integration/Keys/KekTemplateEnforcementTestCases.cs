using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>
/// Confirms <c>Pkcs11Session.GenerateAesKeyEncryptionKey</c>'s documented security guarantee is
/// actually enforced by a real backend, not just marshalled correctly: its <c>CKA_WRAP_TEMPLATE</c>
/// (only CKA_SENSITIVE keys are wrappable) and <c>CKA_UNWRAP_TEMPLATE</c> (every unwrapped key is
/// forced CKA_SENSITIVE/non-extractable) actually constrain wrap/unwrap, not just marshal cleanly.
/// </summary>
/// <remarks>
/// Prompted by noticing Kryoptic gained real support for these PKCS#11 template attributes
/// (CKA_WRAP_TEMPLATE/CKA_UNWRAP_TEMPLATE/CKA_DERIVE_TEMPLATE) upstream. Before this, the only
/// coverage anywhere in this project was <c>NestedTemplateOwnershipTests</c>, a pure unit test for
/// marshalling/memory-ownership correctness — never against a backend that actually enforces the
/// template, despite <c>GenerateAesKeyEncryptionKey</c>'s own doc comment promising exactly that
/// enforcement as a security property.
/// <para>
/// Checked directly, not assumed, against every backend's actual source (not a debug name table):
/// NSS registers the CKA_*_TEMPLATE constants but its C_WrapKey/C_UnwrapKey implementation
/// (pkcs11c.c) never reads them — not enforced. SoftHSM2 and Kryoptic both genuinely enforce
/// CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE.
/// </para>
/// <para>
/// <b>A source-reading correction worth recording:</b> SoftHSM.cpp's C_UnwrapKey appears, on a
/// static read, to require the caller's template to explicitly restate every attribute
/// CKA_UNWRAP_TEMPLATE imposes (failing an *omitted* one with CKR_TEMPLATE_INCONSISTENT exactly
/// like a conflicting one) — a stricter behavior than Kryoptic's merge-and-inherit. Driving it for
/// real disproved that: SoftHSM2 actually merges and inherits omitted attributes identically to
/// Kryoptic (confirmed via <c>Assert_Unwrap_OmittedAttributeTemplate_TreatsAsInherited</c>, which
/// passes on both). The exact mechanism in SoftHSM.cpp that reconciles this with the code that
/// looks that way in isolation wasn't tracked down further; the empirical result is what these
/// tests pin, not the source-reading guess.
/// </para>
/// <para>
/// CKA_WRAP_TEMPLATE's filter-mismatch case is enforced by both, but with a different CKR
/// (CKR_ACTION_PROHIBITED on Kryoptic, CKR_KEY_NOT_WRAPPABLE on SoftHSM2), so that case asserts any
/// <see cref="Pkcs11Exception"/> rather than pinning one code. Kryoptic also supports
/// CKA_DERIVE_TEMPLATE, CKA_ENCAPSULATE_TEMPLATE, and CKA_DECAPSULATE_TEMPLATE, which SoftHSM2 does
/// not implement at all (confirmed absent from SoftHSM.cpp) — out of scope here since
/// GenerateAesKeyEncryptionKey only uses wrap/unwrap templates.
/// </para>
/// </remarks>
internal static class KekTemplateEnforcementTestCases
{
    private static Pkcs11Session OpenSession(IPkcs11Backend backend) => backend.OpenSession();

    // Matches the wrap-template filter (CKA_SENSITIVE) and is extractable, so it's wrappable at all.
    private static Pkcs11Key GenerateWrappableTargetKey(Pkcs11Session session) =>
        session.GenerateKey(
            new Mechanism(CKM.CKM_AES_KEY_GEN),
            ObjectTemplate.ForSecretKey(CKK.CKK_AES).ValueLen(32).Sensitive().Extractable().Build());

    // Fails the wrap-template filter (CKA_SENSITIVE = false), otherwise identical. CKA_SENSITIVE=false
    // is itself gated by GuardInsecureKeyAttributes (a plaintext-readable-off-token key), so this
    // deliberately-insecure key needs the same opt-in -- unrelated to the CKA_WRAP_TEMPLATE gate this
    // test exercises, just a prerequisite for constructing the mismatching key at all.
    private static Pkcs11Key GenerateNonWrappableTargetKey(Pkcs11Session session)
    {
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        return session.GenerateKey(
            new Mechanism(CKM.CKM_AES_KEY_GEN),
            ObjectTemplate.ForSecretKey(CKK.CKK_AES).ValueLen(32).Sensitive(false).Extractable().Build());
    }

    // Plain RFC 3394 wrap (no padding, no IV parameter) -- the 32-byte AES key is already
    // block-aligned, so there's no need for KWP's odd-length handling, and this is the one AES
    // key-wrap mechanism confirmed supported by both Kryoptic and SoftHSM2.
    private static byte[] Wrap(Pkcs11Key kek, Pkcs11Key target) =>
        kek.Wrap(new Mechanism(CKM.CKM_AES_KEY_WRAP), target);

    private static Pkcs11Key Unwrap(Pkcs11Key kek, byte[] wrapped, ObjectTemplate template) =>
        kek.Unwrap(new Mechanism(CKM.CKM_AES_KEY_WRAP), wrapped, template);

    private static bool GetBoolAttr(Pkcs11Session session, Pkcs11Key key, CKA attr)
    {
        using var attrs = session.Core.GetAttributeValue(key.PrivateHandle, [attr]);
        return attrs[0].GetValueAsBool();
    }

    // === CKA_WRAP_TEMPLATE (filter) ==========================================

    internal static void Assert_Wrap_SensitiveTargetKey_Succeeds(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateWrappableTargetKey(session);

        byte[] wrapped = Wrap(kek, target);
        Assert.NotEmpty(wrapped);
    }

    // Exact CKR differs by backend (CKR_ACTION_PROHIBITED on Kryoptic, CKR_KEY_NOT_WRAPPABLE on
    // SoftHSM2) -- see the class remarks -- so this asserts rejection generically.
    internal static void Assert_Wrap_NonSensitiveTargetKey_Throws(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateNonWrappableTargetKey(session);

        Assert.ThrowsAny<Pkcs11Exception>(() => Wrap(kek, target));
    }

    // === CKA_UNWRAP_TEMPLATE (imposition) — behavior shared by both backends ==

    internal static void Assert_Unwrap_ExplicitMatchingTemplate_Succeeds(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateWrappableTargetKey(session);
        byte[] wrapped = Wrap(kek, target);

        // Explicitly restates the values CKA_UNWRAP_TEMPLATE imposes (Sensitive=true,
        // Extractable=false) — matches on both Kryoptic and SoftHSM2.
        using var unwrapTemplate = ObjectTemplate.ForSecretKey(CKK.CKK_AES)
            .Sensitive().NonExtractable().Build();
        using var unwrapped = Unwrap(kek, wrapped, unwrapTemplate);

        Assert.True(GetBoolAttr(session, unwrapped, CKA.CKA_SENSITIVE));
        Assert.False(GetBoolAttr(session, unwrapped, CKA.CKA_EXTRACTABLE));
    }

    // Both backends agree on CKR_TEMPLATE_INCONSISTENT for an explicit conflict (unlike the
    // omission case below, where they diverge) — pinned, not just "any exception".
    internal static void Assert_Unwrap_ExplicitConflictingTemplate_Throws(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateWrappableTargetKey(session);
        byte[] wrapped = Wrap(kek, target);

        // Explicitly requests Extractable=true, conflicting with the KEK's imposed false.
        using var unwrapTemplate = ObjectTemplate.ForSecretKey(CKK.CKK_AES).Extractable().Build();

        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => Unwrap(kek, wrapped, unwrapTemplate));
        Assert.Equal(CKR.CKR_TEMPLATE_INCONSISTENT, ex.ReturnValue);
    }

    // === CKA_UNWRAP_TEMPLATE — omission handling, confirmed identical on both backends =

    internal static void Assert_Unwrap_OmittedAttributeTemplate_TreatsAsInherited(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateWrappableTargetKey(session);
        byte[] wrapped = Wrap(kek, target);

        // No CKA_EXTRACTABLE/CKA_SENSITIVE at all -- ObjectTemplate.Empty() has no builder defaults
        // to work around (unlike ForSecretKey(), which always states both explicitly).
        using var unwrapTemplate = ObjectTemplate.Empty()
            .Attribute(CKA.CKA_CLASS, (ulong)CKO.CKO_SECRET_KEY)
            .Attribute(CKA.CKA_KEY_TYPE, (ulong)CKK.CKK_AES)
            .Build();
        using var unwrapped = Unwrap(kek, wrapped, unwrapTemplate);

        Assert.True(GetBoolAttr(session, unwrapped, CKA.CKA_SENSITIVE));
        Assert.False(GetBoolAttr(session, unwrapped, CKA.CKA_EXTRACTABLE));
    }

    // === A copy of the KEK =====================================================

    // C_CopyObject copies an object, changing only the attributes its template names (PKCS#11 v3.2 §5.7.2), so
    // a copy whose template changes nothing keeps CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE and constrains wrap and
    // unwrap as the original does. A copy that kept neither wrapped any key and unwrapped into any attributes,
    // undoing the KEK's guarantee through one call any user can make: FreeHSM before 2.9.0 (GHSA-7f5w-rrv2-g6gr,
    // found with pkcs11-provider's test suite). AES key wrap is deterministic, so the copy wrapping a key to the
    // original's bytes shows it is the same key; then the three template checks above run on the copy. A token
    // that will not copy the KEK skips.
    internal static void Assert_CopyOfTheKek_KeepsItsTemplates(IPkcs11Backend backend)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateWrappableTargetKey(session);
        using var nonWrappable = GenerateNonWrappableTargetKey(session);
        var core = session.Core;

        // CKA_TOKEN = FALSE restates what the KEK has: a module may refuse an empty template. SoftHSM2 answers a null
        // one CKR_ARGUMENTS_BAD and any attribute in a copy of a CKA_MODIFIABLE = FALSE key CKR_ATTRIBUTE_READ_ONLY,
        // so it has no wrapper for this case.
        using var sessionCopy = new ObjectAttribute(CKA.CKA_TOKEN, false);
        ObjectHandle copy;
        try
        {
            copy = core.CopyObject(kek.PrivateHandle, [sessionCopy]);
        }
        catch (Pkcs11Exception ex)
        {
            Assert.Skip($"The token does not copy the key-encryption key ({ex.ReturnValue}).");
            return;
        }

        var made = new List<ObjectHandle> { copy };
        try
        {
            var mechanism = new Mechanism(CKM.CKM_AES_KEY_WRAP);
            byte[] wrapped = core.WrapKey(mechanism, copy, target.PrivateHandle);
            Assert.Equal(Wrap(kek, target), wrapped);

            // CKA_WRAP_TEMPLATE: the copy wraps only a sensitive key.
            Assert.ThrowsAny<Pkcs11Exception>(() => core.WrapKey(mechanism, copy, nonWrappable.PrivateHandle));

            // CKA_UNWRAP_TEMPLATE: an explicit conflict is refused...
            using (var conflicting = ObjectTemplate.ForSecretKey(CKK.CKK_AES).Extractable().Build())
            {
                ObjectHandle? leaked = null;
                var ex = Assert.ThrowsAny<Pkcs11Exception>(() => leaked = core.UnwrapKey(mechanism, copy, wrapped, [.. conflicting.Attributes]));
                if (leaked is { } handle)
                    made.Add(handle);
                Assert.Equal(CKR.CKR_TEMPLATE_INCONSISTENT, ex.ReturnValue);
            }

            // ...and what the caller leaves out is imposed.
            using var omitted = ObjectTemplate.Empty()
                .Attribute(CKA.CKA_CLASS, (ulong)CKO.CKO_SECRET_KEY)
                .Attribute(CKA.CKA_KEY_TYPE, (ulong)CKK.CKK_AES)
                .Build();
            ObjectHandle unwrapped = core.UnwrapKey(mechanism, copy, wrapped, [.. omitted.Attributes]);
            made.Add(unwrapped);
            using var read = core.GetAttributeValue(unwrapped, [CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE]);
            Assert.True(read[0].GetValueAsBool(), "A key unwrapped by the copy is not sensitive: the copy lost CKA_UNWRAP_TEMPLATE.");
            Assert.False(read[1].GetValueAsBool(), "A key unwrapped by the copy is extractable: the copy lost CKA_UNWRAP_TEMPLATE.");
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                core.DestroyObject(handle);
        }
    }

    // === Attributes given twice against CKA_UNWRAP_TEMPLATE ====================

    /// <summary>Which value of CKA_SENSITIVE and CKA_EXTRACTABLE comes first: "<c>the template's first</c>" or "<c>the forbidden first</c>".</summary>
    public static TheoryData<string> DuplicatesAgainstTheUnwrapTemplate => ["the template's first", "the forbidden first"];

    // The KEK's CKA_UNWRAP_TEMPLATE imposes CKA_SENSITIVE = TRUE and CKA_EXTRACTABLE = FALSE. A C_UnwrapKey template that
    // gives each twice, once as the KEK's template says and once the other way, must not get the forbidden value past
    // the check: a module that checks one occurrence and stores the other unwraps a readable key from a KEK that
    // promises none. It refuses the call (any Pkcs11Exception, CKR_TEMPLATE_INCONSISTENT by §5.18.7, with nothing left
    // by label), or unwraps a key that is sensitive and not extractable. Through the session core, which sends the
    // template as given, under AllowInsecure, since the library refuses any CKA_SENSITIVE = FALSE itself. After
    // pkcs11-check's test_unwrap_template_with_repeated_attributes (https://github.com/mingulov/pkcs11-check,
    // test_nested_template_enforcement_extended.py, 0.3.1).
    internal static void Assert_Unwrap_DuplicatesAgainstTheTemplate_KeepTheProtection(IPkcs11Backend backend, string order)
    {
        backend.RequireMechanisms(CKM.CKM_AES_KEY_WRAP);
        using var session = OpenSession(backend);
        using var kek = session.GenerateAesKeyEncryptionKey();
        using var target = GenerateWrappableTargetKey(session);
        byte[] wrapped = Wrap(kek, target);
        var core = session.Core;
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);

        string label = $"kl-unwrap-duplicate-{Guid.NewGuid():N}";
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var attrReadable = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrUnextractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, false);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        List<ObjectAttribute> template = order == "the template's first"
            ? [attrClass, attrKeyType, attrToken, attrLabel, attrSensitive, attrUnextractable, attrReadable, attrExtractable]
            : [attrClass, attrKeyType, attrToken, attrLabel, attrReadable, attrExtractable, attrSensitive, attrUnextractable];
        ObjectHandle? made = null;
        try
        {
            Exception? refusal = Record.Exception(() => made = core.UnwrapKey(new Mechanism(CKM.CKM_AES_KEY_WRAP), kek.PrivateHandle, wrapped, template));
            if (made is null)
            {
                Assert.True(refusal is Pkcs11Exception, $"{order}: C_UnwrapKey threw {refusal?.GetType().Name}.");
                Assert.Empty(core.FindAllObjects([attrLabel]));
                return;
            }
            using var read = core.GetAttributeValue(made.Value, [CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE]);
            Assert.True(read[0].GetValueAsBool(), $"{order}: the unwrapped key is not CKA_SENSITIVE, which the KEK's CKA_UNWRAP_TEMPLATE imposes.");
            Assert.False(read[1].GetValueAsBool(), $"{order}: the unwrapped key is CKA_EXTRACTABLE, which the KEK's CKA_UNWRAP_TEMPLATE forbids.");
        }
        finally
        {
            foreach (ObjectHandle handle in core.FindAllObjects([attrLabel]))
                core.DestroyObject(handle);
        }
    }
}
