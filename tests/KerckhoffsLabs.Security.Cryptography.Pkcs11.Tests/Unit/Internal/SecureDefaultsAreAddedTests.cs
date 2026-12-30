using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Internal;

/// <summary>
/// The secure-defaults gate does two things: it refuses templates that weaken key protection, and it
/// supplies <c>CKA_SENSITIVE=true</c> / <c>CKA_EXTRACTABLE=false</c> when the caller said nothing. Only
/// the refusals were covered.
/// </summary>
/// <remarks>
/// The gap was found by mutation: rewriting the "did the caller already specify this?" scan so that
/// <c>hasSensitive</c> was computed from <c>CKA_EXTRACTABLE</c> — meaning any template mentioning
/// extractability would suppress the <c>CKA_SENSITIVE</c> default entirely — left the whole suite
/// green. A gate that silently stops adding a default is indistinguishable from one that works, since
/// nothing fails and the key is still created; it is just no longer sensitive. These tests read the
/// template that actually reaches <c>C_GenerateKey</c>.
/// </remarks>
[Collection(FakeModuleCollection.Name)]
public sealed class SecureDefaultsAreAddedTests
{
    /// <summary>Captures the template the session hands to the module.</summary>
    private sealed class TemplateCapturingFake : SessionTestModule
    {
        public readonly List<(ulong Type, byte[] Value)> Captured = [];

        protected override CKR C_GenerateKey(NativeCULong session, CK_MECHANISM mechanism, CK_ATTRIBUTE[] template, ref NativeCULong key)
        {
            foreach (CK_ATTRIBUTE attribute in template)
            {
                byte[] value = new byte[(int)attribute.valueLen];
                if (value.Length > 0)
                    UnmanagedMemory.Read(attribute.value, value);
                Captured.Add(((ulong)attribute.type, value));
            }

            key = (NativeCULong)1UL;
            return CKR.CKR_OK;
        }

        protected override CKR C_CreateObject(NativeCULong session, CK_ATTRIBUTE[] template, ref NativeCULong objectId)
        {
            foreach (CK_ATTRIBUTE attribute in template)
            {
                byte[] value = new byte[(int)attribute.valueLen];
                if (value.Length > 0)
                    UnmanagedMemory.Read(attribute.value, value);
                Captured.Add(((ulong)attribute.type, value));
            }

            objectId = (NativeCULong)1UL;
            return CKR.CKR_OK;
        }
    }

    // The session disposes only the defaults it generates itself; an attribute the caller supplied
    // stays the caller's to free, and each one owns an unmanaged buffer.
    private static List<(ulong Type, byte[] Value)> GenerateWith(params ObjectAttribute[] attributes)
    {
        using var owned = new CallerAttributes(attributes);
        using var fake = new TemplateCapturingFake();
        using (var session = fake.CreateSession(1))
            session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [.. attributes]);
        return fake.Captured;
    }

    // C_CreateObject with the caller's attributes, under the default policy or the one given.
    private static List<(ulong Type, byte[] Value)> CreateWith(ICryptoPolicy? policy, params ObjectAttribute[] attributes)
    {
        using var owned = new CallerAttributes(attributes);
        using var fake = new TemplateCapturingFake();
        using (var session = fake.CreateSession(1, policy: policy))
            session.CreateObject([.. attributes]);
        return fake.Captured;
    }

    // The caller's attributes, freed when the helper returns: the session frees only the defaults it adds.
    private sealed class CallerAttributes(ObjectAttribute[] attributes) : IDisposable
    {
        public void Dispose()
        {
            foreach (ObjectAttribute attribute in attributes)
                attribute.Dispose();
        }
    }

    private static bool BoolAttribute(List<(ulong Type, byte[] Value)> template, CKA type)
    {
        (ulong Type, byte[] Value) match = Assert.Single(template, a => a.Type == (ulong)type);
        byte value = Assert.Single(match.Value); // CK_BBOOL is one byte
        return value != 0;
    }

    [Fact]
    public void CallerSaysNothing_BothDefaultsAreAdded()
    {
        var template = GenerateWith(new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL));

        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.False(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }

    /// <summary>
    /// The case the surviving mutation broke: a template that mentions one of the two must still get
    /// the other. Naming <c>CKA_EXTRACTABLE</c> is a normal thing to do — it is how a caller asks for a
    /// wrappable key — and it must not cost them <c>CKA_SENSITIVE</c>.
    /// </summary>
    [Fact]
    public void CallerNamesExtractableOnly_SensitiveIsStillAdded()
    {
        var template = GenerateWith(
            new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL),
            new ObjectAttribute(CKA.CKA_EXTRACTABLE, true));

        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.True(BoolAttribute(template, CKA.CKA_EXTRACTABLE));  // the caller's value, not the default
    }

    [Fact]
    public void CallerNamesSensitiveOnly_ExtractableIsStillAdded()
    {
        var template = GenerateWith(
            new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL),
            new ObjectAttribute(CKA.CKA_SENSITIVE, true));

        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.False(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }

    /// <summary>A caller's explicit choice is never overridden by a default, only supplemented.</summary>
    [Fact]
    public void CallerNamesBoth_NeitherIsDuplicatedNorOverridden()
    {
        var template = GenerateWith(
            new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL),
            new ObjectAttribute(CKA.CKA_SENSITIVE, true),
            new ObjectAttribute(CKA.CKA_EXTRACTABLE, true));

        // Single() inside the helper is the duplication check: a second copy of either would make the
        // template ambiguous, and which one the token honours is not specified.
        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.True(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }

    /// <summary>
    /// <c>C_CreateObject</c> of a secret or private key gets the defaults generate, unwrap and derive add:
    /// a template built with <c>ObjectTemplate.Empty()</c> or by hand, with neither attribute, must not
    /// leave the token's own default (on SoftHSM and NSS a readable value) in charge.
    /// </summary>
    [Theory]
    [InlineData(CKO.CKO_SECRET_KEY)]
    [InlineData(CKO.CKO_PRIVATE_KEY)]
    public void CreateObject_SecretOrPrivateKey_BothDefaultsAreAdded(CKO objectClass)
    {
        var template = CreateWith(null,
            new ObjectAttribute(CKA.CKA_CLASS, objectClass),
            new ObjectAttribute(CKA.CKA_VALUE, new byte[32]));

        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.False(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }

    /// <summary>
    /// A key class listed after another class still counts: the defaults follow every <c>CKA_CLASS</c>
    /// entry, as the strength check does, so a <c>CKO_DATA</c> placed first cannot strip them.
    /// </summary>
    [Fact]
    public void CreateObject_KeyClassAfterAnotherClass_BothDefaultsAreAdded()
    {
        var template = CreateWith(null,
            new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA),
            new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY));

        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.False(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }

    /// <summary>
    /// The classes that have neither attribute are sent exactly as written: a public key, certificate or data
    /// object given <c>CKA_SENSITIVE</c> would be refused by the token (<c>CKR_ATTRIBUTE_TYPE_INVALID</c>).
    /// So is a template with no class, which <c>C_CreateObject</c> refuses as incomplete anyway.
    /// </summary>
    [Theory]
    [InlineData(CKO.CKO_PUBLIC_KEY)]
    [InlineData(CKO.CKO_CERTIFICATE)]
    [InlineData(CKO.CKO_DATA)]
    [InlineData(null)]
    public void CreateObject_OtherClasses_NothingIsAdded(CKO? objectClass)
    {
        var template = objectClass is { } named
            ? CreateWith(null, new ObjectAttribute(CKA.CKA_CLASS, named), new ObjectAttribute(CKA.CKA_LABEL, "x"))
            : CreateWith(null, new ObjectAttribute(CKA.CKA_LABEL, "x"));

        Assert.DoesNotContain(template, a => a.Type == (ulong)CKA.CKA_SENSITIVE);
        Assert.DoesNotContain(template, a => a.Type == (ulong)CKA.CKA_EXTRACTABLE);
        Assert.Equal(objectClass is null ? 1 : 2, template.Count);
    }

    /// <summary>An explicit <c>CKA_EXTRACTABLE=true</c> needs no opt-in and is kept; the other default is still added.</summary>
    [Fact]
    public void CreateObject_ExplicitExtractable_IsKept_SensitiveIsStillAdded()
    {
        var template = CreateWith(null,
            new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY),
            new ObjectAttribute(CKA.CKA_EXTRACTABLE, true));

        Assert.True(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.True(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }

    /// <summary>
    /// The opt-out still works: under a policy that allows it, an explicit <c>CKA_SENSITIVE=false</c> reaches the
    /// module as written, not overridden and not duplicated.
    /// </summary>
    [Fact]
    public void CreateObject_ExplicitNotSensitive_UnderAllowInsecure_IsSentAsWritten()
    {
        var template = CreateWith(CryptoPolicy.AllowInsecure,
            new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY),
            new ObjectAttribute(CKA.CKA_SENSITIVE, false),
            new ObjectAttribute(CKA.CKA_EXTRACTABLE, true));

        Assert.False(BoolAttribute(template, CKA.CKA_SENSITIVE));
        Assert.True(BoolAttribute(template, CKA.CKA_EXTRACTABLE));
    }
}
