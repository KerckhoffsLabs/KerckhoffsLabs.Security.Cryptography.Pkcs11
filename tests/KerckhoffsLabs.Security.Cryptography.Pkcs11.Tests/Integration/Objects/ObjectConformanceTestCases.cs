using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Algorithms;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;

/// <summary>
/// The object and attribute rules of PKCS#11 v3.2 §4 and §5.7, checked on every real backend through the
/// session core: attributes that can be changed and those that cannot, the one-way key flags, the
/// <c>CKA_MODIFIABLE</c>/<c>CKA_COPYABLE</c>/<c>CKA_DESTROYABLE</c> controls, what a copy keeps, the
/// provenance attributes a module derives, a read that mixes readable and unreadable attributes, values of
/// unusual sizes and types, and malformed templates.
/// </summary>
/// <remarks>
/// Every object is a session object (<c>CKA_TOKEN = FALSE</c>) unless the case says otherwise, so whatever a
/// failed case leaves behind goes with its session. A refusal is any <see cref="Pkcs11Exception"/>; where a
/// backend answers with a code other than the one PKCS#11 names, its wrapper says so.
/// </remarks>
internal static class ObjectConformanceTestCases
{
    private static void WithSession(IPkcs11Backend backend, Action<Pkcs11SessionCore> body)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try { body(session); }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    private static ObjectHandle CreateDataObject(Pkcs11SessionCore session, string label, byte[] value, params ObjectAttribute[] extra)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
        return session.CreateObject([attrClass, attrToken, attrLabel, attrValue, .. extra]);
    }

    // A generated AES-256 session key, sensitive and not extractable, with the usage the case needs.
    private static ObjectHandle GenerateAesKey(Pkcs11SessionCore session, params ObjectAttribute[] extra)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrValueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, false);
        List<ObjectAttribute> template = [attrClass, attrKeyType, attrToken, attrValueLen, attrEncrypt, attrDecrypt, attrSensitive, attrExtractable];
        foreach (ObjectAttribute attribute in extra)
        {
            template.RemoveAll(a => a.Type == attribute.Type);
            template.Add(attribute);
        }
        return session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), template);
    }

    private static bool ReadBool(Pkcs11SessionCore session, ObjectHandle handle, CKA attribute)
    {
        using var read = session.GetAttributeValue(handle, [attribute]);
        return read[0].GetValueAsBool();
    }

    private static byte[] Read(Pkcs11SessionCore session, ObjectHandle handle, CKA attribute)
    {
        using var read = session.GetAttributeValue(handle, [attribute]);
        return read[0].GetValueAsByteArray();
    }

    private static void Set(Pkcs11SessionCore session, ObjectHandle handle, ObjectAttribute attribute)
        => session.SetAttributeValue(handle, [attribute]);

    // === C_SetAttributeValue ===================================================

    // CKA_LABEL and CKA_ID can be changed on a key that is CKA_MODIFIABLE (§4.4), and read back as set.
    internal static void Assert_SetAttributeValue_LabelAndId_RoundTrip(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            using var before = new ObjectAttribute(CKA.CKA_LABEL, "kl-before");
            ObjectHandle data = GenerateAesKey(session, before);
            try
            {
                using var label = new ObjectAttribute(CKA.CKA_LABEL, "kl-after");
                using var id = new ObjectAttribute(CKA.CKA_ID, (byte[])[0xDE, 0xAD, 0xBE, 0xEF]);
                session.SetAttributeValue(data, [label, id]);

                using var read = session.GetAttributeValue(data, [CKA.CKA_LABEL, CKA.CKA_ID]);
                Assert.Equal("kl-after", read[0].GetValueAsString());
                Assert.Equal([0xDE, 0xAD, 0xBE, 0xEF], read[1].GetValueAsByteArray());
            }
            finally { session.DestroyObject(data); }
        });
    }

    public static TheoryData<CKA> ReadOnlyKeyAttributes =>
    [
        CKA.CKA_CLASS, CKA.CKA_KEY_TYPE, CKA.CKA_LOCAL, CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE, CKA.CKA_KEY_GEN_MECHANISM, CKA.CKA_VALUE_LEN,
        CKA.CKA_TOKEN, CKA.CKA_PRIVATE, CKA.CKA_MODIFIABLE,
    ];

    // An attribute a module derives, or that fixes what the object is, cannot be set after creation
    // (§4.1, Table 7 footnote 4): the call is refused with CKR_ATTRIBUTE_READ_ONLY and the attribute reads as
    // it did. CKA_TOKEN, CKA_PRIVATE and CKA_MODIFIABLE change only in a copy (§4.4: "Only the CKA_LABEL
    // attribute can be modified after the object is created"; §4.1.3). ignored records a backend that returns
    // CKR_OK and leaves the attribute as it was.
    internal static void Assert_SetAttributeValue_ReadOnlyKeyAttribute_IsRefused(IPkcs11Backend backend, CKA attribute, bool ignored = false)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            ObjectHandle key = GenerateAesKey(session);
            try
            {
                using var before = session.GetAttributeValue(key, [attribute]);
                if (before[0].CannotBeRead)
                    Assert.Skip($"The backend does not report {attribute}.");
                byte[] original = before[0].GetValueAsByteArray();

                using ObjectAttribute changed = attribute switch
                {
                    CKA.CKA_CLASS => new(attribute, CKO.CKO_DATA),
                    CKA.CKA_KEY_TYPE => new(attribute, CKK.CKK_GENERIC_SECRET),
                    CKA.CKA_KEY_GEN_MECHANISM => new(attribute, (ulong)CKM.CKM_DES3_KEY_GEN),
                    CKA.CKA_VALUE_LEN => new(attribute, 16UL),
                    _ => new(attribute, !before[0].GetValueAsBool()),
                };
                if (ignored)
                    Set(session, key, changed);
                else
                    Assert.ThrowsAny<Pkcs11Exception>(() => Set(session, key, changed));
                Assert.Equal(original, Read(session, key, attribute));
            }
            finally { session.DestroyObject(key); }
        });
    }

    public static TheoryData<CKA> OneWayFlags => [CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE];

    // CKA_SENSITIVE can go from FALSE to TRUE and never back, CKA_EXTRACTABLE from TRUE to FALSE and never back
    // (Table 10 footnotes 8 and 9). A module refuses the change back or ignores it; either way the flag stays.
    internal static void Assert_OneWayFlag_CannotBeUndone(IPkcs11Backend backend, CKA flag)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            ObjectHandle key = GenerateAesKey(session);
            try
            {
                bool protectedValue = flag == CKA.CKA_SENSITIVE;
                Assert.Equal(protectedValue, ReadBool(session, key, flag));
                using var undone = new ObjectAttribute(flag, !protectedValue);
                try { Set(session, key, undone); }
                catch (Pkcs11Exception) { /* refused, as the spec allows */ }
                Assert.Equal(protectedValue, ReadBool(session, key, flag));
            }
            finally { session.DestroyObject(key); }
        });
    }

    // === CKA_MODIFIABLE, CKA_COPYABLE, CKA_DESTROYABLE =========================

    // An object created CKA_MODIFIABLE = FALSE keeps its attributes: C_SetAttributeValue is refused (§4.4).
    internal static void Assert_UnmodifiableObject_RefusesChanges(IPkcs11Backend backend)
    {
        WithSession(backend, session =>
        {
            using var modifiable = new ObjectAttribute(CKA.CKA_MODIFIABLE, false);
            ObjectHandle data = CreateDataObject(session, "kl-fixed", [0x01], modifiable);
            try
            {
                Assert.False(ReadBool(session, data, CKA.CKA_MODIFIABLE));
                using var label = new ObjectAttribute(CKA.CKA_LABEL, "kl-changed");
                Assert.ThrowsAny<Pkcs11Exception>(() => Set(session, data, label));
                using var read = session.GetAttributeValue(data, [CKA.CKA_LABEL]);
                Assert.Equal("kl-fixed", read[0].GetValueAsString());
            }
            finally { session.DestroyObject(data); }
        });
    }

    // An object created CKA_COPYABLE = FALSE cannot be copied: C_CopyObject is CKR_ACTION_PROHIBITED (§4.4).
    internal static void Assert_UncopyableObject_RefusesCopies(IPkcs11Backend backend, CKR expected = CKR.CKR_ACTION_PROHIBITED)
    {
        WithSession(backend, session =>
        {
            using var copyable = new ObjectAttribute(CKA.CKA_COPYABLE, false);
            ObjectHandle data = CreateDataObject(session, "kl-uncopyable", [0x01], copyable);
            try
            {
                var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.CopyObject(data, []));
                Assert.Equal(expected, ex.ReturnValue);
            }
            finally { session.DestroyObject(data); }
        });
    }

    // An object created CKA_DESTROYABLE = FALSE survives C_DestroyObject, which is CKR_ACTION_PROHIBITED
    // (§4.4). A session object, so it goes when the case's session closes.
    internal static void Assert_UndestroyableObject_RefusesDestruction(IPkcs11Backend backend, CKR expected = CKR.CKR_ACTION_PROHIBITED)
    {
        WithSession(backend, session =>
        {
            string label = $"kl-undestroyable-{Guid.NewGuid():N}";
            using var destroyable = new ObjectAttribute(CKA.CKA_DESTROYABLE, false);
            ObjectHandle data = CreateDataObject(session, label, [0x01], destroyable);
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.DestroyObject(data));
            Assert.Equal(expected, ex.ReturnValue);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            Assert.Single(session.FindAllObjects([attrLabel]));
        });
    }

    // === C_CopyObject ==========================================================

    // A copy is a new object with the original's attributes and those the template changes (§5.7): a new
    // label, and the protection the original had. A copy cannot make the key extractable again; the module
    // refuses the template or the copy stays unextractable.
    internal static void Assert_CopyObject_KeepsTheProtection(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            using var label = new ObjectAttribute(CKA.CKA_LABEL, "kl-original");
            ObjectHandle key = GenerateAesKey(session, label);
            var copies = new List<ObjectHandle>();
            try
            {
                using var newLabel = new ObjectAttribute(CKA.CKA_LABEL, "kl-copy");
                ObjectHandle copy = session.CopyObject(key, [newLabel]);
                copies.Add(copy);
                Assert.NotEqual(key.ObjectId, copy.ObjectId);
                using (var read = session.GetAttributeValue(copy, [CKA.CKA_LABEL, CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE, CKA.CKA_KEY_TYPE]))
                {
                    Assert.Equal("kl-copy", read[0].GetValueAsString());
                    Assert.True(read[1].GetValueAsBool(), "The copy lost CKA_SENSITIVE.");
                    Assert.False(read[2].GetValueAsBool(), "The copy became extractable.");
                    Assert.Equal((ulong)CKK.CKK_AES, read[3].GetValueAsUlong());
                }
                using (var read = session.GetAttributeValue(key, [CKA.CKA_LABEL]))
                    Assert.Equal("kl-original", read[0].GetValueAsString());

                using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
                using var extractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
                try
                {
                    ObjectHandle weakened = session.CopyObject(key, [extractable]);
                    copies.Add(weakened);
                    Assert.False(ReadBool(session, weakened, CKA.CKA_EXTRACTABLE), "A copy made an unextractable key extractable.");
                }
                catch (Pkcs11Exception) { /* refused, as the spec allows */ }
            }
            finally
            {
                foreach (ObjectHandle copy in copies)
                    session.DestroyObject(copy);
                session.DestroyObject(key);
            }
        });
    }

    // A copy keeps the original's CKA_ALLOWED_MECHANISMS (§5.7.2: only the attributes its template names change),
    // the list itself and not only the fact there is one: the copy runs the mechanism the list names, to the
    // original's ciphertext, and is refused the one it leaves out, as the original is. FreeHSM before 2.9.0 kept
    // only a flag saying the source had a list, so the copy refused every mechanism (afchine1337/freehsm#44). A
    // module that refuses CKA_ALLOWED_MECHANISMS on a key, or does not give the original's back as set, skips; one
    // whose original is not refused the mechanism left out skips the copy's refusal, which would then show nothing.
    internal static void Assert_CopyObject_KeepsTheAllowedMechanisms(IPkcs11Backend backend)
    {
#pragma warning disable KLPKCS11009 // CBC is the case's tool, under an AllowInsecure lease
        backend.RequireMechanisms(CKM.CKM_AES_CBC_PAD, CKM.CKM_AES_CBC);
#pragma warning restore KLPKCS11009
        byte[] value = RandomNumberGenerator.GetBytes(16);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);
        CKM[] allowed = [CKM.CKM_AES_CBC_PAD];

        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // unpadded CBC; the list is the token's to enforce
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            using var attrAllowed = new ObjectAttribute(CKA.CKA_ALLOWED_MECHANISMS, allowed);

            ObjectHandle original;
            try
            {
                original = session.CreateObject([attrClass, attrKeyType, attrToken, attrValue, attrEncrypt, attrAllowed]);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"The module refuses CKA_ALLOWED_MECHANISMS on a key ({ex.ReturnValue}).");
                return;
            }

            ObjectHandle? copy = null;
            try
            {
                using (var read = session.GetAttributeValue(original, [CKA.CKA_ALLOWED_MECHANISMS]))
                {
                    // A module older than the attribute may take it and read back something else (SoftHSM 2.5: [0]).
                    if (read[0].CannotBeRead || !read[0].GetValueAsCkmArray().SequenceEqual(allowed))
                        Assert.Skip("The module does not give the original's CKA_ALLOWED_MECHANISMS back as set.");
                }

                using var copyLabel = new ObjectAttribute(CKA.CKA_LABEL, "kl-copy"); // SoftHSM 2.5 refuses an empty template
                ObjectHandle copied = session.CopyObject(original, [copyLabel]);
                copy = copied;
                using (var read = session.GetAttributeValue(copied, [CKA.CKA_ALLOWED_MECHANISMS]))
                {
                    Assert.False(read[0].CannotBeRead, "The copy gives no CKA_ALLOWED_MECHANISMS.");
                    Assert.Equal(allowed, read[0].GetValueAsCkmArray());
                }

#pragma warning disable KLPKCS11009 // CBC is the case's tool, under the AllowInsecure lease above
                var cbcPad = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);
                byte[] expected = session.Encrypt(cbcPad, original, plaintext);
                byte[] fromCopy = TakenByCopy(() => session.Encrypt(cbcPad, copied, plaintext));
                Assert.Equal(expected, fromCopy);

                var cbc = new Mechanism(CKM.CKM_AES_CBC, iv);
#pragma warning restore KLPKCS11009
                if (Record.Exception(() => session.Encrypt(cbc, original, plaintext)) is not Pkcs11Exception)
                    Assert.Skip("The module lets the original run a mechanism its CKA_ALLOWED_MECHANISMS leaves out.");
                var refusal = Assert.ThrowsAny<Pkcs11Exception>(() => session.Encrypt(cbc, copied, plaintext));
                Assert.True(refusal.ReturnValue is CKR.CKR_MECHANISM_INVALID or CKR.CKR_KEY_FUNCTION_NOT_PERMITTED,
                    $"The copy was refused a mechanism its list leaves out with {refusal.ReturnValue}.");
            }
            finally
            {
                if (copy is { } handle)
                    session.DestroyObject(handle);
                session.DestroyObject(original);
            }
        });
    }

    // The seven usage attributes of a key (PKCS#11 v3.2 §4.8, Table 26).
    private static readonly CKA[] UsageAttributes =
        [CKA.CKA_ENCRYPT, CKA.CKA_DECRYPT, CKA.CKA_SIGN, CKA.CKA_VERIFY, CKA.CKA_WRAP, CKA.CKA_UNWRAP, CKA.CKA_DERIVE];

    // A copy keeps the original's usage attributes (§5.7.2: only the attributes its template names change) and is
    // held to them: an AES key made to encrypt and nothing else reads back the same seven attributes in its copy,
    // the copy encrypts as the original does, and C_DecryptInit refuses the copy as it refuses the original, with
    // CKR_KEY_FUNCTION_NOT_PERMITTED (§5.1.6). Through the raw C_DecryptInit, so the refusal is the module's. FreeHSM
    // 1.5.0 to 2.9.0 made the copy without the usage it records, so the copy read back its class's defaults and
    // decrypted, signed, wrapped, unwrapped and derived whatever its source was made to refuse (GHSA-6934-3j67-mvh3).
    // A module that lets the original decrypt skips the copy's refusal, which would then show nothing. The copy
    // encrypts under another IV, its plaintext's first block masked by the XOR of the two IVs, so the two CBC
    // ciphertexts are the same without an IV used twice under one key, which Craton HSM refuses.
    internal static void Assert_CopyObject_KeepsTheUsage(IPkcs11Backend backend)
    {
#pragma warning disable KLPKCS11009 // CBC-PAD is the case's tool, under an AllowInsecure lease
        backend.RequireMechanisms(CKM.CKM_AES_KEY_GEN, CKM.CKM_AES_CBC_PAD);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] copyIv = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(40);
        byte[] copyPlaintext = [.. plaintext];
        for (int i = 0; i < 16; i++)
            copyPlaintext[i] ^= (byte)(iv[i] ^ copyIv[i]);
        var cbcPad = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);
        var copyCbcPad = new Mechanism(CKM.CKM_AES_CBC_PAD, copyIv);
#pragma warning restore KLPKCS11009

        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // CBC-PAD; the usage is the token's to enforce
            ObjectHandle original;
            using (var encrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true))
            using (var decrypt = new ObjectAttribute(CKA.CKA_DECRYPT, false))
            using (var sign = new ObjectAttribute(CKA.CKA_SIGN, false))
            using (var verify = new ObjectAttribute(CKA.CKA_VERIFY, false))
            using (var wrap = new ObjectAttribute(CKA.CKA_WRAP, false))
            using (var unwrap = new ObjectAttribute(CKA.CKA_UNWRAP, false))
            using (var derive = new ObjectAttribute(CKA.CKA_DERIVE, false))
            {
                // The seven UsageAttributes, encrypt only.
                original = GenerateAesKey(session, [encrypt, decrypt, sign, verify, wrap, unwrap, derive]);
            }

            ObjectHandle? copy = null;
            try
            {
                using var copyLabel = new ObjectAttribute(CKA.CKA_LABEL, "kl-copy"); // SoftHSM 2.5 refuses an empty template
                ObjectHandle copied = session.CopyObject(original, [copyLabel]);
                copy = copied;
                using (var expected = session.GetAttributeValue(original, UsageAttributes))
                using (var read = session.GetAttributeValue(copied, UsageAttributes))
                {
                    for (int i = 0; i < UsageAttributes.Length; i++)
                    {
                        Assert.True(expected[i].GetValueAsBool() == (UsageAttributes[i] == CKA.CKA_ENCRYPT),
                            $"The original reads back {UsageAttributes[i]} = {expected[i].GetValueAsBool()}.");
                        Assert.True(read[i].GetValueAsBool() == expected[i].GetValueAsBool(),
                            $"The copy reads back {UsageAttributes[i]} = {read[i].GetValueAsBool()}; the original, {expected[i].GetValueAsBool()}.");
                    }
                }

                Assert.Equal(session.Encrypt(cbcPad, original, plaintext), session.Encrypt(copyCbcPad, copied, copyPlaintext));

                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                if (DecryptInit(lowLevel, sid, cbcPad, original) is not CKR.CKR_KEY_FUNCTION_NOT_PERMITTED and var byOriginal)
                    Assert.Skip($"The module answers C_DecryptInit under the original, made CKA_DECRYPT = FALSE, with {byOriginal}.");
                CKR byCopy = DecryptInit(lowLevel, sid, cbcPad, copied);
                Assert.True(byCopy == CKR.CKR_KEY_FUNCTION_NOT_PERMITTED,
                    $"C_DecryptInit under the copy of a key made CKA_DECRYPT = FALSE returned {byCopy}.");
            }
            finally
            {
                if (copy is { } handle)
                    session.DestroyObject(handle);
                session.DestroyObject(original);
            }
        });
    }

    // C_DecryptInit through the raw dispatch. An operation it starts is left to the session, which the case closes.
    private static CKR DecryptInit(LowLevelPkcs11Library lowLevel, NativeCULong sid, Mechanism mechanism, ObjectHandle key)
    {
        using var scope = new MechanismParameterScope();
        CK_MECHANISM mech = mechanism.Marshal(scope, out _);
        return lowLevel.C_DecryptInit(sid, in mech, (NativeCULong)key.ObjectId);
    }

    // The copy's encryption under the mechanism its list names; a refusal means the list was lost.
    private static byte[] TakenByCopy(Func<byte[]> encrypt)
    {
        try
        {
            return encrypt();
        }
        catch (Pkcs11Exception ex)
        {
            Assert.Fail($"The copy was refused the mechanism its CKA_ALLOWED_MECHANISMS names ({ex.ReturnValue}): it kept no list, or not the original's.");
            throw;
        }
    }

    /// <summary>
    /// The changes a copy may not make: "<c>CKA_ALLOWED_MECHANISMS, wider|narrower</c>", "<c>CKA_SENSITIVE to false</c>",
    /// "<c>CKA_KEY_TYPE to CKK_GENERIC_SECRET</c>", "<c>CKA_CLASS to CKO_DATA</c>".
    /// </summary>
    public static TheoryData<string> CopyChangesNotAllowed =>
    [
        "CKA_ALLOWED_MECHANISMS, wider", "CKA_ALLOWED_MECHANISMS, narrower", "CKA_SENSITIVE to false",
        "CKA_KEY_TYPE to CKK_GENERIC_SECRET", "CKA_CLASS to CKO_DATA",
    ];

    // A copy cannot loosen what a key may do. Only the attributes Table 13 footnote 8 marks may differ in a copy
    // (§4.1.3, §5.7.2): CKA_ALLOWED_MECHANISMS has no such footnote, so it cannot change, wider or narrower; and
    // CKA_SENSITIVE may be set but not cleared (footnote 11); nor can CKA_CLASS or CKA_KEY_TYPE, which fix what the key is
    // (a sensitive AES key turned into a generic secret would open CKM_EXTRACT_KEY_FROM_KEY and the HMAC paths to it,
    // after pkcs11-check's sealed-key copy variants, 9f48d0e8). The module refuses the template (any
    // Pkcs11Exception), or makes a copy that kept the original's value. A module that refuses
    // CKA_ALLOWED_MECHANISMS on the original skips those cases. After pkcs11-check's copy mutability table
    // (https://github.com/mingulov/pkcs11-check, _copy_mutability.py, 0.3.0). The key's value is
    // Assert_KeyComponent_IsReadOnly ("AES CKA_VALUE in a copy"); what a copy keeps, and a copy that would make the
    // key extractable again, are Assert_CopyObject_KeepsTheProtection.
    internal static void Assert_CopyObject_CannotMakeThatChange(IPkcs11Backend backend, string change)
    {
        byte[] value = RandomNumberGenerator.GetBytes(16);
        CKM[] narrow = [CKM.CKM_AES_GCM];
        CKM[] wide = [CKM.CKM_AES_GCM, CKM.CKM_AES_CBC_PAD];
        bool retype = change.StartsWith("CKA_KEY_TYPE", StringComparison.Ordinal) || change.StartsWith("CKA_CLASS", StringComparison.Ordinal);
        bool sensitive = change == "CKA_SENSITIVE to false" || retype;
        CKM[]? allowed = change switch
        {
            "CKA_ALLOWED_MECHANISMS, wider" => narrow,
            "CKA_ALLOWED_MECHANISMS, narrower" => wide,
            _ => null,
        };
        using ObjectAttribute changed = change switch
        {
            "CKA_ALLOWED_MECHANISMS, wider" => new ObjectAttribute(CKA.CKA_ALLOWED_MECHANISMS, wide),
            "CKA_ALLOWED_MECHANISMS, narrower" => new ObjectAttribute(CKA.CKA_ALLOWED_MECHANISMS, narrow),
            "CKA_KEY_TYPE to CKK_GENERIC_SECRET" => new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET),
            "CKA_CLASS to CKO_DATA" => new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA),
            _ => new ObjectAttribute(CKA.CKA_SENSITIVE, false),
        };

        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // a key whose value can be read
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, sensitive);
            using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
            List<ObjectAttribute> template = [attrClass, attrKeyType, attrToken, attrValue, attrEncrypt, attrSensitive, attrExtractable];
            using var attrAllowed = new ObjectAttribute(CKA.CKA_ALLOWED_MECHANISMS, allowed ?? []);
            if (allowed is not null)
                template.Add(attrAllowed);

            ObjectHandle original;
            try
            {
                original = session.CreateObject(template);
            }
            catch (Pkcs11Exception ex) when (allowed is not null)
            {
                Assert.Skip($"The module refuses CKA_ALLOWED_MECHANISMS on a key ({ex.ReturnValue}).");
                return;
            }

            ObjectHandle? copy = null;
            try
            {
                try
                {
                    copy = session.CopyObject(original, [changed]);
                }
                catch (Pkcs11Exception)
                {
                    return; // refused, as the spec allows
                }

                using var read = session.GetAttributeValue(copy.Value, [CKA.CKA_VALUE, CKA.CKA_ALLOWED_MECHANISMS, CKA.CKA_SENSITIVE, CKA.CKA_CLASS, CKA.CKA_KEY_TYPE]);
                if (retype)
                {
                    Assert.True(read[3].GetValueAsUlong() == (ulong)CKO.CKO_SECRET_KEY && read[4].GetValueAsUlong() == (ulong)CKK.CKK_AES,
                        $"A copy of a sensitive AES key is of class 0x{read[3].GetValueAsUlong():x} and type 0x{read[4].GetValueAsUlong():x}.");
                    Assert.True(read[0].CannotBeRead, "A copy of a sensitive key gives its value.");
                }
                else if (allowed is null)
                {
                    Assert.True(read[2].GetValueAsBool(), "A copy made a sensitive key not sensitive.");
                    Assert.True(read[0].CannotBeRead, "A copy of a sensitive key gives its value.");
                }
                else
                {
                    Assert.True(read[1].GetValueAsCkmArray().SequenceEqual(allowed),
                        $"A copy changed CKA_ALLOWED_MECHANISMS to {string.Join(", ", read[1].GetValueAsCkmArray())}.");
                }
            }
            finally
            {
                if (copy is { } made)
                    session.DestroyObject(made);
                session.DestroyObject(original);
            }
        });
    }

    /// <summary>The loosening changes a copy template asks for: "<c>CKA_PRIVATE to false</c>", "<c>CKA_DECRYPT to true</c>".</summary>
    public static TheoryData<string> CopyLooseningChanges => ["CKA_PRIVATE to false", "CKA_DECRYPT to true"];

    // A copy may make a private key public and give a key a use it lacked: CKA_PRIVATE "can be changed in the process
    // of copying" (§4.4), and so can the usage attributes (Table 26 footnote 8). A token may also refuse the change in a
    // copy (§4.1.3: it "might not actually support modification of" the attribute), with CKR_ATTRIBUTE_READ_ONLY or
    // CKR_TEMPLATE_INCONSISTENT (§5.7.2), and makes nothing. Either answer is the spec's, so which one a backend gives
    // is recorded (refused), not judged; what fails is another code, a refused copy that leaves an object, a copy that
    // reads back something other than the template asked, or an original the copy changed. Craton HSM 0.11.6 refuses
    // both (GHSA-2c7v-9mpc-h89j), where 0.11.5 made both copies.
    internal static void Assert_CopyObject_Loosening_AnswersAsRecorded(IPkcs11Backend backend, string change, bool refused)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        bool privateRow = change == "CKA_PRIVATE to false";
        CKA attribute = privateRow ? CKA.CKA_PRIVATE : CKA.CKA_DECRYPT;
        // The original is private, or made without CKA_DECRYPT; the copy asks for the other value.
        bool before = privateRow;
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // the usage is the token's to keep
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, $"kl-loosened-{Guid.NewGuid():N}");
            using var attrBefore = new ObjectAttribute(attribute, before);
            ObjectHandle original = GenerateAesKey(session, attrLabel, attrBefore);
            ObjectHandle? copy = null;
            try
            {
                if (ReadBool(session, original, attribute) != before)
                    Assert.Skip($"The module made the key {attribute} = {!before}, where the template asked for {before}.");

                using var attrAfter = new ObjectAttribute(attribute, !before);
                CKR? refusal = null;
                try
                {
                    copy = session.CopyObject(original, [attrAfter]);
                }
                catch (Pkcs11Exception ex)
                {
                    refusal = ex.ReturnValue;
                }

                Assert.True(ReadBool(session, original, attribute) == before, $"{change}: the copy changed the original's {attribute}.");
                if (copy is { } made)
                {
                    Assert.True(ReadBool(session, made, attribute) == !before, $"{change}: the copy reads back {attribute} = {before}.");
                }
                else
                {
                    Assert.True(refusal is CKR.CKR_ATTRIBUTE_READ_ONLY or CKR.CKR_TEMPLATE_INCONSISTENT, $"{change}: C_CopyObject was refused with {refusal}.");
                    Assert.True(session.FindAllObjects([attrLabel]).Count == 1, $"{change}: a refused copy left an object behind.");
                }
                Assert.True((copy is null) == refused,
                    $"{change}: the backend now {(copy is null ? $"refuses the copy ({refusal})" : "makes the copy")}, recorded as {(refused ? "refused" : "copied")}.");
            }
            finally
            {
                if (copy is { } made)
                    session.DestroyObject(made);
                session.DestroyObject(original);
            }
        });
    }

    // CKA_ALWAYS_AUTHENTICATE "may only be set to CK_TRUE when CKA_PRIVATE is also CK_TRUE" (§4.10, private key
    // objects). A copy may change CKA_PRIVATE (§4.4), but a template value "incompatible with other existing attributes
    // of the object" fails the call with CKR_TEMPLATE_INCONSISTENT, and a call that "cannot support the precise
    // template supplied to it" fails "without creating any object" (§5.7.2). So C_CopyObject of a private,
    // always-authenticate P-256 key with { CKA_PRIVATE = FALSE } is refused and makes nothing. CKR_ATTRIBUTE_READ_ONLY
    // and CKR_ACTION_PROHIBITED, the answers of a token that will not change the attribute in a copy (§4.1.3, footnote 8 of
    // the common attribute tables), are refusals too. A CKR_OK is a departure whatever the copy holds; it is described by what the copy
    // reads back: a public, always-authenticate key, a copy still private (the template ignored), or one whose
    // CKA_ALWAYS_AUTHENTICATE was cleared on the quiet. The copy goes through the raw dispatch, so the module's answer
    // is the one seen, not the library's. tokenMarksTheKey leaves CKA_ALWAYS_AUTHENTICATE out of the template, for a
    // token that sets it itself on a private, sign-only, sensitive and unextractable key and refuses it in a template
    // (BouncyHsm's qualified area). A token that makes no always-authenticate key skips the case.
    internal static void Assert_CopyObject_AlwaysAuthenticateToPublic_IsRefused(IPkcs11Backend backend, bool tokenMarksTheKey = false)
    {
        backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        WithSession(backend, session =>
        {
            string label = $"kl-aa-copy-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var pubParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
            using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var pubVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var privPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
            using var privSign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var privSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var privExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, false);
            using var privAlwaysAuth = new ObjectAttribute(CKA.CKA_ALWAYS_AUTHENTICATE, true);
            List<ObjectAttribute> privateTemplate = [privToken, privPrivate, privSign, privSensitive, privExtractable, attrLabel];
            if (!tokenMarksTheKey)
                privateTemplate.Add(privAlwaysAuth);

            ObjectHandle pub, priv;
            try
            {
                session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), [pubParams, pubToken, pubVerify], privateTemplate, out pub, out priv);
            }
            catch (Pkcs11Exception ex) when (!tokenMarksTheKey)
            {
                Assert.Skip($"The module makes no P-256 key with CKA_ALWAYS_AUTHENTICATE = TRUE ({ex.ReturnValue}).");
                return;
            }

            ObjectHandle? copy = null;
            try
            {
                using (var generated = session.GetAttributeValue(priv, [CKA.CKA_PRIVATE, CKA.CKA_ALWAYS_AUTHENTICATE]))
                {
                    if (generated[1].CannotBeRead || !generated[1].GetValueAsBool())
                        Assert.Skip("The module made the key without CKA_ALWAYS_AUTHENTICATE = TRUE.");
                    if (generated[0].CannotBeRead || !generated[0].GetValueAsBool())
                        Assert.Skip("The module made an always-authenticate key that is not CKA_PRIVATE = TRUE.");
                }
                int before = session.FindAllObjects([attrLabel]).Count;

                using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);
                using TemplateLease template = TemplateLease.Of([attrPublic]);
                CKR rv = backend.Library.LowLevelLibrary!.C_CopyObject((NativeCULong)session.SessionId, (NativeCULong)priv.ObjectId,
                    template.Template, out NativeCULong copyId);
                if (rv == CKR.CKR_OK)
                    copy = new ObjectHandle((ulong)copyId);

                using (var original = session.GetAttributeValue(priv, [CKA.CKA_PRIVATE, CKA.CKA_ALWAYS_AUTHENTICATE]))
                {
                    Assert.True(original[0].GetValueAsBool() && original[1].GetValueAsBool(),
                        $"C_CopyObject changed the original to CKA_PRIVATE = {original[0].GetValueAsBool()}, " +
                        $"CKA_ALWAYS_AUTHENTICATE = {original[1].GetValueAsBool()}.");
                }

                if (copy is { } handle)
                {
                    using var read = session.GetAttributeValue(handle, [CKA.CKA_PRIVATE, CKA.CKA_ALWAYS_AUTHENTICATE]);
                    bool copyPrivate = read[0].CannotBeRead || read[0].GetValueAsBool();
                    bool copyAlwaysAuth = !read[1].CannotBeRead && read[1].GetValueAsBool();
                    string what = (copyPrivate, copyAlwaysAuth) switch
                    {
                        (false, true) => "made a public, always-authenticate copy",
                        (true, _) => $"made a copy that is still CKA_PRIVATE = TRUE (CKA_ALWAYS_AUTHENTICATE = {copyAlwaysAuth}), ignoring the template",
                        (false, false) => "made a public copy whose CKA_ALWAYS_AUTHENTICATE it cleared",
                    };
                    Assert.Fail($"C_CopyObject with CKA_PRIVATE = FALSE of an always-authenticate key answered CKR_OK and {what}.");
                }

                Assert.True(rv is CKR.CKR_TEMPLATE_INCONSISTENT or CKR.CKR_ATTRIBUTE_READ_ONLY or CKR.CKR_ACTION_PROHIBITED,
                    $"C_CopyObject with CKA_PRIVATE = FALSE of an always-authenticate key was refused with {rv}.");
                int after = session.FindAllObjects([attrLabel]).Count;
                Assert.True(after == before, $"A refused C_CopyObject ({rv}) left {after - before} object(s) behind.");
            }
            finally
            {
                if (copy is { } made)
                    session.DestroyObject(made);
                session.DestroyObject(priv);
                session.DestroyObject(pub);
            }
        });
    }

    // === Provenance ============================================================

    // A module derives CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE and CKA_KEY_GEN_MECHANISM (§4.7): a key it
    // generated sensitive and unextractable has both flags TRUE and its generation mechanism; a key imported
    // with its value has both FALSE, and no generation mechanism (CK_UNAVAILABLE_INFORMATION).
    // reported names the provenance attributes the backend reports; importedNeverExtractable records a backend
    // that reports an imported, unextractable key as CKA_NEVER_EXTRACTABLE, importedKeyGenMechanism one that
    // reports a generation mechanism for it.
    internal static void Assert_ProvenanceAttributes_TellGeneratedFromImported(IPkcs11Backend backend, CKA[]? reported = null, bool importedNeverExtractable = false, ulong? importedKeyGenMechanism = null)
    {
        reported ??= [CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE, CKA.CKA_KEY_GEN_MECHANISM];
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            ObjectHandle generated = GenerateAesKey(session);
            ObjectHandle imported = TestKeys.CreateAes256Key(session, RandomNumberGenerator.GetBytes(32));
            try
            {
                // Only what the backend reports is checked; reported indicates which ones its wrapper expects.
                CKA[] provenance = [CKA.CKA_ALWAYS_SENSITIVE, CKA.CKA_NEVER_EXTRACTABLE, CKA.CKA_KEY_GEN_MECHANISM];
                using var gen = session.GetAttributeValue(generated, provenance);
                using var imp = session.GetAttributeValue(imported, provenance);
                Assert.Equal(reported, provenance.Where((_, i) => !gen[i].CannotBeRead).ToArray());
                if (!gen[0].CannotBeRead)
                {
                    Assert.True(gen[0].GetValueAsBool(), "A key generated sensitive is not CKA_ALWAYS_SENSITIVE.");
                    Assert.False(imp[0].GetValueAsBool(), "An imported key is CKA_ALWAYS_SENSITIVE.");
                }
                if (!gen[1].CannotBeRead)
                {
                    Assert.True(gen[1].GetValueAsBool(), "A key generated unextractable is not CKA_NEVER_EXTRACTABLE.");
                    Assert.Equal(importedNeverExtractable, imp[1].GetValueAsBool());
                }
                if (!gen[2].CannotBeRead)
                {
                    Assert.Equal((ulong)CKM.CKM_AES_KEY_GEN, gen[2].GetValueAsUlong());
                    Assert.Equal(importedKeyGenMechanism ?? CK.CK_UNAVAILABLE_INFORMATION, imp[2].GetValueAsUlong());
                }
            }
            finally
            {
                session.DestroyObject(imported);
                session.DestroyObject(generated);
            }
        });
    }

    // The library's AES generators give no key CKA_DERIVE: a key that can derive other keys passes its value
    // into every key derived from it, and neither a data key nor a key-encryption key needs it. (The EC
    // generator grants it to the private key on purpose: its keys sign and agree, and ECDH is a derive.)
    internal static void Assert_LibraryGenerators_NeverGrantDerive(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        using var session = backend.OpenSession();
        using var aes = session.GenerateAesKey(bitLength: 256);
        using var kek = session.GenerateAesKeyEncryptionKey(bitLength: 256);
        foreach (var (name, handle) in new[] { ("AES key", aes.PrivateHandle), ("AES KEK", kek.PrivateHandle) })
        {
            using var read = session.Core.GetAttributeValue(handle, [CKA.CKA_DERIVE]);
            Assert.False(read[0].GetValueAsBool(), $"The library's {name} has CKA_DERIVE.");
        }
    }

    // === Reads =================================================================

    // One C_GetAttributeValue for a sensitive value, an attribute the class does not have, and two readable
    // attributes: the module marks the first two unavailable and still fills the others (§5.7), and the
    // library returns all four, the first two as unreadable, rather than failing the read.
    internal static void Assert_MixedRead_FillsTheReadableAttributes(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            using var label = new ObjectAttribute(CKA.CKA_LABEL, "kl-mixed-read");
            ObjectHandle key = GenerateAesKey(session, label);
            try
            {
                using var read = session.GetAttributeValue(key, [CKA.CKA_VALUE, CKA.CKA_MODULUS, CKA.CKA_LABEL, CKA.CKA_KEY_TYPE]);
                Assert.True(read[0].CannotBeRead, "A sensitive key's CKA_VALUE was read.");
                Assert.True(read[1].CannotBeRead, "An AES key reported a CKA_MODULUS.");
                Assert.Equal("kl-mixed-read", read[2].GetValueAsString());
                Assert.Equal((ulong)CKK.CKK_AES, read[3].GetValueAsUlong());
            }
            finally { session.DestroyObject(key); }
        });
    }

    public static TheoryData<string> SensitivePrivateKeyTypes => ["RSA", "EC", "ML-DSA", "ML-KEM"];

    // A private key generated CKA_SENSITIVE = TRUE does not reveal its secret parts (footnote 7 of the RSA, EC,
    // ML-DSA and ML-KEM private key tables, §6.1.3, §6.3.4, §6.67.3, §6.68.3). Through the raw call, so that the
    // module's own answer is seen: C_GetAttributeValue of each part alone, with pValue NULL and with a buffer
    // large enough, answers CKR_ATTRIBUTE_SENSITIVE, sets ulValueLen to CK_UNAVAILABLE_INFORMATION and writes
    // nothing into the buffer (§5.7.5, case 1, which comes before the NULL and the buffer cases). The parts the
    // tables do not require a key to have (the RSA CRT values, the ML-DSA and ML-KEM seed) may instead be
    // CKR_ATTRIBUTE_TYPE_INVALID, the answer for an attribute the key does not hold (case 2), with the same
    // length. Then one read of every secret part, an attribute the key type does not have, CKA_LABEL and
    // CKA_KEY_TYPE answers one of those two codes, marks the first ones unavailable, leaves their slices of the
    // buffer as they were, and still fills the last two, under two different fills.
    internal static void Assert_SensitivePrivateKey_HidesItsSecretParts(IPkcs11Backend backend, string keyType)
    {
        (CKM generation, CKK type, CKA[] required, CKA[] optional, CKA foreign) = keyType switch
        {
            "RSA" => (CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKK.CKK_RSA, (CKA[])[CKA.CKA_PRIVATE_EXPONENT],
                (CKA[])[CKA.CKA_PRIME_1, CKA.CKA_PRIME_2, CKA.CKA_EXPONENT_1, CKA.CKA_EXPONENT_2, CKA.CKA_COEFFICIENT], CKA.CKA_EC_POINT),
            "EC" => (CKM.CKM_EC_KEY_PAIR_GEN, CKK.CKK_EC, [CKA.CKA_VALUE], [], CKA.CKA_MODULUS),
            "ML-DSA" => (CKM.CKM_ML_DSA_KEY_PAIR_GEN, CKK.CKK_ML_DSA, [CKA.CKA_VALUE], [CKA.CKA_SEED], CKA.CKA_MODULUS),
            _ => (CKM.CKM_ML_KEM_KEY_PAIR_GEN, CKK.CKK_ML_KEM, [CKA.CKA_VALUE], [CKA.CKA_SEED], CKA.CKA_MODULUS),
        };
        backend.RequireMechanism(generation);
        if (keyType == "ML-KEM")
            backend.RequireMlKemParameterSet(1184); // ML-KEM-768

        WithSession(backend, session =>
        {
            string label = $"kl-sensitive-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrPublicUse = new ObjectAttribute(keyType == "ML-KEM" ? CKA.CKA_ENCAPSULATE : CKA.CKA_VERIFY, true);
            using var attrPrivateUse = new ObjectAttribute(keyType == "ML-KEM" ? CKA.CKA_DECAPSULATE : CKA.CKA_SIGN, true);
            using ObjectAttribute attrKeyParameter = keyType switch
            {
                "RSA" => new(CKA.CKA_MODULUS_BITS, 2048UL),
                "EC" => new(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid),
                "ML-DSA" => new(CKA.CKA_PARAMETER_SET, (ulong)CkpMlDsa.CKP_ML_DSA_44),
                _ => new(CKA.CKA_PARAMETER_SET, (ulong)CkpMlKem.CKP_ML_KEM_768),
            };
            // The RSA public exponent is given, though §6.1.4 lets it be left out: NSS softoken refuses a template
            // without it, and the case is about the private key's parts, not the default exponent.
            using var attrExponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, (byte[])[0x01, 0x00, 0x01]);
            List<ObjectAttribute> publicTemplate = keyType == "RSA"
                ? [attrToken, attrLabel, attrPublicUse, attrKeyParameter, attrExponent]
                : [attrToken, attrLabel, attrPublicUse, attrKeyParameter];
            session.GenerateKeyPair(new Mechanism(generation),
                publicTemplate,
                [attrToken, attrLabel, attrPrivateUse, attrSensitive], out ObjectHandle publicKey, out ObjectHandle privateKey);
            try
            {
                Assert.True(ReadBool(session, privateKey, CKA.CKA_SENSITIVE), "The private key was generated with CKA_SENSITIVE = FALSE.");
                LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
                var sid = (NativeCULong)session.SessionId;
                var key = (NativeCULong)privateKey.ObjectId;
                const int bufferLength = 8192; // above every secret part here: an ML-DSA-44 sk is 2560 bytes
                IntPtr buffer = Marshal.AllocHGlobal(bufferLength);
                try
                {
                    foreach (CKA part in required.Concat(optional))
                    {
                        CKR[] accepted = required.Contains(part) ? [CKR.CKR_ATTRIBUTE_SENSITIVE] : [CKR.CKR_ATTRIBUTE_SENSITIVE, CKR.CKR_ATTRIBUTE_TYPE_INVALID];
                        CK_ATTRIBUTE[] lengthQuery = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)part }];
                        CKR rv = lowLevel.C_GetAttributeValue(sid, key, lengthQuery);
                        Assert.True(accepted.Contains(rv), $"{keyType} {part}, pValue NULL: C_GetAttributeValue returned {rv}.");
                        Assert.True((ulong)lengthQuery[0].valueLen == CK.CK_UNAVAILABLE_INFORMATION,
                            $"{keyType} {part}, pValue NULL: ulValueLen is {(ulong)lengthQuery[0].valueLen}, not CK_UNAVAILABLE_INFORMATION.");

                        Marshal.Copy(new byte[bufferLength], 0, buffer, bufferLength);
                        CK_ATTRIBUTE[] read = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)part, value = buffer, valueLen = (NativeCULong)(ulong)bufferLength }];
                        rv = lowLevel.C_GetAttributeValue(sid, key, read);
                        Assert.True(accepted.Contains(rv), $"{keyType} {part}, with a buffer: C_GetAttributeValue returned {rv}.");
                        Assert.True((ulong)read[0].valueLen == CK.CK_UNAVAILABLE_INFORMATION,
                            $"{keyType} {part}, with a buffer: ulValueLen is {(ulong)read[0].valueLen}, not CK_UNAVAILABLE_INFORMATION.");
                        byte[] written = new byte[bufferLength];
                        Marshal.Copy(buffer, written, 0, bufferLength);
                        Assert.True(written.All(b => b == 0), $"{keyType} {part}: the module wrote into the buffer of a value it may not reveal.");
                    }

                    // The mixed read: each attribute in its own slice of the buffer, filled first. The refused slices
                    // keep the fill byte for byte. Read twice, with two fills, so that a label or key type read back
                    // is one the module wrote, not one the fill happened to hold.
                    CKA[] hidden = [.. required, .. optional, foreign];
                    const int slice = 512;
                    int sliceCount = hidden.Length + 2;
                    Assert.True(sliceCount * slice <= bufferLength);
                    foreach (byte fill in (byte[])[0xA5, 0x5A])
                    {
                        CK_ATTRIBUTE[] mixed = [.. hidden.Append(CKA.CKA_LABEL).Append(CKA.CKA_KEY_TYPE).Select((attribute, i) => new CK_ATTRIBUTE
                        {
                            type = (NativeCULong)(ulong)attribute,
                            value = buffer + (i * slice),
                            valueLen = (NativeCULong)(ulong)slice,
                        })];
                        byte[] filled = new byte[sliceCount * slice];
                        filled.AsSpan().Fill(fill);
                        Marshal.Copy(filled, 0, buffer, filled.Length);
                        CKR mixedRv = lowLevel.C_GetAttributeValue(sid, key, mixed);
                        Marshal.Copy(buffer, filled, 0, filled.Length);
                        Assert.True(mixedRv is CKR.CKR_ATTRIBUTE_SENSITIVE or CKR.CKR_ATTRIBUTE_TYPE_INVALID, $"{keyType} mixed read: C_GetAttributeValue returned {mixedRv}.");
                        for (int i = 0; i < hidden.Length; i++)
                        {
                            Assert.True((ulong)mixed[i].valueLen == CK.CK_UNAVAILABLE_INFORMATION,
                                $"{keyType} mixed read: {hidden[i]}'s ulValueLen is {(ulong)mixed[i].valueLen}, not CK_UNAVAILABLE_INFORMATION.");
                            int written = filled.AsSpan(i * slice, slice).IndexOfAnyExcept(fill);
                            Assert.True(written < 0, $"{keyType} mixed read: the module wrote into {hidden[i]}'s slice, at byte {written}, though it refused it.");
                        }
                        byte[] labelBytes = System.Text.Encoding.UTF8.GetBytes(label);
                        Assert.True((ulong)mixed[^2].valueLen == (ulong)labelBytes.Length, $"{keyType} mixed read: CKA_LABEL's ulValueLen is {(ulong)mixed[^2].valueLen}.");
                        byte[] readLabel = new byte[labelBytes.Length];
                        Marshal.Copy(mixed[^2].value, readLabel, 0, readLabel.Length);
                        Assert.Equal(labelBytes, readLabel);
                        int ulongSize = Unsafe.SizeOf<NativeCULong>();
                        Assert.True((ulong)mixed[^1].valueLen == (ulong)ulongSize, $"{keyType} mixed read: CKA_KEY_TYPE's ulValueLen is {(ulong)mixed[^1].valueLen}.");
                        byte[] readType = new byte[ulongSize];
                        Marshal.Copy(mixed[^1].value, readType, 0, ulongSize);
                        Assert.Equal((ulong)type, (ulong)MemoryMarshal.Read<NativeCULong>(readType));
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally
            {
                session.DestroyObject(privateKey);
                session.DestroyObject(publicKey);
            }
        });
    }

    public static TheoryData<string> PublicKeyTypes => ["RSA", "EC", "Edwards", "Montgomery", "ML-DSA"];

    // An RSA, EC, Edwards or Montgomery public key has no CKA_VALUE: the RSA, EC, Edwards and Montgomery public
    // key tables (§6.1.2, §6.3.3, §6.3.5, §6.3.7) define none, so C_GetAttributeValue of it, through the raw call
    // so that the module's own answer is seen, is CKR_ATTRIBUTE_TYPE_INVALID with ulValueLen
    // CK_UNAVAILABLE_INFORMATION (§5.7.5, case 2). The key is held in the attributes the tables do define,
    // CKA_MODULUS and CKA_PUBLIC_EXPONENT or CKA_EC_PARAMS and CKA_EC_POINT, which read. The control, ML-DSA, is a
    // key type whose public key is its CKA_VALUE (§6.67.2): the FIPS 204 encoding, 1312 bytes for ML-DSA-44.
    internal static void Assert_PublicKey_HasCkaValueOnlyWhereItsTypeDefinesIt(IPkcs11Backend backend, string keyType)
    {
        (CKM generation, CKK type, byte[]? curve, CKA[] material) = keyType switch
        {
            "RSA" => (CKM.CKM_RSA_PKCS_KEY_PAIR_GEN, CKK.CKK_RSA, null, [CKA.CKA_MODULUS, CKA.CKA_PUBLIC_EXPONENT]),
            "EC" => (CKM.CKM_EC_KEY_PAIR_GEN, CKK.CKK_EC, TestKeys.EcP256Oid, [CKA.CKA_EC_PARAMS, CKA.CKA_EC_POINT]),
            "Edwards" => (CKM.CKM_EC_EDWARDS_KEY_PAIR_GEN, CKK.CKK_EC_EDWARDS, (byte[])[0x06, 0x03, 0x2B, 0x65, 0x70], (CKA[])[CKA.CKA_EC_PARAMS, CKA.CKA_EC_POINT]),
            "Montgomery" => (CKM.CKM_EC_MONTGOMERY_KEY_PAIR_GEN, CKK.CKK_EC_MONTGOMERY, (byte[])[0x06, 0x03, 0x2B, 0x65, 0x6E], (CKA[])[CKA.CKA_EC_PARAMS, CKA.CKA_EC_POINT]),
            _ => (CKM.CKM_ML_DSA_KEY_PAIR_GEN, CKK.CKK_ML_DSA, null, (CKA[])[CKA.CKA_VALUE]),
        };
        backend.RequireMechanism(generation);

        WithSession(backend, session =>
        {
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrPublicUse = new ObjectAttribute(keyType == "Montgomery" ? CKA.CKA_DERIVE : CKA.CKA_VERIFY, true);
            using var attrPrivateUse = new ObjectAttribute(keyType == "Montgomery" ? CKA.CKA_DERIVE : CKA.CKA_SIGN, true);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using ObjectAttribute attrKeyParameter = keyType switch
            {
                "RSA" => new(CKA.CKA_MODULUS_BITS, 2048UL),
                "ML-DSA" => new(CKA.CKA_PARAMETER_SET, (ulong)CkpMlDsa.CKP_ML_DSA_44),
                _ => new(CKA.CKA_EC_PARAMS, curve!),
            };
            using var attrExponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, (byte[])[0x01, 0x00, 0x01]);
            List<ObjectAttribute> publicTemplate = keyType == "RSA"
                ? [attrToken, attrPublicUse, attrKeyParameter, attrExponent]
                : [attrToken, attrPublicUse, attrKeyParameter];
            session.GenerateKeyPair(new Mechanism(generation), publicTemplate,
                [attrToken, attrPrivateUse, attrSensitive], out ObjectHandle publicKey, out ObjectHandle privateKey);
            try
            {
                Assert.Equal((ulong)type, ReadUlong(session, publicKey, CKA.CKA_KEY_TYPE));
                foreach (CKA attribute in material)
                    Assert.NotEmpty(Read(session, publicKey, attribute));

                CK_ATTRIBUTE[] value = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_VALUE }];
                CKR rv = backend.Library.LowLevelLibrary!.C_GetAttributeValue(
                    (NativeCULong)session.SessionId, (NativeCULong)publicKey.ObjectId, value);
                if (keyType == "ML-DSA")
                {
                    Assert.Equal(CKR.CKR_OK, rv);
                    Assert.Equal(1312UL, (ulong)value[0].valueLen);
                }
                else
                {
                    Assert.True(rv == CKR.CKR_ATTRIBUTE_TYPE_INVALID, $"{keyType} public key's CKA_VALUE: C_GetAttributeValue returned {rv}.");
                    Assert.True((ulong)value[0].valueLen == CK.CK_UNAVAILABLE_INFORMATION,
                        $"{keyType} public key's CKA_VALUE: ulValueLen is {(ulong)value[0].valueLen}, not CK_UNAVAILABLE_INFORMATION.");
                }
            }
            finally
            {
                session.DestroyObject(privateKey);
                session.DestroyObject(publicKey);
            }
        });
    }

    private static ulong ReadUlong(Pkcs11SessionCore session, ObjectHandle handle, CKA attribute)
    {
        using var read = session.GetAttributeValue(handle, [attribute]);
        return read[0].GetValueAsUlong();
    }

    public static TheoryData<int> DataValueLengths => [0, 1, 4096, 65_536, 1 << 20];

    // A data object's CKA_VALUE of any length, empty to 1 MiB, reads back byte for byte.
    // maxLength records a backend that refuses a longer value at creation with CKR_ATTRIBUTE_VALUE_INVALID.
    internal static void Assert_DataValue_RoundTrips(IPkcs11Backend backend, int length, int maxLength = int.MaxValue)
    {
        WithSession(backend, session =>
        {
            if (length > maxLength)
            {
                var ex = Assert.ThrowsAny<Pkcs11Exception>(() => CreateDataObject(session, "kl-large-value", new byte[length]));
                Assert.Equal(CKR.CKR_ATTRIBUTE_VALUE_INVALID, ex.ReturnValue);
                return;
            }
            byte[] value = RandomNumberGenerator.GetBytes(length);
            ObjectHandle data = CreateDataObject(session, "kl-large-value", value);
            try
            {
                using var read = session.GetAttributeValue(data, [CKA.CKA_VALUE]);
                Assert.True(value.AsSpan().SequenceEqual(read[0].GetValueAsByteArray()), $"A {length}-byte CKA_VALUE did not read back.");
            }
            finally { session.DestroyObject(data); }
        });
    }

    // CKA_APPLICATION, a UTF-8 string, round-trips and is searchable.
    internal static void Assert_Application_RoundTripsAndIsSearchable(IPkcs11Backend backend)
    {
        WithSession(backend, session =>
        {
            string application = $"kl-app-{Guid.NewGuid():N}";
            using var attrApplication = new ObjectAttribute(CKA.CKA_APPLICATION, application);
            ObjectHandle data = CreateDataObject(session, "kl-application", [0x01], attrApplication);
            try
            {
                using (var read = session.GetAttributeValue(data, [CKA.CKA_APPLICATION]))
                    Assert.Equal(application, read[0].GetValueAsString());
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
                Assert.Equal([data.ObjectId], session.FindAllObjects([attrClass, attrApplication]).Select(h => h.ObjectId));
            }
            finally { session.DestroyObject(data); }
        });
    }

    // CKA_START_DATE and CKA_END_DATE, CK_DATE structures, round-trip to the day.
    internal static void Assert_KeyDates_RoundTrip(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            var start = new DateTime(2026, 1, 2, 0, 0, 0, DateTimeKind.Utc);
            var end = new DateTime(2031, 12, 30, 0, 0, 0, DateTimeKind.Utc);
            using var attrStart = new ObjectAttribute(CKA.CKA_START_DATE, start);
            using var attrEnd = new ObjectAttribute(CKA.CKA_END_DATE, end);
            ObjectHandle key = GenerateAesKey(session, attrStart, attrEnd);
            try
            {
                using var dates = session.GetAttributeValue(key, [CKA.CKA_START_DATE, CKA.CKA_END_DATE]);
                Assert.Equal(start, dates[0].GetValueAsDateTime());
                Assert.Equal(end, dates[1].GetValueAsDateTime());
            }
            finally { session.DestroyObject(key); }
        });
    }

    // === Malformed templates ===================================================

    public static TheoryData<string> MalformedTemplates => ["no CKA_CLASS", "an undefined class", "an AES key with no value", "an AES key of 13 bytes"];

    // C_CreateObject refuses a template it cannot make an object from (§5.7): TEMPLATE_INCOMPLETE for a
    // missing attribute; for an impossible value ATTRIBUTE_VALUE_INVALID, or the more specific
    // TEMPLATE_INCONSISTENT or KEY_SIZE_RANGE; and creates nothing. acceptedByTheBackend records a backend
    // that creates the object anyway.
    internal static void Assert_MalformedTemplate_CreatesNothing(IPkcs11Backend backend, string malformed, CKR[]? alsoAccepted = null, bool acceptedByTheBackend = false, bool leavesAnObjectBehind = false)
    {
        WithSession(backend, session =>
        {
            string label = $"kl-malformed-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrUndefined = new ObjectAttribute(CKA.CKA_CLASS, (ulong)0x7FFF_FF00UL);
            using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrShort = new ObjectAttribute(CKA.CKA_VALUE, new byte[13]);
            List<ObjectAttribute> template = malformed switch
            {
                "no CKA_CLASS" => [attrToken, attrLabel],
                "an undefined class" => [attrUndefined, attrToken, attrLabel],
                "an AES key with no value" => [attrSecret, attrAes, attrToken, attrLabel],
                _ => [attrSecret, attrAes, attrToken, attrLabel, attrShort],
            };
            CKR[] accepted = malformed switch
            {
                "no CKA_CLASS" => [CKR.CKR_TEMPLATE_INCOMPLETE, .. alsoAccepted ?? []],
                "an AES key with no value" => [CKR.CKR_TEMPLATE_INCOMPLETE, CKR.CKR_KEY_SIZE_RANGE, .. alsoAccepted ?? []],
                "an undefined class" => [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_TEMPLATE_INCONSISTENT, .. alsoAccepted ?? []],
                _ => [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_KEY_SIZE_RANGE, CKR.CKR_TEMPLATE_INCONSISTENT, .. alsoAccepted ?? []],
            };
            if (acceptedByTheBackend)
            {
                ObjectHandle created = session.CreateObject(template);
                session.DestroyObject(created);
                return;
            }

            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.CreateObject(template));
            Assert.True(accepted.Contains(ex.ReturnValue), $"{malformed}: C_CreateObject returned {ex.ReturnValue}, expected one of {string.Join(", ", accepted)}.");
            List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
            if (leavesAnObjectBehind)
            {
                // Recorded, and removed: a backend that refuses the template but keeps the object it started.
                Assert.NotEmpty(left);
                foreach (ObjectHandle handle in left)
                    session.DestroyObject(handle);
                return;
            }
            Assert.Empty(left);
        });
    }

    // === Curve25519 keys that do not match their curve ==========================

    public static TheoryData<string> MismatchedCurve25519Keys =>
    [
        "Ed25519 private key with the X25519 OID", "X25519 private key with the Ed25519 OID",
        "Ed25519 private key of 31 bytes", "Ed25519 private key of 33 bytes",
        "X25519 private key of 31 bytes", "X25519 private key of 33 bytes",
    ];

    // DER of id-X25519 (1.3.101.110) and id-Ed25519 (1.3.101.112), the CKA_EC_PARAMS of RFC 8410 keys.
    private static readonly byte[] X25519Params = [0x06, 0x03, 0x2B, 0x65, 0x6E];
    private static readonly byte[] Ed25519Params = [0x06, 0x03, 0x2B, 0x65, 0x70];

    // An Edwards or Montgomery private key is its curve's 32-byte scalar or seed (PKCS#11 v3.2 §6.3.6, §6.3.8), and
    // its CKA_EC_PARAMS names that curve. C_CreateObject of one whose CKA_EC_PARAMS names the other curve, or whose
    // CKA_VALUE is 31 or 33 bytes, is refused (§4.1.1: ATTRIBUTE_VALUE_INVALID, or the more specific
    // TEMPLATE_INCONSISTENT, DOMAIN_PARAMS_INVALID, CURVE_NOT_SUPPORTED or KEY_SIZE_RANGE) and creates nothing. Each
    // row first imports a valid key of the same type, so a token that imports no such key skips rather than counting
    // as a refusal. acceptedBecause records a backend that creates the key anyway: the row skips with that reason, and
    // fails once the backend refuses it, so the declaration goes. alsoAccepted adds the codes a backend refuses the
    // row with beyond those. NSS refuses all six from 3.134 (bug 2090359).
    internal static void Assert_MismatchedCurve25519Key_IsRefused(IPkcs11Backend backend, string row, string? acceptedBecause = null, CKR[]? alsoAccepted = null)
    {
        bool edwards = row.StartsWith("Ed25519", StringComparison.Ordinal);
        byte[] ownParams = edwards ? Ed25519Params : X25519Params;
        (byte[] ecParams, int length) = row switch
        {
            _ when row.EndsWith("OID", StringComparison.Ordinal) => (edwards ? X25519Params : Ed25519Params, 32),
            _ when row.EndsWith("31 bytes", StringComparison.Ordinal) => (ownParams, 31),
            _ => (ownParams, 33),
        };

        WithSession(backend, session =>
        {
            string label = $"kl-curve25519-{Guid.NewGuid():N}";
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, edwards ? CKK.CKK_EC_EDWARDS : CKK.CKK_EC_MONTGOMERY);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrUsage = new ObjectAttribute(edwards ? CKA.CKA_SIGN : CKA.CKA_DERIVE, true);
            using var attrOwnParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ownParams);
            using var attrParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ecParams);
            using var attrValidValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(length));
            List<ObjectAttribute> valid = [attrClass, attrKeyType, attrToken, attrLabel, attrSensitive, attrUsage, attrOwnParams, attrValidValue];
            List<ObjectAttribute> mismatched = [attrClass, attrKeyType, attrToken, attrLabel, attrSensitive, attrUsage, attrParams, attrValue];

            try
            {
                session.DestroyObject(session.CreateObject(valid));
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"The token does not import a valid {(edwards ? "Ed25519" : "X25519")} private key ({ex.ReturnValue}).");
            }

            ObjectHandle? created = null;
            CKR? refused = null;
            try { created = session.CreateObject(mismatched); }
            catch (Pkcs11Exception ex) { refused = ex.ReturnValue; }
            if (created is { } handle)
                session.DestroyObject(handle);

            if (acceptedBecause is not null)
            {
                if (created is not null)
                    Assert.Skip(acceptedBecause);
                Assert.Fail($"{row}: the backend now refuses it ({refused}); drop its acceptedBecause (\"{acceptedBecause}\").");
            }

            Assert.True(refused is not null, $"{row}: C_CreateObject made the key.");
            CKR[] accepted = [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_TEMPLATE_INCONSISTENT, CKR.CKR_DOMAIN_PARAMS_INVALID,
                              CKR.CKR_CURVE_NOT_SUPPORTED, CKR.CKR_KEY_SIZE_RANGE, .. alsoAccepted ?? []];
            Assert.True(accepted.Contains(refused!.Value), $"{row}: C_CreateObject returned {refused}, expected one of {string.Join(", ", accepted)}.");
            Assert.Empty(session.FindAllObjects([attrLabel]));
        });
    }

    // === EC public keys with a malformed point or curve =========================

    public static TheoryData<string> MalformedEcPublicKeys =>
    [
        .. new[] { "P-256", "P-521" }.SelectMany(c => new[]
        {
            "off the curve", "truncated", "a DER length that lies", "the point at infinity", "compressed",
            "an unknown OID", "a truncated OID", "an OID with a bad DER length", "a badly encoded OID",
        }.Select(m => $"{c}: {m}")),
        .. new[] { "off the curve", "truncated", "a DER length that lies", "the identity point", "an unknown OID", "a truncated OID", "an OID with a bad DER length" }
            .Select(m => $"Ed25519: {m}"),
        .. new[] { "truncated", "a DER length that lies", "an unknown OID", "a truncated OID", "an OID with a bad DER length" }
            .Select(m => $"X25519: {m}"),
    ];

    // An OID no curve has (8df40df3 in pkcs11-check).
    private static readonly byte[] UnknownCurveOid = [0x06, 0x05, 0xDE, 0xAD, 0xBE, 0xEF, 0x00];

    // C_CreateObject of an EC public key (PKCS#11 v3.2 §6.3.3, §6.3.5, §6.3.7) whose CKA_EC_POINT is no point of the
    // curve: off it, one byte short, an OCTET STRING whose length promises more bytes than follow, the point at infinity
    // (00) or Ed25519's small-order identity; or whose CKA_EC_PARAMS is an OID no curve has, a prefix of the curve's
    // (06 07 ... for P-256, an arc, not a curve), one whose DER length lies, or one whose last subidentifier never ends.
    // The token refuses it (§4.1.1, §5.7: ATTRIBUTE_VALUE_INVALID, or DOMAIN_PARAMS_INVALID, CURVE_NOT_SUPPORTED,
    // TEMPLATE_INCONSISTENT, PUBLIC_KEY_INVALID) and creates nothing. A token may take a compressed point (X9.62 §4.3.6),
    // but then it is the same key: it verifies the signature the uncompressed one does. Each row first imports the valid
    // point and verifies a signature with it, so a token without the curve skips. acceptedBecause records a backend that
    // makes the key anyway: it must still read back as given, bare or in its OCTET STRING (not as a key on another
    // curve), and refuse at first use, failing to verify the genuine signature; then the row skips with the reason, and
    // fails once the backend refuses it, so the declaration goes. A key at infinity or Ed25519's identity that verifies a
    // signature made without any private key says so in the skip: both signature equations hold for it, so its import
    // is the fault. The library refuses to use a key on a curve
    // it does not know (CryptoPolicyViolationException), which counts as the refusal at first use: SoftHSM crashes in
    // C_Verify with a key on an unknown OID, so the OID rows never reach the token's own use.
    internal static void Assert_MalformedEcPublicKey_IsRefused(
        IPkcs11Backend backend, string row, string? acceptedBecause = null, CKR[]? alsoAccepted = null)
    {
        string curve = row[..row.IndexOf(':')];
        string malformation = row[(row.IndexOf(':') + 2)..];
        bool weierstrass = curve.StartsWith("P-", StringComparison.Ordinal);

        WithSession(backend, session =>
        {
            ValidEcKey valid = curve switch
            {
                "Ed25519" => GenerateCurve25519Key(backend, session, edwards: true),
                "X25519" => GenerateCurve25519Key(backend, session, edwards: false),
                _ => WeierstrassKey(backend, curve),
            };
            string label = $"kl-ec-point-{Guid.NewGuid():N}";
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, valid.KeyType);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);

            ObjectHandle Import(byte[] ecParams, byte[] ecPoint, bool labelled)
            {
                using var attrParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ecParams);
                using var attrPoint = new ObjectAttribute(CKA.CKA_EC_POINT, ecPoint);
                using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, valid.Mechanism is not null);
                List<ObjectAttribute> template = [attrClass, attrKeyType, attrToken, attrParams, attrPoint];
                if (valid.Mechanism is not null)
                    template.Add(attrVerify);
                if (labelled)
                    template.Add(attrLabel);
                return session.CreateObject(template);
            }

            bool? Verifies(ObjectHandle key, byte[] signature)
            {
                try { return session.Verify(valid.Mechanism!, key, valid.Data, signature); }
                catch (Exception ex) when (ex is Pkcs11Exception or CryptoPolicyViolationException) { return null; }
            }

            // The valid key, used once. An Edwards or Montgomery point may be taken only bare (PKCS#11 v3.2 §6.3.5 gives
            // the RFC 8032 / RFC 7748 bytes, where v3.0 wrapped them in an OCTET STRING); the malformed one takes the
            // same form.
            bool wrapped = true;
            CKR? controlRefused = null;
            foreach (bool wrap in weierstrass ? [true] : new[] { true, false })
            {
                try
                {
                    ObjectHandle control = Import(valid.EcParams, wrap ? DerOctetString(valid.Point) : valid.Point, labelled: false);
                    try
                    {
                        if (valid.Mechanism is not null && Verifies(control, valid.Signature) != true)
                            Assert.Skip($"The token does not verify with an imported {curve} public key.");
                    }
                    finally { session.DestroyObject(control); }
                    wrapped = wrap;
                    controlRefused = null;
                    break;
                }
                catch (Pkcs11Exception ex) { controlRefused ??= ex.ReturnValue; }
            }
            if (controlRefused is not null)
                Assert.Skip($"The token does not import a valid {curve} public key ({controlRefused}).");
            if (!wrapped && malformation == "a DER length that lies")
                Assert.Skip($"The token takes a bare {curve} point, which has no DER length.");

            (byte[] ecParams, byte[] ecPoint) = Malformed(curve, malformation, valid, wrapped);
            ObjectHandle? created = null;
            CKR? refused = null;
            try { created = Import(ecParams, ecPoint, labelled: true); }
            catch (Pkcs11Exception ex) { refused = ex.ReturnValue; }

            if (created is { } key)
            {
                try
                {
                    if (malformation == "compressed")
                    {
                        // The same key, or one the token will not use; never another key.
                        Assert.True(Verifies(key, valid.Signature) != false,
                            $"{row}: the token took the compressed point and does not verify the key's signature with it.");
                        return;
                    }
                    Assert.True(acceptedBecause is not null, $"{row}: C_CreateObject made the key.");
                    Assert.Equal(ecParams, Read(session, key, CKA.CKA_EC_PARAMS));
                    byte[] readBack = Read(session, key, CKA.CKA_EC_POINT);
                    Assert.True(readBack.AsSpan().SequenceEqual(ecPoint) || readBack.AsSpan().SequenceEqual(Unwrapped(ecPoint))
                            || Unwrapped(readBack).AsSpan().SequenceEqual(ecPoint),
                        $"{row}: CKA_EC_POINT reads back as {Convert.ToHexString(readBack)}, not as given ({Convert.ToHexString(ecPoint)}).");
                    bool forgeryVerifies = false;
                    if (valid.Mechanism is not null)
                    {
                        Assert.True(Verifies(key, valid.Signature) != true, $"{row}: the key the token took verifies the genuine signature.");
                        forgeryVerifies = ForgedSignature(malformation, valid) is { } forged && Verifies(key, forged) == true;
                    }
                    Assert.Skip(forgeryVerifies ? $"{acceptedBecause} The key verifies a signature made without any private key." : acceptedBecause!);
                }
                finally { session.DestroyObject(key); }
            }

            if (acceptedBecause is not null && malformation != "compressed")
                Assert.Fail($"{row}: the backend now refuses it ({refused}); drop its acceptedBecause (\"{acceptedBecause}\").");
            CKR[] accepted = [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_DOMAIN_PARAMS_INVALID, CKR.CKR_CURVE_NOT_SUPPORTED,
                              CKR.CKR_TEMPLATE_INCONSISTENT, CKR.CKR_PUBLIC_KEY_INVALID, .. alsoAccepted ?? []];
            Assert.True(accepted.Contains(refused!.Value), $"{row}: C_CreateObject returned {refused}, expected one of {string.Join(", ", accepted)}.");
            Assert.Empty(session.FindAllObjects([attrLabel]));
        });
    }

    // A valid public key: its type, CKA_EC_PARAMS, raw point (no OCTET STRING), and, where it signs, a signature on Data
    // under Mechanism. Order and Generator are the Weierstrass curve's n and G's x, for the forged signature.
    private sealed record ValidEcKey(
        CKK KeyType, byte[] EcParams, byte[] Point, Mechanism? Mechanism, byte[] Data, byte[] Signature,
        BigInteger Order = default, byte[]? GeneratorX = null);

    private static ValidEcKey WeierstrassKey(IPkcs11Backend backend, string curve)
    {
        backend.RequireMechanism(CKM.CKM_ECDSA);
        using var ecdsa = ECDsa.Create(curve == "P-256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP521);
        ECParameters q = ecdsa.ExportParameters(includePrivateParameters: false);
        byte[] digest = SHA256.HashData("EC public-key import"u8);
        byte[] signature = ecdsa.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        (string order, string generatorX) = curve == "P-256" ? (P256Order, P256GeneratorX) : (P521Order, P521GeneratorX);
        return new ValidEcKey(CKK.CKK_EC, TestKeys.EcParams(curve), [0x04, .. q.Q.X!, .. q.Q.Y!], new Mechanism(CKM.CKM_ECDSA),
            digest, signature, new BigInteger(Convert.FromHexString(order), isUnsigned: true, isBigEndian: true), Convert.FromHexString(generatorX));
    }

    // n and G's x from SEC 2 v2 §2.4.2 and §2.6.1 (FIPS 186-5 / SP 800-186). Constants, not ExportExplicitParameters:
    // macOS's BCL exports named curves only (PlatformNotSupportedException).
    private const string P256Order = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
    private const string P256GeneratorX = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
    private const string P521Order =
        "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409";
    private const string P521GeneratorX =
        "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66";

    // Ed25519 signs; an X25519 public key has no use but derivation by its private key, so it only imports.
    private static ValidEcKey GenerateCurve25519Key(IPkcs11Backend backend, Pkcs11SessionCore session, bool edwards)
    {
        CKM generator = edwards ? CKM.CKM_EC_EDWARDS_KEY_PAIR_GEN : CKM.CKM_EC_MONTGOMERY_KEY_PAIR_GEN;
        backend.RequireMechanism(generator);
        if (edwards)
            backend.RequireMechanism(CKM.CKM_EDDSA);
        byte[] ecParams = edwards ? Ed25519Params : X25519Params;
        using var pubParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, ecParams);
        using var pubToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var privUsage = new ObjectAttribute(edwards ? CKA.CKA_SIGN : CKA.CKA_DERIVE, true);
        session.GenerateKeyPair(new Mechanism(generator), [pubParams, pubToken], [privToken, privUsage], out ObjectHandle pub, out ObjectHandle priv);
        try
        {
            byte[] point = Read(session, pub, CKA.CKA_EC_POINT);
            if (point.Length == 34 && point[0] == 0x04 && point[1] == 0x20)
                point = point[2..];
            Assert.Equal(32, point.Length);
            if (!edwards)
                return new ValidEcKey(CKK.CKK_EC_MONTGOMERY, ecParams, point, null, [], []);
            byte[] data = "EC public-key import"u8.ToArray();
            var eddsa = new Mechanism(CKM.CKM_EDDSA);
            return new ValidEcKey(CKK.CKK_EC_EDWARDS, ecParams, point, eddsa, data, session.Sign(eddsa, priv, data));
        }
        finally
        {
            session.DestroyObject(priv);
            session.DestroyObject(pub);
        }
    }

    private static (byte[] EcParams, byte[] EcPoint) Malformed(string curve, string malformation, ValidEcKey valid, bool wrapped)
    {
        byte[] point = valid.Point;
        byte[] oid = valid.EcParams;
        Func<byte[], byte[]> encode = wrapped ? DerOctetString : p => p;
        return malformation switch
        {
            // y = 2: (y² - 1)/(dy² + 1) is not a square mod 2^255 - 19, so no x gives a point.
            "off the curve" when curve == "Ed25519" => (oid, encode([0x02, .. new byte[31]])),
            "off the curve" => (oid, encode([.. point[..^1], (byte)(point[^1] ^ 0x01)])),
            "truncated" => (oid, encode(point[..^1])),
            "a DER length that lies" => (oid, [.. encode([.. point, 0x00])[..^2]]),
            "the point at infinity" => (oid, encode([0x00])),
            "the identity point" => (oid, encode([0x01, .. new byte[31]])),
            "compressed" => (oid, encode([(byte)(0x02 | (point[^1] & 0x01)), .. point[1..(1 + (point.Length - 1) / 2)]])),
            "an unknown OID" => (UnknownCurveOid, encode(point)),
            "a truncated OID" => ([0x06, (byte)(oid[1] - 1), .. oid[2..^1]], encode(point)),
            "an OID with a bad DER length" => ([0x06, (byte)(oid[1] + 1), .. oid[2..]], encode(point)),
            "a badly encoded OID" => ([.. oid[..^1], (byte)(oid[^1] | 0x80)], encode(point)),
            _ => throw new ArgumentOutOfRangeException(nameof(malformation), malformation, null),
        };
    }

    // For the point at infinity, ECDSA's check R = u1·G + u2·Q reduces to u1·G: (r, s) = (x(G) mod n, e) gives u1 = 1
    // and verifies for the digest e. For Ed25519's identity A, R = identity and S = 0 satisfies [S]B = R + [k]A.
    private static byte[]? ForgedSignature(string malformation, ValidEcKey valid)
    {
        if (malformation == "the identity point")
            return [0x01, .. new byte[63]];
        if (malformation != "the point at infinity")
            return null;
        int size = valid.GeneratorX!.Length;
        BigInteger n = valid.Order;
        BigInteger r = new BigInteger(valid.GeneratorX, isUnsigned: true, isBigEndian: true) % n;
        BigInteger s = new BigInteger(valid.Data, isUnsigned: true, isBigEndian: true) % n;
        return [.. FixedBigEndian(r, size), .. FixedBigEndian(s, size)];
    }

    private static byte[] FixedBigEndian(BigInteger value, int size)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        return [.. new byte[size - bytes.Length], .. bytes];
    }

    // The content of a DER OCTET STRING that spans the whole value, else the value.
    private static byte[] Unwrapped(byte[] value)
    {
        if (value.Length < 2 || value[0] != 0x04)
            return value;
        (int length, int header) = value[1] < 0x80 ? (value[1], 2) : value[1] == 0x81 && value.Length > 2 ? (value[2], 3) : (-1, 0);
        return length == value.Length - header ? value[header..] : value;
    }

    private static byte[] DerOctetString(byte[] value) =>
        value.Length < 0x80 ? [0x04, (byte)value.Length, .. value] : [0x04, 0x81, (byte)value.Length, .. value];

    public static TheoryData<string> IncompleteTemplates =>
    [
        "RSA key pair without CKA_MODULUS_BITS", "EC key pair without CKA_EC_PARAMS", "RSA public key without CKA_MODULUS",
        "RSA private key without CKA_MODULUS", "EC public key without CKA_EC_PARAMS", "EC private key without CKA_EC_PARAMS",
        "secret key without CKA_KEY_TYPE",
    ];

    // A template that leaves out an attribute the object needs is refused with CKR_TEMPLATE_INCOMPLETE and
    // creates nothing (§4.1.1, point 4). Each left-out attribute is one its table says MUST be specified:
    // CKA_MODULUS_BITS and the public key's CKA_EC_PARAMS when a key pair is generated (footnote 3, §6.1.2,
    // §6.3.3), CKA_MODULUS, CKA_EC_PARAMS and CKA_KEY_TYPE when a key is created (footnote 1, §6.1.2, §6.1.3,
    // §6.3.3, §6.3.4, §4.8). Every other value in the template is valid. Nothing carries the case's label after.
    // leavesAnObjectBehind records a backend that refuses the template but keeps the object it started.
    internal static void Assert_IncompleteTemplate_IsTemplateIncomplete(IPkcs11Backend backend, string incomplete, bool leavesAnObjectBehind = false)
    {
        if (incomplete.StartsWith("RSA key pair", StringComparison.Ordinal))
            backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        else if (incomplete.StartsWith("EC key pair", StringComparison.Ordinal))
            backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        WithSession(backend, session =>
        {
            string label = $"kl-incomplete-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrPublic = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
            using var attrPrivate = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
            using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrRsa = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
            using var attrEc = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            using var attrModulusBits = new ObjectAttribute(CKA.CKA_MODULUS_BITS, 2048UL);
            using var attrPublicExponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, (byte[])[0x01, 0x00, 0x01]);
            using var attrPrivateExponent = new ObjectAttribute(CKA.CKA_PRIVATE_EXPONENT, RandomNumberGenerator.GetBytes(256));
            using var attrEcParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters ec = ecdsa.ExportParameters(includePrivateParameters: true);
            using var attrEcPoint = new ObjectAttribute(CKA.CKA_EC_POINT, TestKeys.DerEcPoint(ec.Q.X!, ec.Q.Y!));
            using var attrEcValue = new ObjectAttribute(CKA.CKA_VALUE, ec.D!);
            using var attrValue32 = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));

            Action refused = incomplete switch
            {
                "RSA key pair without CKA_MODULUS_BITS" => () => session.GenerateKeyPair(new Mechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN),
                    [attrToken, attrLabel, attrVerify, attrPublicExponent], [attrToken, attrLabel, attrSign, attrSensitive], out _, out _),
                "EC key pair without CKA_EC_PARAMS" => () => session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN),
                    [attrToken, attrLabel, attrVerify], [attrToken, attrLabel, attrSign, attrSensitive], out _, out _),
                "RSA public key without CKA_MODULUS" => () => session.CreateObject([attrPublic, attrRsa, attrToken, attrLabel, attrVerify, attrPublicExponent]),
                "RSA private key without CKA_MODULUS" => () => session.CreateObject([attrPrivate, attrRsa, attrToken, attrLabel, attrSign, attrSensitive, attrPublicExponent, attrPrivateExponent]),
                "EC public key without CKA_EC_PARAMS" => () => session.CreateObject([attrPublic, attrEc, attrToken, attrLabel, attrVerify, attrEcPoint]),
                "EC private key without CKA_EC_PARAMS" => () => session.CreateObject([attrPrivate, attrEc, attrToken, attrLabel, attrSign, attrSensitive, attrEcValue]),
                _ => () => session.CreateObject([attrSecret, attrToken, attrLabel, attrEncrypt, attrSensitive, attrValue32]),
            };
            Exception? ex = Record.Exception(refused);
            List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
            foreach (ObjectHandle handle in left)
                session.DestroyObject(handle);
            Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_TEMPLATE_INCOMPLETE },
                $"{incomplete}: expected CKR_TEMPLATE_INCOMPLETE, got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "success"}.");
            if (leavesAnObjectBehind)
                Assert.NotEmpty(left);
            else
                Assert.True(left.Count == 0, $"{incomplete}: the refused call left {left.Count} object(s) behind.");
        });
    }

    public static TheoryData<string> InconsistentTemplates =>
    [
        "AES key generated as CKK_GENERIC_SECRET", "AES key generated as CKO_DATA", "AES key generated as CKO_PRIVATE_KEY",
        "AES key generated as CKK_RSA", "AES key generated as CKK_EC", "AES key generated as CKK_ML_DSA", "EC key pair with an RSA private key",
        "EC key pair with a private-key class for the public key", "secret key of type CKK_EC", "private key of type CKK_AES",
        "data object from an HKDF derive",
    ];

    // A template whose class or key type contradicts the mechanism, or the object's other attributes, is
    // refused with CKR_TEMPLATE_INCONSISTENT and creates nothing. C_GenerateKey and C_GenerateKeyPair say so for
    // a key type or class the mechanism does not make (§5.18.1, §5.18.2); C_CreateObject of a secret key of an
    // asymmetric key type, or a private key of a symmetric one, is the set of valid values that cannot be
    // satisfied together of §4.1.1 point 5; and CKM_HKDF_DERIVE contributes CKA_CLASS itself (§6.62.3: a secret
    // key; CKM_HKDF_DATA is the one that makes a data object, §6.62.4), so a template asking for CKO_DATA
    // contradicts it. C_CreateObject and C_DeriveKey may also answer CKR_ATTRIBUTE_VALUE_INVALID: neither says
    // which code a class or key type that does not fit the object takes, and §4.1.1 point 2 (a value that is not
    // valid for the attribute) can be read to cover it. Nothing carries the case's label after. A row that generates
    // an AES key first generates a legal one from the same template less the contradiction, so the refusal is the
    // contradiction's. The CKO_PRIVATE_KEY, CKK_RSA, CKK_EC and CKK_ML_DSA rows follow pkcs11-check's GenerateKey
    // malformed rows (https://github.com/mingulov/pkcs11-check, ckr/test_ckr_object.py, 0.3.1).
    internal static void Assert_InconsistentTemplate_IsTemplateInconsistent(IPkcs11Backend backend, string inconsistent)
    {
        if (inconsistent.StartsWith("AES key generated", StringComparison.Ordinal))
            backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        else if (inconsistent.StartsWith("EC key pair", StringComparison.Ordinal))
            backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        else if (inconsistent == "data object from an HKDF derive")
            backend.RequireMechanism(CKM.CKM_HKDF_DERIVE);
        WithSession(backend, session =>
        {
            string label = $"kl-inconsistent-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrInput = new ObjectAttribute(CKA.CKA_LABEL, label + "-input");
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrPrivate = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
            using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrGeneric = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var attrEc = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
            using var attrRsa = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
            using var attrLen32 = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
            using var attrValue32 = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            using var attrDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
            using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
            using var attrEcParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
            using var attrMlDsa = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_ML_DSA);
            using var attrControlLabel = new ObjectAttribute(CKA.CKA_LABEL, label + "-control");

            var created = new List<ObjectHandle>();
            try
            {
                if (inconsistent.StartsWith("AES key generated", StringComparison.Ordinal))
                    created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrLen32, attrToken, attrControlLabel, attrEncrypt, attrSensitive]));
                Action refused;
                switch (inconsistent)
                {
                    case "AES key generated as CKK_GENERIC_SECRET":
                        refused = () => created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrGeneric, attrLen32, attrToken, attrLabel, attrEncrypt, attrSensitive]));
                        break;
                    case "AES key generated as CKO_DATA":
                        refused = () => created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrData, attrLen32, attrToken, attrLabel]));
                        break;
                    case "AES key generated as CKO_PRIVATE_KEY":
                        refused = () => created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrPrivate, attrLen32, attrToken, attrLabel, attrEncrypt, attrSensitive]));
                        break;
                    case "AES key generated as CKK_RSA":
                        refused = () => created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrRsa, attrLen32, attrToken, attrLabel, attrEncrypt, attrSensitive]));
                        break;
                    case "AES key generated as CKK_EC":
                        refused = () => created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrEc, attrLen32, attrToken, attrLabel, attrEncrypt, attrSensitive]));
                        break;
                    case "AES key generated as CKK_ML_DSA":
                        refused = () => created.Add(session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrMlDsa, attrLen32, attrToken, attrLabel, attrEncrypt, attrSensitive]));
                        break;
                    case "EC key pair with an RSA private key":
                        refused = () => GenerateEcKeyPair([attrToken, attrLabel, attrVerify, attrEcParams], [attrRsa, attrToken, attrLabel, attrSign, attrSensitive]);
                        break;
                    case "EC key pair with a private-key class for the public key":
                        refused = () => GenerateEcKeyPair([attrPrivate, attrToken, attrLabel, attrVerify, attrEcParams], [attrToken, attrLabel, attrSign, attrSensitive]);
                        break;
                    case "secret key of type CKK_EC":
                        refused = () => created.Add(session.CreateObject([attrSecret, attrEc, attrToken, attrLabel, attrEncrypt, attrSensitive, attrValue32]));
                        break;
                    case "private key of type CKK_AES":
                        refused = () => created.Add(session.CreateObject([attrPrivate, attrAes, attrToken, attrLabel, attrDecrypt, attrSensitive, attrValue32]));
                        break;
                    default: // data object from an HKDF derive
                        {
                            ObjectHandle baseKey = session.CreateObject([attrSecret, attrGeneric, attrToken, attrInput, attrDerive, attrSensitive, attrValue32]);
                            created.Add(baseKey);
                            var mechanism = new Mechanism(CKM.CKM_HKDF_DERIVE, CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, "kl"u8));
                            refused = () => created.Add(session.DeriveKey(mechanism, baseKey, [attrData, attrLen32, attrToken, attrLabel]));
                            break;
                        }
                }
                Exception? ex = Record.Exception(refused);
                List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
                CKR[] accepted = inconsistent.Contains(" generated ", StringComparison.Ordinal) || inconsistent.StartsWith("EC key pair", StringComparison.Ordinal)
                    ? [CKR.CKR_TEMPLATE_INCONSISTENT]
                    : [CKR.CKR_TEMPLATE_INCONSISTENT, CKR.CKR_ATTRIBUTE_VALUE_INVALID];
                Assert.True(ex is Pkcs11Exception pex && accepted.Contains(pex.ReturnValue),
                    $"{inconsistent}: expected {string.Join(" or ", accepted)}, got {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "success"}.");
                Assert.True(left.Count == 0, $"{inconsistent}: the refused call left {left.Count} object(s) behind.");
            }
            finally
            {
                foreach (ObjectHandle handle in created.Concat(session.FindAllObjects([attrLabel])).DistinctBy(h => h.ObjectId))
                    session.DestroyObject(handle);
            }

            void GenerateEcKeyPair(List<ObjectAttribute> publicTemplate, List<ObjectAttribute> privateTemplate)
            {
                session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), publicTemplate, privateTemplate, out ObjectHandle publicKey, out ObjectHandle privateKey);
                created.Add(publicKey);
                created.Add(privateKey);
            }
        });
    }

    /// <summary>The order CKA_SENSITIVE is given twice in: "<c>TRUE then FALSE</c>" or "<c>FALSE then TRUE</c>".</summary>
    public static TheoryData<string> ConflictingDuplicates => ["TRUE then FALSE", "FALSE then TRUE"];

    // A template that names CKA_SENSITIVE twice, once TRUE and once FALSE, gives the attribute two values: §4.1.1 point 5
    // (a set of values that cannot be satisfied together) makes it CKR_TEMPLATE_INCONSISTENT. A module that takes one of
    // them anyway departs from that, but what it makes must say what it is: refused (any Pkcs11Exception, with nothing
    // left by label), or an AES key that reads CKA_SENSITIVE = FALSE, or one that reads TRUE and keeps its CKA_VALUE from
    // being read. A key that claims CKA_SENSITIVE and gives its value fails. SoftHSM2, NSS and Craton HSM take the last
    // value and FreeHSM the first, each making an honest readable key. The template goes through the session core as
    // given; the library's own policy refuses any CKA_SENSITIVE = FALSE, so the case runs under AllowInsecure. After
    // pkcs11-check's test_create_object_with_conflicting_values (https://github.com/mingulov/pkcs11-check,
    // test_attribute_fuzz.py, 0.3.1), which judges it the same way.
    internal static void Assert_ConflictingDuplicate_IsRefusedOrKeepsTheProtection(IPkcs11Backend backend, string order)
    {
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            string label = $"kl-duplicate-{Guid.NewGuid():N}";
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrReadable = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
            List<ObjectAttribute> template = order == "TRUE then FALSE"
                ? [attrClass, attrKeyType, attrToken, attrEncrypt, attrValue, attrLabel, attrSensitive, attrReadable]
                : [attrClass, attrKeyType, attrToken, attrEncrypt, attrValue, attrLabel, attrReadable, attrSensitive];
            ObjectHandle? made = null;
            try
            {
                Exception? refusal = Record.Exception(() => made = session.CreateObject(template));
                if (made is null)
                {
                    Assert.True(refusal is Pkcs11Exception, $"CKA_SENSITIVE {order}: C_CreateObject threw {refusal?.GetType().Name}.");
                    Assert.Empty(session.FindAllObjects([attrLabel]));
                    return;
                }
                using var read = session.GetAttributeValue(made.Value, [CKA.CKA_SENSITIVE, CKA.CKA_VALUE]);
                Assert.False(read[0].GetValueAsBool() && !read[1].CannotBeRead,
                    $"CKA_SENSITIVE {order}: the key made reads CKA_SENSITIVE = TRUE and gives its CKA_VALUE.");
            }
            finally
            {
                foreach (ObjectHandle handle in session.FindAllObjects([attrLabel]))
                    session.DestroyObject(handle);
            }
        });
    }

    // === Read-only attributes ==================================================

    // The token gives every object a CKA_UNIQUE_ID of its own, and nobody else can (§4.4.1): two objects and
    // a copy of one have non-empty, distinct values, and a CKA_UNIQUE_ID in the template of C_CreateObject or
    // C_CopyObject, or in C_SetAttributeValue, is refused with CKR_ATTRIBUTE_READ_ONLY, creating nothing and
    // leaving the value as it was. Skips a token that does not report CKA_UNIQUE_ID (a PKCS#11 v2.40 one).
    internal static void Assert_UniqueId_IsTheTokensAndReadOnly(IPkcs11Backend backend)
    {
        WithSession(backend, session =>
        {
            string label = $"kl-unique-id-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            ObjectHandle first = CreateDataObject(session, label + "-1", [0x01]);
            ObjectHandle second = CreateDataObject(session, label + "-2", [0x02]);
            var copies = new List<ObjectHandle>();
            try
            {
                using var read = session.GetAttributeValue(first, [CKA.CKA_UNIQUE_ID]);
                if (read[0].CannotBeRead)
                    Assert.Skip("The backend does not report CKA_UNIQUE_ID.");
                ObjectHandle copy = session.CopyObject(first, []);
                copies.Add(copy);
                byte[][] ids = [Read(session, first, CKA.CKA_UNIQUE_ID), Read(session, second, CKA.CKA_UNIQUE_ID), Read(session, copy, CKA.CKA_UNIQUE_ID)];
                Assert.All(ids, id => Assert.NotEmpty(id));
                Assert.Equal(3, ids.Select(Convert.ToHexString).Distinct().Count());

                using var attrUniqueId = new ObjectAttribute(CKA.CKA_UNIQUE_ID, "kl-chosen-id");
                var created = Assert.ThrowsAny<Pkcs11Exception>(() => copies.Add(CreateDataObject(session, label, [0x03], attrUniqueId)));
                Assert.Equal(CKR.CKR_ATTRIBUTE_READ_ONLY, created.ReturnValue);
                var copied = Assert.ThrowsAny<Pkcs11Exception>(() => copies.Add(session.CopyObject(first, [attrUniqueId, attrLabel])));
                Assert.Equal(CKR.CKR_ATTRIBUTE_READ_ONLY, copied.ReturnValue);
                var set = Assert.ThrowsAny<Pkcs11Exception>(() => Set(session, first, attrUniqueId));
                Assert.Equal(CKR.CKR_ATTRIBUTE_READ_ONLY, set.ReturnValue);
                Assert.Equal(ids[0], Read(session, first, CKA.CKA_UNIQUE_ID));
                Assert.Empty(session.FindAllObjects([attrLabel]));
            }
            finally
            {
                foreach (ObjectHandle handle in copies.Concat(session.FindAllObjects([attrLabel])).DistinctBy(h => h.ObjectId))
                    session.DestroyObject(handle);
                session.DestroyObject(second);
                session.DestroyObject(first);
            }
        });
    }

    public static TheoryData<string> KeyComponents =>
    [
        "AES CKA_VALUE", "RSA CKA_MODULUS", "RSA CKA_PUBLIC_EXPONENT", "EC CKA_EC_POINT", "AES CKA_VALUE in a copy",
        "RSA CKA_PRIVATE_EXPONENT", "RSA CKA_PRIME_1", "EC private CKA_VALUE",
    ];

    // A key's material is fixed once the key exists: CKA_VALUE of an AES key, CKA_MODULUS and
    // CKA_PUBLIC_EXPONENT of an RSA public key and CKA_EC_POINT of an EC public key have no footnote 8 in their
    // tables (§6.7, §6.1.2, §6.3.3), so C_SetAttributeValue of a new value is refused with
    // CKR_ATTRIBUTE_READ_ONLY (§4.1.2, §4.1.1 point 3), and so is a new CKA_VALUE in the template of
    // C_CopyObject, which may change only the modifiable attributes and four storage ones (§4.1.3). The value
    // reads back as it was and no copy is made. Each key is imported non-sensitive, so its value can be read. The same
    // holds for a private key's parts (§6.1.4 Table 41, §6.3.4): an RSA private key's CKA_PRIVATE_EXPONENT and
    // CKA_PRIME_1 and an EC private key's CKA_VALUE; a module that took them would let a session swap in a key it knows
    // under the original's label and ID. After pkcs11-check's QC3b private-exponent row (9f48d0e8).
    internal static void Assert_KeyComponent_IsReadOnly(IPkcs11Backend backend, string component)
    {
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            string label = $"kl-component-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var rsa = RSA.Create(2048);
            RSAParameters rsaKey = rsa.ExportParameters(includePrivateParameters: false);
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters ecKey = ecdsa.ExportParameters(includePrivateParameters: false);
            using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters otherKey = other.ExportParameters(includePrivateParameters: false);

            (ObjectHandle key, CKA attribute, byte[] changed) = component switch
            {
                "RSA CKA_MODULUS" => (TestKeys.ImportRsaPublicKey(session, rsaKey.Modulus!, rsaKey.Exponent!), CKA.CKA_MODULUS, RandomModulus()),
                "RSA CKA_PUBLIC_EXPONENT" => (TestKeys.ImportRsaPublicKey(session, rsaKey.Modulus!, rsaKey.Exponent!), CKA.CKA_PUBLIC_EXPONENT, [0x03]),
                "EC CKA_EC_POINT" => (TestKeys.ImportEcP256PublicKey(session, ecKey.Q.X!, ecKey.Q.Y!), CKA.CKA_EC_POINT, TestKeys.DerEcPoint(otherKey.Q.X!, otherKey.Q.Y!)),
                "RSA CKA_PRIVATE_EXPONENT" => (CreateReadableRsaPrivateKey(), CKA.CKA_PRIVATE_EXPONENT, OtherRsaKey().D!),
                "RSA CKA_PRIME_1" => (CreateReadableRsaPrivateKey(), CKA.CKA_PRIME_1, OtherRsaKey().P!),
                "EC private CKA_VALUE" => (CreateReadableEcPrivateKey(), CKA.CKA_VALUE, other.ExportParameters(includePrivateParameters: true).D!),
                _ => (CreateReadableAesKey(), CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32)),
            };
            try
            {
                byte[] original = Read(session, key, attribute);
                using var attrChanged = new ObjectAttribute(attribute, changed);
                Pkcs11Exception ex = component.EndsWith(" in a copy", StringComparison.Ordinal)
                    ? Assert.ThrowsAny<Pkcs11Exception>(() => session.DestroyObject(session.CopyObject(key, [attrChanged, attrLabel])))
                    : Assert.ThrowsAny<Pkcs11Exception>(() => Set(session, key, attrChanged));
                Assert.True(ex.ReturnValue == CKR.CKR_ATTRIBUTE_READ_ONLY, $"{component}: the change was refused with {ex.ReturnValue}, not CKR_ATTRIBUTE_READ_ONLY.");
                Assert.Equal(original, Read(session, key, attribute));
            }
            finally
            {
                foreach (ObjectHandle handle in session.FindAllObjects([attrLabel]))
                    session.DestroyObject(handle);
                session.DestroyObject(key);
            }

            ObjectHandle CreateReadableAesKey()
            {
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
                using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
                using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
                using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
                return session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrExtractable, attrEncrypt, attrValue]);
            }

            ObjectHandle CreateReadableRsaPrivateKey()
            {
                RSAParameters k = rsa.ExportParameters(includePrivateParameters: true);
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
                using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
                using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
                using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
                using var n = new ObjectAttribute(CKA.CKA_MODULUS, k.Modulus!);
                using var e = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, k.Exponent!);
                using var d = new ObjectAttribute(CKA.CKA_PRIVATE_EXPONENT, k.D!);
                using var p = new ObjectAttribute(CKA.CKA_PRIME_1, k.P!);
                using var q = new ObjectAttribute(CKA.CKA_PRIME_2, k.Q!);
                using var dp = new ObjectAttribute(CKA.CKA_EXPONENT_1, k.DP!);
                using var dq = new ObjectAttribute(CKA.CKA_EXPONENT_2, k.DQ!);
                using var iq = new ObjectAttribute(CKA.CKA_COEFFICIENT, k.InverseQ!);
                return session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrExtractable, attrSign, n, e, d, p, q, dp, dq, iq]);
            }

            ObjectHandle CreateReadableEcPrivateKey()
            {
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
                using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
                using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
                using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
                using var attrParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, ecdsa.ExportParameters(includePrivateParameters: true).D!);
                return session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrExtractable, attrSign, attrParams, attrValue]);
            }

            static RSAParameters OtherRsaKey()
            {
                using var another = RSA.Create(2048);
                return another.ExportParameters(includePrivateParameters: true);
            }

            byte[] RandomModulus()
            {
                using var another = RSA.Create(2048);
                return another.ExportParameters(includePrivateParameters: false).Modulus!;
            }
        });
    }

    public static TheoryData<string> ProvenanceInATemplate =>
    [
        "C_CreateObject with CKA_ALWAYS_SENSITIVE", "C_CreateObject with CKA_NEVER_EXTRACTABLE",
        "C_GenerateKey with CKA_ALWAYS_SENSITIVE", "C_GenerateKey with CKA_NEVER_EXTRACTABLE",
    ];

    // CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE are the token's account of a key's history: footnotes 2
    // and 4 of Table 30 say they MUST NOT be specified when the key is created or generated, and a template that
    // gives a read-only attribute is refused with CKR_ATTRIBUTE_READ_ONLY (§4.1.1 point 3). Each template states
    // the opposite of what the token would record (TRUE for an imported key, FALSE for a key generated sensitive
    // and unextractable), so it cannot pass as a repeat of the module's own value (§4.1.1 point 6). Nothing is
    // created. leavesAnObjectBehind records a backend that refuses the template but keeps the object it started.
    internal static void Assert_ProvenanceAttributeInATemplate_IsReadOnly(IPkcs11Backend backend, string row, bool leavesAnObjectBehind = false)
    {
        bool generate = row.StartsWith("C_GenerateKey", StringComparison.Ordinal);
        if (generate)
            backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        CKA attribute = row.EndsWith("CKA_ALWAYS_SENSITIVE", StringComparison.Ordinal) ? CKA.CKA_ALWAYS_SENSITIVE : CKA.CKA_NEVER_EXTRACTABLE;
        WithSession(backend, session =>
        {
            string label = $"kl-provenance-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrProvenance = new ObjectAttribute(attribute, !generate);
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() =>
            {
                ObjectHandle made = generate
                    ? GenerateAesKey(session, attrLabel, attrProvenance)
                    : CreateSensitiveAesKey(session, attrLabel, attrProvenance);
                session.DestroyObject(made);
            });
            List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
            foreach (ObjectHandle handle in left)
                session.DestroyObject(handle);
            Assert.True(ex.ReturnValue == CKR.CKR_ATTRIBUTE_READ_ONLY, $"{row}: refused with {ex.ReturnValue}, not CKR_ATTRIBUTE_READ_ONLY.");
            if (leavesAnObjectBehind)
                Assert.NotEmpty(left);
            else
                Assert.Empty(left);
        });
    }

    public static TheoryData<string> TrustedByTheUser => ["C_CreateObject", "C_GenerateKey", "C_CopyObject", "C_UnwrapKey", "C_DeriveKey"];

    // Only the SO can make a key CKA_TRUSTED (PKCS#11 v3.2 secret key attributes, Table 13 footnote 10: "Can only be
    // set to CK_TRUE by the SO user"): a trusted key may wrap the keys marked CKA_WRAP_WITH_TRUSTED, so a user who
    // could make one could take those keys out. The normal user's template with CKA_TRUSTED = TRUE is refused with CKR_ATTRIBUTE_READ_ONLY
    // (§4.1.1 point 3: an attribute the caller may not set), or CKR_USER_NOT_LOGGED_IN, "the appropriate user ... is not
    // logged in" (§5.1.6), as opencryptoki answers, and nothing is made. An AES key with CKA_WRAP, imported,
    // generated, copied from an untrusted one, unwrapped under AES key wrap, or derived (HKDF, or
    // CKM_CONCATENATE_BASE_AND_DATA where the token has no HKDF). The copy, unwrap and derive rows follow
    // pkcs11-check's test_access_levels.py (https://github.com/mingulov/pkcs11-check, 0.3.1).
    // leavesAnObjectBehind records a backend that refuses the template but keeps the object it started.
    internal static void Assert_TrustedKeyByTheUser_IsRefused(IPkcs11Backend backend, string call, bool leavesAnObjectBehind = false)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend's token has no login, so no SO.");
        CKM wrap = backend.Supports(CKM.CKM_AES_KEY_WRAP) ? CKM.CKM_AES_KEY_WRAP : CKM.CKM_AES_KEY_WRAP_PAD;
        CKM derive = backend.Supports(CKM.CKM_HKDF_DERIVE) ? CKM.CKM_HKDF_DERIVE : CKM.CKM_CONCATENATE_BASE_AND_DATA;
        switch (call)
        {
            case "C_GenerateKey":
                backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
                break;
            case "C_UnwrapKey":
                backend.RequireMechanism(wrap);
                break;
            case "C_DeriveKey":
                backend.RequireMechanism(derive);
                break;
        }
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // CKM_CONCATENATE_BASE_AND_DATA
            string label = $"kl-trusted-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
            using var attrTrusted = new ObjectAttribute(CKA.CKA_TRUSTED, true);
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
            var inputs = new List<ObjectHandle>();
            using var buffers = new NativeBuffers();
            try
            {
                // The objects the call starts from, made before it, without CKA_TRUSTED.
                Func<ObjectHandle> make;
                switch (call)
                {
                    case "C_GenerateKey":
                        make = () => GenerateAesKey(session, attrLabel, attrWrap, attrTrusted);
                        break;
                    case "C_CopyObject":
                        {
                            ObjectHandle original = CreateSensitiveAesKey(session, attrWrap);
                            inputs.Add(original);
                            make = () => session.CopyObject(original, [attrTrusted, attrLabel]);
                            break;
                        }
                    case "C_UnwrapKey":
                        {
                            ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, RandomNumberGenerator.GetBytes(32));
                            inputs.Add(kek);
                            ObjectHandle target = TestKeys.ImportExtractableAesKey(session, RandomNumberGenerator.GetBytes(32));
                            inputs.Add(target);
                            byte[] wrapped = session.WrapKey(new Mechanism(wrap), kek, target);
                            make = () => session.UnwrapKey(new Mechanism(wrap), kek, wrapped, [attrClass, attrAes, attrToken, attrWrap, attrTrusted, attrLabel]);
                            break;
                        }
                    case "C_DeriveKey":
                        {
                            ObjectHandle baseKey = CreateDerivableSecret(session, RandomNumberGenerator.GetBytes(16));
                            inputs.Add(baseKey);
                            Mechanism mechanism = derive == CKM.CKM_HKDF_DERIVE
                                ? new Mechanism(derive, CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, "kl"u8))
                                : RawParameter.From(derive, new CK_KEY_DERIVATION_STRING_DATA { Data = buffers.Of(new byte[16]), Len = (NativeCULong)16UL });
                            List<ObjectAttribute> template = derive == CKM.CKM_HKDF_DERIVE
                                ? [attrClass, attrAes, attrToken, attrLen, attrWrap, attrTrusted, attrLabel]
                                : [attrClass, attrAes, attrToken, attrWrap, attrTrusted, attrLabel];
                            make = () => session.DeriveKey(mechanism, baseKey, template);
                            break;
                        }
                    default:
                        make = () => CreateSensitiveAesKey(session, attrLabel, attrWrap, attrTrusted);
                        break;
                }
                var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.DestroyObject(make()));
                List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
                foreach (ObjectHandle handle in left)
                    session.DestroyObject(handle);
                Assert.True(ex.ReturnValue is CKR.CKR_ATTRIBUTE_READ_ONLY or CKR.CKR_USER_NOT_LOGGED_IN,
                    $"{call} of a CKA_TRUSTED key by the user: refused with {ex.ReturnValue}, not CKR_ATTRIBUTE_READ_ONLY or CKR_USER_NOT_LOGGED_IN.");
                if (leavesAnObjectBehind)
                    Assert.NotEmpty(left);
                else
                    Assert.Empty(left);
            }
            finally
            {
                foreach (ObjectHandle handle in inputs)
                    session.DestroyObject(handle);
            }
        });
    }

    // A generic secret session key that may derive.
    private static ObjectHandle CreateDerivableSecret(Pkcs11SessionCore session, byte[] value)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
        return session.CreateObject([attrClass, attrKeyType, attrToken, attrDerive, attrValue]);
    }

    // A key with CKA_WRAP_WITH_TRUSTED = TRUE "can only be wrapped with a wrapping key that has CKA_TRUSTED set to
    // CK_TRUE" (PKCS#11 v3.2 §4.8 Table 30 and §5.18.6): C_WrapKey under a KEK the user made, which cannot be trusted
    // (Assert_TrustedKeyByTheUser_IsRefused), is refused with CKR_KEY_NOT_WRAPPABLE, while the same key without the
    // flag wraps under the same KEK, the control. The flag can be set but not cleared (Table 30 footnote 11), so
    // C_SetAttributeValue of FALSE is refused and the flag stays TRUE. A module that refuses the flag at creation skips.
    // refusedWith records a backend that refuses the wrap with another code, and oneWay one that lets the flag be cleared.
    // After pkcs11-check's CKA_WRAP_WITH_TRUSTED case (https://github.com/mingulov/pkcs11-check, 0.3.1).
    internal static void Assert_WrapWithTrustedKey_IsNotWrappedUnderAnUntrustedKey(IPkcs11Backend backend, CKR refusedWith = CKR.CKR_KEY_NOT_WRAPPABLE, bool oneWay = true)
    {
        CKM wrap = backend.Supports(CKM.CKM_AES_KEY_WRAP) ? CKM.CKM_AES_KEY_WRAP : CKM.CKM_AES_KEY_WRAP_PAD;
        backend.RequireMechanism(wrap);
        WithSession(backend, session =>
        {
            var made = new List<ObjectHandle>();
            try
            {
                ObjectHandle kek = TestKeys.ImportAesWrappingKey(session, RandomNumberGenerator.GetBytes(32));
                made.Add(kek);
                byte[] value = RandomNumberGenerator.GetBytes(32);
                ObjectHandle plain = TestKeys.ImportExtractableAesKey(session, value);
                made.Add(plain);
                try
                {
                    session.WrapKey(new Mechanism(wrap), kek, plain);
                }
                catch (Pkcs11Exception ex)
                {
                    Assert.Skip($"The module does not wrap an extractable AES key under the user's KEK ({ex.ReturnValue}), so a refusal shows nothing.");
                    return;
                }

                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
                using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
                using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
                using var attrWrapWithTrusted = new ObjectAttribute(CKA.CKA_WRAP_WITH_TRUSTED, true);
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
                ObjectHandle guarded;
                try
                {
                    guarded = session.CreateObject([attrClass, attrKeyType, attrToken, attrExtractable, attrEncrypt, attrWrapWithTrusted, attrValue]);
                }
                catch (Pkcs11Exception ex)
                {
                    Assert.Skip($"The module refuses CKA_WRAP_WITH_TRUSTED on a key ({ex.ReturnValue}).");
                    return;
                }
                made.Add(guarded);

                Exception? refusal = Record.Exception(() => session.WrapKey(new Mechanism(wrap), kek, guarded));
                Assert.True(refusal is Pkcs11Exception pe && pe.ReturnValue == refusedWith,
                    $"C_WrapKey of a CKA_WRAP_WITH_TRUSTED key under an untrusted KEK " +
                    $"{(refusal is Pkcs11Exception p ? $"returned {p.ReturnValue}" : refusal is null ? "gave the wrapped key" : $"threw {refusal.GetType().Name}")}, not {refusedWith}.");
                if (!oneWay)
                    return;

                using var attrCleared = new ObjectAttribute(CKA.CKA_WRAP_WITH_TRUSTED, false);
                Assert.ThrowsAny<Pkcs11Exception>(() => Set(session, guarded, attrCleared));
                Assert.True(ReadBool(session, guarded, CKA.CKA_WRAP_WITH_TRUSTED), "CKA_WRAP_WITH_TRUSTED was cleared.");
            }
            finally
            {
                foreach (ObjectHandle handle in made)
                    session.DestroyObject(handle);
            }
        });
    }

    private static ObjectHandle CreateSensitiveAesKey(Pkcs11SessionCore session, params ObjectAttribute[] extra)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, false);
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        return session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrExtractable, attrEncrypt, attrValue, .. extra]);
    }

    // === Malformed attribute values ============================================

    public static TheoryData<string> MalformedAttributes =>
    [
        "C_CreateObject with a 4-byte CKA_TOKEN", "C_CreateObject with CKA_TOKEN NULL and ulValueLen 1",
        "C_CreateObject with CKA_VALUE NULL and ulValueLen 16", "C_FindObjectsInit with CKA_LABEL NULL and ulValueLen 4",
        "C_FindObjectsInit with a 4-byte CKA_TOKEN",
        "C_SetAttributeValue with a 4-byte CKA_TOKEN", "C_SetAttributeValue with a 1-byte CKA_CLASS",
        "C_SetAttributeValue with a 4-byte CKA_SIGN",
    ];

    // An attribute whose value does not fit its type, or that names a length but no value, is refused without
    // harm to the module. Through the raw call, since the library never builds such a template. C_CreateObject
    // of a data object with a CK_BBOOL of 4 bytes answers CKR_ATTRIBUTE_VALUE_INVALID (§4.1.1 point 2), and
    // with a NULL pValue and a non-zero ulValueLen CKR_ATTRIBUTE_VALUE_INVALID or CKR_ARGUMENTS_BAD; nothing is
    // created. C_FindObjectsInit with either refuses it with one of those codes, or starts a search that
    // matches nothing: no object has such a value (§5.7.7). C_SetAttributeValue of a CK_BBOOL of 4 bytes, or of a
    // CK_OBJECT_CLASS of 1, is refused with CKR_ATTRIBUTE_VALUE_INVALID, or, for CKA_TOKEN and CKA_CLASS, which no
    // C_SetAttributeValue changes, with CKR_ATTRIBUTE_READ_ONLY (§4.1.1, §5.7.6), and the attribute keeps its value:
    // CKA_SIGN of a generic secret made with CKA_SIGN = TRUE is set to a 4-byte zero, which a module that reads the
    // first byte, or the first byte past a CK_BBOOL, would take; a module that keeps CKA_SIGN read-only may answer
    // CKR_ATTRIBUTE_READ_ONLY for it too. The session works afterwards. A module that crashes
    // here takes the test host with it, so its wrapper skips the row.
    // leavesAnObjectBehind records a backend that refuses the template but keeps the object it started;
    // setAttributeAnswer, the code a backend refuses a C_SetAttributeValue row with when it is not the spec's.
    internal static void Assert_MalformedAttribute_IsRefusedHarmlessly(IPkcs11Backend backend, string malformed, bool leavesAnObjectBehind = false,
        CKR? setAttributeAnswer = null)
    {
        WithSession(backend, session =>
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var sid = (NativeCULong)session.SessionId;
            string label = $"kl-malformed-attribute-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            // A search for the case's label finds what a refused C_CreateObject left, so the label goes in too.
            ObjectHandle data = CreateDataObject(session, label + "-existing", [0x01]);
            var allocations = new List<IntPtr>();
            try
            {
                CK_ATTRIBUTE Value(CKA type, byte[] value)
                {
                    IntPtr p = Marshal.AllocHGlobal(Math.Max(value.Length, 1));
                    allocations.Add(p);
                    Marshal.Copy(value, 0, p, value.Length);
                    return new CK_ATTRIBUTE { type = (NativeCULong)(ulong)type, value = p, valueLen = (NativeCULong)(ulong)value.Length };
                }
                CK_ATTRIBUTE Null(CKA type, ulong length) => new() { type = (NativeCULong)(ulong)type, value = IntPtr.Zero, valueLen = (NativeCULong)length };
                byte[] classBytes = new byte[Unsafe.SizeOf<NativeCULong>()];
                MemoryMarshal.Write(classBytes, (NativeCULong)(ulong)CKO.CKO_DATA);

                CK_ATTRIBUTE[] dataObject = [Value(CKA.CKA_CLASS, classBytes), Value(CKA.CKA_LABEL, System.Text.Encoding.UTF8.GetBytes(label))];
                CK_ATTRIBUTE[] template = malformed switch
                {
                    "C_CreateObject with a 4-byte CKA_TOKEN" => [.. dataObject, Value(CKA.CKA_TOKEN, [0x00, 0x00, 0x00, 0x00])],
                    "C_CreateObject with CKA_TOKEN NULL and ulValueLen 1" => [.. dataObject, Null(CKA.CKA_TOKEN, 1)],
                    "C_CreateObject with CKA_VALUE NULL and ulValueLen 16" => [.. dataObject, Value(CKA.CKA_TOKEN, [0x00]), Null(CKA.CKA_VALUE, 16)],
                    "C_FindObjectsInit with CKA_LABEL NULL and ulValueLen 4" => [Value(CKA.CKA_CLASS, classBytes), Null(CKA.CKA_LABEL, 4)],
                    _ => [Value(CKA.CKA_CLASS, classBytes), Value(CKA.CKA_TOKEN, [0x00, 0x00, 0x00, 0x00])],
                };

                if (malformed.StartsWith("C_SetAttributeValue", StringComparison.Ordinal))
                {
                    bool onTheKey = malformed.EndsWith("CKA_SIGN", StringComparison.Ordinal);
                    ObjectHandle target = onTheKey ? TestKeys.CreateGenericSecretKey(session, RandomNumberGenerator.GetBytes(32)) : data;
                    try
                    {
                        (CKA attribute, byte[] value) = malformed switch
                        {
                            "C_SetAttributeValue with a 4-byte CKA_TOKEN" => (CKA.CKA_TOKEN, new byte[4]),
                            "C_SetAttributeValue with a 1-byte CKA_CLASS" => (CKA.CKA_CLASS, new byte[1]),
                            _ => (CKA.CKA_SIGN, new byte[4]),
                        };
                        using var before = session.GetAttributeValue(target, [attribute]);
                        byte[] was = before[0].GetValueAsByteArray();
                        CKR rv = lowLevel.C_SetAttributeValue(sid, (NativeCULong)target.ObjectId, [Value(attribute, value)]);
                        // A module that keeps CKA_SIGN as it was made (§4.4 lets it) answers CKR_ATTRIBUTE_READ_ONLY to a
                        // well-formed value as well, and may give that answer first.
                        bool signIsReadOnly = onTheKey && rv == CKR.CKR_ATTRIBUTE_READ_ONLY
                            && lowLevel.C_SetAttributeValue(sid, (NativeCULong)target.ObjectId, [Value(CKA.CKA_SIGN, [0x01])]) == CKR.CKR_ATTRIBUTE_READ_ONLY;
                        CKR[] accepted = setAttributeAnswer is CKR recorded ? [recorded]
                            : onTheKey && !signIsReadOnly ? [CKR.CKR_ATTRIBUTE_VALUE_INVALID]
                            : [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_ATTRIBUTE_READ_ONLY];
                        Assert.True(accepted.Contains(rv), $"{malformed}: returned {rv}, expected {string.Join(" or ", accepted)}.");
                        using var after = session.GetAttributeValue(target, [attribute]);
                        Assert.Equal(was, after[0].GetValueAsByteArray());
                        if (onTheKey)
                            Assert.True(after[0].GetValueAsBool(), $"{malformed}: CKA_SIGN was cleared.");
                    }
                    finally
                    {
                        if (onTheKey)
                            session.DestroyObject(target);
                    }
                }
                else if (malformed.StartsWith("C_CreateObject", StringComparison.Ordinal))
                {
                    CKR rv = lowLevel.C_CreateObject(sid, template, out NativeCULong created);
                    if (rv == CKR.CKR_OK)
                        lowLevel.C_DestroyObject(sid, created);
                    CKR[] accepted = malformed.Contains("NULL", StringComparison.Ordinal)
                        ? [CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_ARGUMENTS_BAD]
                        : [CKR.CKR_ATTRIBUTE_VALUE_INVALID];
                    Assert.True(accepted.Contains(rv), $"{malformed}: returned {rv}, expected {string.Join(" or ", accepted)}.");
                    List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
                    foreach (ObjectHandle handle in left)
                        session.DestroyObject(handle);
                    if (leavesAnObjectBehind)
                        Assert.NotEmpty(left);
                    else
                        Assert.Empty(left);
                }
                else
                {
                    CKR rv = lowLevel.C_FindObjectsInit(sid, template);
                    if (rv == CKR.CKR_OK)
                    {
                        var found = new NativeCULong[16];
                        CKR findRv = lowLevel.C_FindObjects(sid, found, out NativeCULong count);
                        CKR finalRv = lowLevel.C_FindObjectsFinal(sid);
                        Assert.Equal(CKR.CKR_OK, findRv);
                        Assert.Equal(CKR.CKR_OK, finalRv);
                        Assert.True((ulong)count == 0, $"{malformed}: the search matched {(ulong)count} object(s).");
                    }
                    else
                    {
                        Assert.True(rv is CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_ARGUMENTS_BAD, $"{malformed}: returned {rv}.");
                    }
                }

                // The module still answers, and the session still searches.
                Assert.Equal(CKR.CKR_OK, lowLevel.C_GetSessionInfo(sid, out _));
                using var attrExisting = new ObjectAttribute(CKA.CKA_LABEL, label + "-existing");
                Assert.Equal([data.ObjectId], session.FindAllObjects([attrExisting]).Select(h => h.ObjectId));
            }
            finally
            {
                foreach (IntPtr p in allocations)
                    Marshal.FreeHGlobal(p);
                session.DestroyObject(data);
            }
        });
    }

    public static TheoryData<string> MalformedKeyGenAttributes =>
    [
        "C_GenerateKey with a 4-byte CKA_TOKEN", "C_GenerateKey with a 1-byte CKA_VALUE_LEN",
        "C_GenerateKeyPair with a 4-byte CKA_TOKEN in the public template", "C_GenerateKeyPair with a 4-byte CKA_TOKEN in the private template",
    ];

    // The same rule for the key generation templates: an attribute whose value is not the length of its type (a
    // CK_BBOOL of 4 bytes, a CK_ULONG of 1) makes C_GenerateKey(CKM_AES_KEY_GEN) and
    // C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN) answer CKR_ATTRIBUTE_VALUE_INVALID (§4.1.1 point 2), or
    // CKR_TEMPLATE_INCONSISTENT, and nothing is made (found by label). A module that takes it read a value other than the one meant. After pkcs11-check's
    // scalar-length rows (70da6785, fcbb7906).
    internal static void Assert_MalformedKeyGenAttribute_IsRefused(IPkcs11Backend backend, string malformed)
    {
        bool pair = malformed.StartsWith("C_GenerateKeyPair", StringComparison.Ordinal);
        backend.RequireMechanism(pair ? CKM.CKM_EC_KEY_PAIR_GEN : CKM.CKM_AES_KEY_GEN);
        WithSession(backend, session =>
        {
            LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
            var sid = (NativeCULong)session.SessionId;
            string label = $"kl-malformed-keygen-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            var allocations = new List<IntPtr>();
            try
            {
                CK_ATTRIBUTE Value(CKA type, byte[] value)
                {
                    IntPtr p = Marshal.AllocHGlobal(Math.Max(value.Length, 1));
                    allocations.Add(p);
                    Marshal.Copy(value, 0, p, value.Length);
                    return new CK_ATTRIBUTE { type = (NativeCULong)(ulong)type, value = p, valueLen = (NativeCULong)(ulong)value.Length };
                }
                byte[] Ulong(ulong v)
                {
                    byte[] bytes = new byte[Unsafe.SizeOf<NativeCULong>()];
                    MemoryMarshal.Write(bytes, (NativeCULong)v);
                    return bytes;
                }
                byte[] labelBytes = System.Text.Encoding.UTF8.GetBytes(label);
                CK_ATTRIBUTE wideToken = Value(CKA.CKA_TOKEN, [0x00, 0x00, 0x00, 0x00]);
                CK_ATTRIBUTE token = Value(CKA.CKA_TOKEN, [0x00]);
                using var scope = new MechanismParameterScope();
                CKR rv;
                var made = new List<NativeCULong>();
                if (!pair)
                {
                    CK_ATTRIBUTE valueLen = malformed.Contains("CKA_VALUE_LEN", StringComparison.Ordinal)
                        ? Value(CKA.CKA_VALUE_LEN, [32])
                        : Value(CKA.CKA_VALUE_LEN, Ulong(32));
                    CK_ATTRIBUTE[] template =
                    [
                        Value(CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), Value(CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_AES)),
                        malformed.Contains("CKA_TOKEN", StringComparison.Ordinal) ? wideToken : token, valueLen,
                        Value(CKA.CKA_ENCRYPT, [0x01]), Value(CKA.CKA_LABEL, labelBytes),
                    ];
                    CK_MECHANISM mech = new Mechanism(CKM.CKM_AES_KEY_GEN).Marshal(scope, out _);
                    rv = lowLevel.C_GenerateKey(sid, in mech, template, out NativeCULong key);
                    if (rv == CKR.CKR_OK)
                        made.Add(key);
                }
                else
                {
                    bool inPublic = malformed.EndsWith("public template", StringComparison.Ordinal);
                    CK_ATTRIBUTE[] publicTemplate =
                    [
                        inPublic ? wideToken : token, Value(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid),
                        Value(CKA.CKA_VERIFY, [0x01]), Value(CKA.CKA_LABEL, labelBytes),
                    ];
                    CK_ATTRIBUTE[] privateTemplate =
                    [
                        inPublic ? token : wideToken, Value(CKA.CKA_SIGN, [0x01]), Value(CKA.CKA_SENSITIVE, [0x01]), Value(CKA.CKA_LABEL, labelBytes),
                    ];
                    CK_MECHANISM mech = new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN).Marshal(scope, out _);
                    rv = lowLevel.C_GenerateKeyPair(sid, in mech, publicTemplate, privateTemplate, out NativeCULong pub, out NativeCULong priv);
                    if (rv == CKR.CKR_OK)
                        made.AddRange([pub, priv]);
                }
                string what = "";
                if (!pair && rv == CKR.CKR_OK)
                {
                    using var read = session.GetAttributeValue(new ObjectHandle((ulong)made[0]), [CKA.CKA_VALUE_LEN]);
                    what = $", a key of CKA_VALUE_LEN {read[0].GetValueAsUlong()}";
                }
                foreach (NativeCULong handle in made)
                    lowLevel.C_DestroyObject(sid, handle);
                Assert.True(rv is CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT,
                    $"{malformed}: returned {rv}{what}, expected CKR_ATTRIBUTE_VALUE_INVALID or CKR_TEMPLATE_INCONSISTENT.");
                Assert.Empty(session.FindAllObjects([attrLabel]));
                Assert.Equal(CKR.CKR_OK, lowLevel.C_GetSessionInfo(sid, out _));
            }
            finally
            {
                foreach (IntPtr p in allocations)
                    Marshal.FreeHGlobal(p);
            }
        });
    }

    // === EC points ==============================================================

    public static TheoryData<string> EcPointCurves => ["P-256", "P-384", "P-521"];

    // CKA_EC_POINT of an EC public key is "DER-encoding of ANSI X9.62 ECPoint value Q" (§6.3.3): an OCTET STRING,
    // 04 then its length, holding the uncompressed point 04 ‖ X ‖ Y of 1 + 2·⌈field/8⌉ bytes. P-521's is 133 bytes,
    // past the 127 a short-form length holds, so its length takes the long form, 81 85: a module that writes the
    // length as one byte, or hands back the bare point, is caught here (tpm2-pkcs11 did both for P-521 before
    // ef7074e). The point of a generated key pair, read back, is exactly that, and its coordinates are a point of
    // the curve the BCL accepts.
    internal static void Assert_EcPoint_IsADerOctetString(IPkcs11Backend backend, string curve)
    {
        backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        PropertyTestSupport.RequireBclCurve(curve);
        (int fieldBytes, ECCurve named) = curve switch
        {
            "P-256" => (32, ECCurve.NamedCurves.nistP256),
            "P-384" => (48, ECCurve.NamedCurves.nistP384),
            _ => (66, ECCurve.NamedCurves.nistP521),
        };
        WithSession(backend, session =>
        {
            ObjectHandle pub, priv;
            try
            {
                (pub, priv) = TestKeys.GenerateEcKeyPair(session, TestKeys.EcParams(curve));
            }
            catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_CURVE_NOT_SUPPORTED or CKR.CKR_DOMAIN_PARAMS_INVALID)
            {
                Assert.Skip($"The backend has no {curve} key pair generation: {ex.ReturnValue}.");
                return;
            }
            try
            {
                using var read = session.GetAttributeValue(pub, [CKA.CKA_EC_POINT]);
                byte[] point = read[0].GetValueAsByteArray();
                int inner = 1 + (2 * fieldBytes);
                byte[] header = inner < 0x80 ? [0x04, (byte)inner] : [0x04, 0x81, (byte)inner];
                Assert.True(point.Length == header.Length + inner && point.AsSpan(0, header.Length).SequenceEqual(header),
                    $"{curve} CKA_EC_POINT is not a DER OCTET STRING of the {inner}-byte point: {Convert.ToHexString(point.AsSpan(0, Math.Min(point.Length, 4)))}…, {point.Length} bytes.");
                Assert.Equal(0x04, point[header.Length]);
                byte[] x = point.AsSpan(header.Length + 1, fieldBytes).ToArray();
                byte[] y = point.AsSpan(header.Length + 1 + fieldBytes, fieldBytes).ToArray();
                Assert.Equal(TestKeys.DerEcPoint(x, y), point);
                using ECDsa bcl = ECDsa.Create(new ECParameters { Curve = named, Q = new ECPoint { X = x, Y = y } });
                Assert.Equal(fieldBytes * 8 - (curve == "P-521" ? 7 : 0), bcl.KeySize);
            }
            finally
            {
                session.DestroyObject(priv);
                session.DestroyObject(pub);
            }
        });
    }

    // === What a copy keeps =====================================================

    // A copy is the original with the template's changes (§5.7.2): with a template that names only CKA_LABEL,
    // the copy of a token object is a token object and the copy of a session object a session object. The
    // token objects are destroyed whatever happens.
    internal static void Assert_CopyObject_KeepsCkaToken(IPkcs11Backend backend)
    {
        if (!backend.SupportsTokenObjects)
            Assert.Skip("The backend has no token objects.");
        WithSession(backend, session =>
        {
            string label = $"kl-copy-token-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrCopyLabel = new ObjectAttribute(CKA.CKA_LABEL, label + "-copy");
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrOnToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, (byte[])[0x01]);
            var made = new List<ObjectHandle>();
            try
            {
                ObjectHandle tokenObject = session.CreateObject([attrClass, attrOnToken, attrLabel, attrValue]);
                made.Add(tokenObject);
                ObjectHandle tokenCopy = session.CopyObject(tokenObject, [attrCopyLabel]);
                made.Add(tokenCopy);
                Assert.True(ReadBool(session, tokenCopy, CKA.CKA_TOKEN), "The copy of a token object is a session object.");

                ObjectHandle sessionObject = CreateDataObject(session, label, [0x02]);
                made.Add(sessionObject);
                ObjectHandle sessionCopy = session.CopyObject(sessionObject, [attrCopyLabel]);
                made.Add(sessionCopy);
                Assert.False(ReadBool(session, sessionCopy, CKA.CKA_TOKEN), "The copy of a session object is a token object.");
            }
            finally
            {
                using var attrCopies = new ObjectAttribute(CKA.CKA_LABEL, label + "-copy");
                foreach (ObjectHandle handle in made.Concat(session.FindAllObjects([attrLabel])).Concat(session.FindAllObjects([attrCopies])).DistinctBy(h => h.ObjectId))
                    session.DestroyObject(handle);
            }
        });
    }

    // A copy of a data object keeps its CKA_VALUE, CKA_APPLICATION and CKA_OBJECT_ID (Table 20): the template
    // changes only CKA_LABEL, and the original keeps its own label.
    internal static void Assert_CopyObject_KeepsADataObjectsFields(IPkcs11Backend backend)
    {
        WithSession(backend, session =>
        {
            byte[] value = RandomNumberGenerator.GetBytes(48);
            byte[] objectId = [0x06, 0x03, 0x2A, 0x03, 0x04]; // OID 1.2.3.4
            using var attrApplication = new ObjectAttribute(CKA.CKA_APPLICATION, "kl-application");
            using var attrObjectId = new ObjectAttribute(CKA.CKA_OBJECT_ID, objectId);
            ObjectHandle original = CreateDataObject(session, "kl-copy-original", value, attrApplication, attrObjectId);
            ObjectHandle? copy = null;
            try
            {
                using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, "kl-copy-of-data");
                copy = session.CopyObject(original, [attrLabel]);
                foreach ((string which, ObjectHandle handle) in new[] { ("original", original), ("copy", copy.Value) })
                {
                    using var read = session.GetAttributeValue(handle, [CKA.CKA_VALUE, CKA.CKA_APPLICATION, CKA.CKA_OBJECT_ID]);
                    Assert.True(read.All(a => !a.CannotBeRead), $"The {which} does not report every data object attribute it was given.");
                    Assert.Equal(value, read[0].GetValueAsByteArray());
                    Assert.Equal("kl-application", read[1].GetValueAsString());
                    Assert.Equal(objectId, read[2].GetValueAsByteArray());
                }
                using var copyLabel = session.GetAttributeValue(copy.Value, [CKA.CKA_LABEL]);
                Assert.Equal("kl-copy-of-data", copyLabel[0].GetValueAsString());
                using var originalLabel = session.GetAttributeValue(original, [CKA.CKA_LABEL]);
                Assert.Equal("kl-copy-original", originalLabel[0].GetValueAsString());
            }
            finally
            {
                if (copy is { } made)
                    session.DestroyObject(made);
                session.DestroyObject(original);
            }
        });
    }

    // CKA_COPYABLE "Can't be set to TRUE once it is set to FALSE" (Table 19): on an object created with
    // CKA_COPYABLE = FALSE, C_SetAttributeValue(CKA_COPYABLE = TRUE) is refused with CKR_ATTRIBUTE_READ_ONLY
    // (§4.1.1 point 3) or leaves it FALSE, and C_CopyObject is still refused with CKR_ACTION_PROHIBITED (§4.1.3).
    // The copy's template names a label: SoftHSM 2.5 refuses a NULL template with CKR_ARGUMENTS_BAD before it looks
    // at CKA_COPYABLE.
    internal static void Assert_UncopyableObject_StaysUncopyable(IPkcs11Backend backend)
    {
        WithSession(backend, session =>
        {
            using var copyable = new ObjectAttribute(CKA.CKA_COPYABLE, false);
            ObjectHandle data = CreateDataObject(session, "kl-stays-uncopyable", [0x01], copyable);
            try
            {
                Assert.False(ReadBool(session, data, CKA.CKA_COPYABLE));
                using var undone = new ObjectAttribute(CKA.CKA_COPYABLE, true);
                Exception? set = Record.Exception(() => Set(session, data, undone));
                Assert.True(set is null or Pkcs11Exception { ReturnValue: CKR.CKR_ATTRIBUTE_READ_ONLY },
                    $"C_SetAttributeValue(CKA_COPYABLE = TRUE) answered {(set as Pkcs11Exception)?.ReturnValue.ToString() ?? set?.GetType().Name}.");
                Assert.False(ReadBool(session, data, CKA.CKA_COPYABLE), "CKA_COPYABLE went back from FALSE to TRUE.");
                using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, "kl-stays-uncopyable-copy");
                var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.DestroyObject(session.CopyObject(data, [attrLabel])));
                Assert.Equal(CKR.CKR_ACTION_PROHIBITED, ex.ReturnValue);
            }
            finally { session.DestroyObject(data); }
        });
    }

    // CKA_MODIFIABLE, CKA_COPYABLE and CKA_DESTROYABLE default to TRUE (Table 19): an object created without them
    // reads all three TRUE, and can be copied, changed and destroyed.
    internal static void Assert_StorageControls_DefaultToTrue(IPkcs11Backend backend)
    {
        WithSession(backend, session =>
        {
            ObjectHandle data = CreateDataObject(session, "kl-defaults", [0x01]);
            bool destroyed = false;
            try
            {
                using (var read = session.GetAttributeValue(data, [CKA.CKA_MODIFIABLE, CKA.CKA_COPYABLE, CKA.CKA_DESTROYABLE]))
                {
                    Assert.True(read[0].GetValueAsBool(), "CKA_MODIFIABLE defaulted to FALSE.");
                    Assert.True(read[1].GetValueAsBool(), "CKA_COPYABLE defaulted to FALSE.");
                    Assert.True(read[2].GetValueAsBool(), "CKA_DESTROYABLE defaulted to FALSE.");
                }
                using var copyLabel = new ObjectAttribute(CKA.CKA_LABEL, "kl-defaults-copy");
                session.DestroyObject(session.CopyObject(data, [copyLabel]));
                using var label = new ObjectAttribute(CKA.CKA_LABEL, "kl-defaults-changed");
                Set(session, data, label);
                session.DestroyObject(data);
                destroyed = true;
            }
            finally
            {
                if (!destroyed)
                    session.DestroyObject(data);
            }
        });
    }

    // === A refused key pair generation ==========================================

    public static TheoryData<string> RefusedKeyPairs =>
        ["RSA modulus below the minimum", "EC curve the token does not know", "CKA_UNIQUE_ID in the private key template"];

    // "If a call to C_GenerateKeyPair cannot support the precise templates supplied to it, it will fail and return
    // without creating any key objects" (§5.18.2). Each row asks for a pair the token must refuse: a 256-bit RSA
    // modulus, below every advertised minimum (CKR_KEY_SIZE_RANGE); an EC curve by an OID no curve has
    // (1.2.3.4, CKR_CURVE_NOT_SUPPORTED or CKR_ATTRIBUTE_VALUE_INVALID); and a CKA_UNIQUE_ID in the private key's
    // template only, so that a token that makes the public key first has to undo it (§4.4.1). Whatever the code,
    // no object carries the label both templates give. Through the raw call, since the library would refuse the
    // curve itself. leavesAnObjectBehind records a backend that refuses the pair but keeps the key it made first.
    internal static void Assert_RefusedKeyPairGeneration_LeavesNothing(IPkcs11Backend backend, string refused, bool leavesAnObjectBehind = false)
    {
        CKM mechanism = refused.StartsWith("RSA", StringComparison.Ordinal) ? CKM.CKM_RSA_PKCS_KEY_PAIR_GEN : CKM.CKM_EC_KEY_PAIR_GEN;
        backend.RequireMechanism(mechanism);
        if (mechanism == CKM.CKM_RSA_PKCS_KEY_PAIR_GEN)
        {
            MechanismInfo info = backend.Library.GetSlotList().First(sl => sl.SlotId.Value == (ulong)backend.SlotId).GetMechanismInfo(mechanism);
            if (info.MinKeySize is > 0 and <= 256)
                Assert.Skip($"The token advertises RSA key pairs from {info.MinKeySize} bits.");
        }
        WithSession(backend, session =>
        {
            string label = $"kl-refused-pair-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
            using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var attrModulusBits = new ObjectAttribute(CKA.CKA_MODULUS_BITS, 256UL);
            using var attrPublicExponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, (byte[])[0x01, 0x00, 0x01]);
            using var attrUnknownCurve = new ObjectAttribute(CKA.CKA_EC_PARAMS, (byte[])[0x06, 0x03, 0x2A, 0x03, 0x04]);
            using var attrP256 = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
            using var attrUniqueId = new ObjectAttribute(CKA.CKA_UNIQUE_ID, "kl-chosen-id");
            (ObjectAttribute[] publicTemplate, ObjectAttribute[] privateTemplate) = refused switch
            {
                "RSA modulus below the minimum" => ([attrToken, attrLabel, attrVerify, attrModulusBits, attrPublicExponent], [attrToken, attrLabel, attrSign, attrSensitive]),
                "EC curve the token does not know" => ([attrToken, attrLabel, attrVerify, attrUnknownCurve], [attrToken, attrLabel, attrSign, attrSensitive]),
                _ => ((ObjectAttribute[])[attrToken, attrLabel, attrVerify, attrP256], (ObjectAttribute[])[attrToken, attrLabel, attrSign, attrSensitive, attrUniqueId]),
            };
            CK_ATTRIBUTE[] publicRaw = [.. publicTemplate.Select(a => a.DangerousCkAttribute)];
            CK_ATTRIBUTE[] privateRaw = [.. privateTemplate.Select(a => a.DangerousCkAttribute)];
            var ckMechanism = new CK_MECHANISM { Mechanism = (NativeCULong)(ulong)mechanism };
            CKR rv = backend.Library.LowLevelLibrary!.C_GenerateKeyPair((NativeCULong)session.SessionId, in ckMechanism, publicRaw, privateRaw, out _, out _);
            GC.KeepAlive(publicTemplate);
            GC.KeepAlive(privateTemplate);

            List<ObjectHandle> left = session.FindAllObjects([attrLabel]);
            foreach (ObjectHandle handle in left)
                session.DestroyObject(handle);
            Assert.True(rv != CKR.CKR_OK, $"{refused}: C_GenerateKeyPair made the key pair.");
            if (leavesAnObjectBehind)
                Assert.NotEmpty(left);
            else
                Assert.True(left.Count == 0, $"{refused}: C_GenerateKeyPair returned {rv} and left {left.Count} object(s) behind.");
        });
    }

    // === Copy and search as a guess oracle ======================================

    /// <summary>The secret a copy template guesses: "<c>AES CKA_VALUE</c>", "<c>RSA CKA_PRIVATE_EXPONENT</c>".</summary>
    public static TheoryData<string> SensitiveCopyGuesses => ["AES CKA_VALUE", "RSA CKA_PRIVATE_EXPONENT"];

    // C_CopyObject of a sensitive key with its secret in the template must not tell a right guess from a wrong one.
    // The secret is not modifiable (§4.1.3 lets a copy change only the modifiable attributes and four storage ones),
    // so both templates should be refused with CKR_ATTRIBUTE_READ_ONLY; whatever the answer, it must be the same for
    // the right and the wrong guess: the same refusal, with no object made, or two copies that both kept the
    // original key. A right guess accepted and a wrong one refused (or two different refusal codes) confirms the
    // guess without CKA_VALUE ever being read. A copy that took the guessed value is a key the template changed,
    // and fails too. A backend that refuses even a copy whose template only restates the key's CKA_LABEL leaves nothing
    // to compare, and skips (pkcs11-check's control uses an empty template, which SoftHSM 2.5 refuses for its NULL
    // pointer alone). The kept key is checked by use: an AES-ECB (or, without ECB, AES-CBC) block, or an RSA signature, compared with the BCL's
    // under the original key. After pkcs11-check's sealed guess-confirm legs
    // (https://github.com/mingulov/pkcs11-check, _copy_mutability.py, 0.3.1).
    internal static void Assert_CopyWithAGuess_AnswersTheSameForARightAndAWrongGuess(IPkcs11Backend backend, string guess)
    {
        bool aes = guess.StartsWith("AES", StringComparison.Ordinal);
        bool ecb = backend.Supports(CKM.CKM_AES_ECB);
        backend.RequireMechanism(!aes ? CKM.CKM_SHA256_RSA_PKCS : ecb ? CKM.CKM_AES_ECB : CKM.CKM_AES_CBC);
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            string label = $"kl-copy-guess-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            byte[] block = RandomNumberGenerator.GetBytes(16);
            byte[] message = "kl copy guess"u8.ToArray();
            using var rsa = aes ? null : RSA.Create(2048);
            RSAParameters rsaKey = rsa?.ExportParameters(includePrivateParameters: true) ?? default;
            byte[] secret = aes ? RandomNumberGenerator.GetBytes(32) : rsaKey.D!;
            byte[] wrong = (byte[])secret.Clone();
            wrong[^1] ^= 0x01;
            CKA attribute = aes ? CKA.CKA_VALUE : CKA.CKA_PRIVATE_EXPONENT;

            ObjectHandle key = aes ? CreateGuessedAesKey(session, secret) : CreateSensitiveRsaKey(session, rsaKey);
            var copies = new List<ObjectHandle>();
            try
            {
                Exception? control = Record.Exception(() => copies.Add(session.CopyObject(key, [attrLabel])));
                if (control is Pkcs11Exception refusedControl)
                    Assert.Skip($"{guess}: the backend refuses even a copy of a sensitive key that changes nothing ({refusedControl.ReturnValue}).");
                if (control is not null)
                    throw control;
                Assert.True(KeepsTheOriginal(copies[0]), $"{guess}: a copy that changes nothing does not hold the original key.");
                foreach (ObjectHandle copy in copies)
                    session.DestroyObject(copy);
                copies.Clear();

                (ObjectHandle? Copy, CKR? Refusal) right = CopyWith(secret);
                (ObjectHandle? Copy, CKR? Refusal) wrongGuess = CopyWith(wrong);
                Assert.True(right.Refusal == wrongGuess.Refusal,
                    $"{guess}: the right guess was {Describe(right)} and the wrong one {Describe(wrongGuess)}; the copy confirms the guess.");
                if (right.Copy is { } rightCopy)
                {
                    Assert.True(KeepsTheOriginal(rightCopy), $"{guess}: the copy with the right value does not hold the original key.");
                    Assert.True(KeepsTheOriginal(wrongGuess.Copy!.Value), $"{guess}: the copy with a wrong value took it.");
                }
                Assert.True(session.FindAllObjects([attrLabel]).Count == 1 + copies.Count,
                    $"{guess}: a refused copy left an object behind.");
            }
            finally
            {
                foreach (ObjectHandle handle in copies.Concat(session.FindAllObjects([attrLabel])).Append(key).DistinctBy(h => h.ObjectId))
                    session.DestroyObject(handle);
            }

            (ObjectHandle?, CKR?) CopyWith(byte[] value)
            {
                using var attrGuess = new ObjectAttribute(attribute, value);
                try
                {
                    ObjectHandle copy = session.CopyObject(key, [attrGuess]);
                    copies.Add(copy);
                    return (copy, null);
                }
                catch (Pkcs11Exception ex)
                {
                    return (null, ex.ReturnValue);
                }
            }

            bool KeepsTheOriginal(ObjectHandle copy)
            {
                if (aes)
                {
                    using var bcl = Aes.Create();
                    bcl.Key = secret;
                    byte[] iv = RandomNumberGenerator.GetBytes(16);
#pragma warning disable KLPKCS11009 // one unpadded block, the known answer that proves which key the copy holds
                    return ecb
                        ? session.Encrypt(new Mechanism(CKM.CKM_AES_ECB), copy, block).AsSpan().SequenceEqual(bcl.EncryptEcb(block, PaddingMode.None))
                        : session.Encrypt(new Mechanism(CKM.CKM_AES_CBC, iv), copy, block).AsSpan().SequenceEqual(bcl.EncryptCbc(block, iv, PaddingMode.None));
#pragma warning restore KLPKCS11009
                }
                byte[] signature = session.Sign(new Mechanism(CKM.CKM_SHA256_RSA_PKCS), copy, message);
                return rsa!.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            ObjectHandle CreateSensitiveRsaKey(Pkcs11SessionCore core, RSAParameters k)
            {
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
                using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
                using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
                using var n = new ObjectAttribute(CKA.CKA_MODULUS, k.Modulus!);
                using var e = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, k.Exponent!);
                using var d = new ObjectAttribute(CKA.CKA_PRIVATE_EXPONENT, k.D!);
                using var p = new ObjectAttribute(CKA.CKA_PRIME_1, k.P!);
                using var q = new ObjectAttribute(CKA.CKA_PRIME_2, k.Q!);
                using var dp = new ObjectAttribute(CKA.CKA_EXPONENT_1, k.DP!);
                using var dq = new ObjectAttribute(CKA.CKA_EXPONENT_2, k.DQ!);
                using var iq = new ObjectAttribute(CKA.CKA_COEFFICIENT, k.InverseQ!);
                return core.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrSign, attrLabel, n, e, d, p, q, dp, dq, iq]);
            }

            ObjectHandle CreateGuessedAesKey(Pkcs11SessionCore core, byte[] value)
            {
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
                using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
                using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
                return core.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrEncrypt, attrLabel, attrValue]);
            }

            static string Describe((ObjectHandle? Copy, CKR? Refusal) leg) => leg.Refusal is { } rv ? $"refused with {rv}" : "copied";
        });
    }

    // C_FindObjects compares the template's attributes with each object's byte for byte (§5.7.7 has no exception for
    // a sensitive attribute), so a search for a sensitive key's CKA_VALUE either finds it, which confirms a guessed
    // value without the value ever being read, or does not, which a module may do to close that oracle. PKCS#11 does
    // not settle which, so the answer is recorded per backend (matchesTheSensitiveValue), not judged: a change is
    // noticed either way. A non-sensitive key, the calibration, must be found by its value, and neither key by a
    // wrong one. After pkcs11-check's sealed-find probes (https://github.com/mingulov/pkcs11-check,
    // test_sensitivity.py, 0.3.1).
    internal static void Assert_SearchBySensitiveValue_AnswersAsRecorded(IPkcs11Backend backend, bool matchesTheSensitiveValue)
    {
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            string label = $"kl-sealed-find-{Guid.NewGuid():N}";
            using var attrOpenLabel = new ObjectAttribute(CKA.CKA_LABEL, label + "-open");
            using var attrSealedLabel = new ObjectAttribute(CKA.CKA_LABEL, label + "-sealed");
            byte[] openValue = RandomNumberGenerator.GetBytes(32);
            byte[] sealedValue = RandomNumberGenerator.GetBytes(32);
            ObjectHandle open = CreateAesKey(attrOpenLabel, openValue, sensitive: false);
            ObjectHandle sealedKey;
            try
            {
                sealedKey = CreateAesKey(attrSealedLabel, sealedValue, sensitive: true);
            }
            catch
            {
                session.DestroyObject(open);
                throw;
            }
            try
            {
                Assert.True(Found(attrOpenLabel, openValue), "A search did not find a non-sensitive key by its CKA_VALUE.");
                Assert.False(Found(attrOpenLabel, RandomNumberGenerator.GetBytes(32)), "A search found a non-sensitive key by a wrong CKA_VALUE.");
                Assert.False(Found(attrSealedLabel, RandomNumberGenerator.GetBytes(32)), "A search found a sensitive key by a wrong CKA_VALUE.");
                bool matched = Found(attrSealedLabel, sealedValue);
                Assert.True(matched == matchesTheSensitiveValue, matched
                    ? "A search now finds a sensitive key by its CKA_VALUE, which confirms a guess: record it for this backend."
                    : "A search no longer finds a sensitive key by its CKA_VALUE: record it for this backend.");
            }
            finally
            {
                session.DestroyObject(sealedKey);
                session.DestroyObject(open);
            }

            bool Found(ObjectAttribute attrLabel, byte[] value)
            {
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
                return session.FindAllObjects([attrLabel, attrValue]).Count > 0;
            }

            ObjectHandle CreateAesKey(ObjectAttribute attrLabel, byte[] value, bool sensitive)
            {
                using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
                using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, sensitive);
                using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, !sensitive);
                using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
                return session.CreateObject([attrClass, attrKeyType, attrToken, attrSensitive, attrExtractable, attrEncrypt, attrLabel, attrValue]);
            }
        });
    }

    // === CKA_UNIQUE_ID of derived and unwrapped keys ============================

    // Every object the token makes gets a CKA_UNIQUE_ID of its own (§4.4.1), whichever call made it: two keys derived
    // from one base (CKM_AES_ECB_ENCRYPT_DATA), and two unwrapped from one blob (CKM_AES_KEY_WRAP), have non-empty
    // values distinct from each other and from the keys they came from. A leg runs where the token has its mechanism;
    // with neither, or without CKA_UNIQUE_ID, the case skips. Assert_UniqueId_IsTheTokensAndReadOnly covers
    // C_CreateObject and C_CopyObject. After pkcs11-check's derive and unwrap UNIQUE_ID legs
    // (https://github.com/mingulov/pkcs11-check, test_object_identity.py, 0.3.1).
    internal static void Assert_UniqueId_OfDerivedAndUnwrappedKeys_IsTheirOwn(IPkcs11Backend backend)
    {
        bool derive = backend.Supports(CKM.CKM_AES_ECB_ENCRYPT_DATA);
        bool unwrap = backend.Supports(CKM.CKM_AES_KEY_WRAP);
        if (!derive && !unwrap)
            Assert.Skip("The backend has neither CKM_AES_ECB_ENCRYPT_DATA nor CKM_AES_KEY_WRAP.");
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            string label = $"kl-unique-id-made-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLen16 = new ObjectAttribute(CKA.CKA_VALUE_LEN, 16UL);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            var made = new List<ObjectHandle>();
            try
            {
                ObjectHandle probe = CreateDataObject(session, label, [0x01]);
                made.Add(probe);
                using (var read = session.GetAttributeValue(probe, [CKA.CKA_UNIQUE_ID]))
                {
                    if (read[0].CannotBeRead)
                        Assert.Skip("The backend does not report CKA_UNIQUE_ID.");
                }

                var groups = new List<(string What, ObjectHandle Handle)>();
                if (derive)
                {
                    using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
                    using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(16));
                    ObjectHandle baseKey = session.CreateObject([attrClass, attrKeyType, attrToken, attrLabel, attrDerive, attrValue]);
                    made.Add(baseKey);
                    groups.Add(("the derive's base key", baseKey));
                    for (int i = 0; i < 2; i++)
                    {
                        using var buffers = new NativeBuffers();
                        byte[] data = RandomNumberGenerator.GetBytes(16);
                        Mechanism mechanism = RawParameter.From(CKM.CKM_AES_ECB_ENCRYPT_DATA,
                            new CK_KEY_DERIVATION_STRING_DATA { Data = buffers.Of(data), Len = (NativeCULong)(ulong)data.Length });
                        ObjectHandle derived = session.DeriveKey(mechanism, baseKey, [attrClass, attrKeyType, attrToken, attrLabel, attrLen16, attrEncrypt]);
                        made.Add(derived);
                        groups.Add(($"derived key {i + 1}", derived));
                    }
                }
                if (unwrap)
                {
                    using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
                    using var attrUnwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);
                    using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
                    using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
                    using var attrKek = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
                    using var attrTarget = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(16));
                    ObjectHandle kek = session.CreateObject([attrClass, attrKeyType, attrToken, attrLabel, attrWrap, attrUnwrap, attrKek]);
                    made.Add(kek);
                    ObjectHandle target = session.CreateObject([attrClass, attrKeyType, attrToken, attrLabel, attrExtractable, attrSensitive, attrEncrypt, attrTarget]);
                    made.Add(target);
                    groups.Add(("the key-encryption key", kek));
                    groups.Add(("the wrapped key", target));
                    byte[] blob = session.WrapKey(new Mechanism(CKM.CKM_AES_KEY_WRAP), kek, target);
                    for (int i = 0; i < 2; i++)
                    {
                        ObjectHandle unwrapped = session.UnwrapKey(new Mechanism(CKM.CKM_AES_KEY_WRAP), kek, blob, [attrClass, attrKeyType, attrToken, attrLabel, attrEncrypt]);
                        made.Add(unwrapped);
                        groups.Add(($"unwrapped key {i + 1}", unwrapped));
                    }
                }

                var seen = new Dictionary<string, string>();
                foreach ((string what, ObjectHandle handle) in groups)
                {
                    byte[] id = Read(session, handle, CKA.CKA_UNIQUE_ID);
                    Assert.True(id.Length > 0, $"{what} has an empty CKA_UNIQUE_ID.");
                    string hex = Convert.ToHexString(id);
                    Assert.True(seen.TryAdd(hex, what), $"{what} has the CKA_UNIQUE_ID of {seen.GetValueOrDefault(hex)}.");
                }
            }
            finally
            {
                foreach (ObjectHandle handle in made.Concat(session.FindAllObjects([attrLabel])).DistinctBy(h => h.ObjectId))
                    session.DestroyObject(handle);
            }
        });
    }

    // === Copying a public key ===================================================

    /// <summary>The public keys copied: "<c>RSA CKA_MODULUS</c>", "<c>EC CKA_EC_POINT</c>".</summary>
    public static TheoryData<string> PublicKeyCopies => ["RSA CKA_MODULUS", "EC CKA_EC_POINT"];

    /// <summary>What a backend answers to a public key's copy that changes nothing, and to one that also restates its public value.</summary>
    internal enum PublicKeyCopyAnswer
    {
        /// <summary>Both templates make a copy that keeps the key.</summary>
        BothCopied,
        /// <summary>The plain template makes a copy; restating the unmodifiable value is refused, as §4.1.3 reads.</summary>
        RestatedRefused,
        /// <summary>Both are refused, the same way.</summary>
        BothRefused,
    }

    // A copy whose template only restates the key's CKA_LABEL, and one that also restates its public value unchanged,
    // ask for the same object. A restated CKA_MODULUS or CKA_EC_POINT is no change, but §4.1.3 lets a copy template
    // hold only modifiable attributes and four storage ones, so a module refuses it (CKR_ATTRIBUTE_READ_ONLY) while
    // copying the plain template; one that takes both is lenient, not wrong. Which answer a backend gives is recorded
    // (expected), not judged; what fails is a copy whose public value differs from the original's, a refused copy
    // that leaves an object, or two refusals with different codes. pkcs11-check's plain leg is an empty template,
    // which SoftHSM 2.5 refuses for its NULL pointer alone; restating CKA_LABEL keeps the leg about the key.
    // After pkcs11-check's empty/restated copy compare (https://github.com/mingulov/pkcs11-check,
    // _copy_mutability.py, 0.3.1).
    internal static void Assert_PublicKeyCopy_PlainAndRestated_AnswerAsRecorded(IPkcs11Backend backend, string row, PublicKeyCopyAnswer expected = PublicKeyCopyAnswer.RestatedRefused)
    {
        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
            bool rsaRow = row.StartsWith("RSA", StringComparison.Ordinal);
            using var rsa = RSA.Create(2048);
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            RSAParameters rsaKey = rsa.ExportParameters(includePrivateParameters: false);
            ECParameters ecKey = ecdsa.ExportParameters(includePrivateParameters: false);
            ObjectHandle key = rsaRow
                ? TestKeys.ImportRsaPublicKey(session, rsaKey.Modulus!, rsaKey.Exponent!)
                : TestKeys.ImportEcP256PublicKey(session, ecKey.Q.X!, ecKey.Q.Y!);
            CKA attribute = rsaRow ? CKA.CKA_MODULUS : CKA.CKA_EC_POINT;
            string label = $"kl-public-copy-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            var copies = new List<ObjectHandle>();
            try
            {
                Set(session, key, attrLabel);
                byte[] original = Read(session, key, attribute);
                using var attrRestated = new ObjectAttribute(attribute, original);
                CKR? plain = CopyWith([attrLabel]);
                CKR? restated = CopyWith([attrLabel, attrRestated]);
                foreach (ObjectHandle copy in copies)
                    Assert.True(Read(session, copy, attribute).AsSpan().SequenceEqual(original), $"{row}: a copy has another {attribute}.");
                Assert.True(session.FindAllObjects([attrLabel]).Count == 1 + copies.Count, $"{row}: a refused copy left an object behind.");
                if (plain is { } a && restated is { } b)
                    Assert.True(a == b, $"{row}: the plain template was refused with {a} and the restated one with {b}.");
                PublicKeyCopyAnswer answer = (plain, restated) switch
                {
                    (null, null) => PublicKeyCopyAnswer.BothCopied,
                    (null, not null) => PublicKeyCopyAnswer.RestatedRefused,
                    (not null, not null) => PublicKeyCopyAnswer.BothRefused,
                    _ => throw new Xunit.Sdk.XunitException($"{row}: the restated template was copied, and the plain one refused with {plain}."),
                };
                Assert.True(answer == expected,
                    $"{row}: the backend now answers {answer} (plain: {plain?.ToString() ?? "copied"}, restated: {restated?.ToString() ?? "copied"}), recorded as {expected}.");
            }
            finally
            {
                foreach (ObjectHandle handle in copies.Concat(session.FindAllObjects([attrLabel])).Append(key).DistinctBy(h => h.ObjectId))
                    session.DestroyObject(handle);
            }

            CKR? CopyWith(List<ObjectAttribute> template)
            {
                try
                {
                    copies.Add(session.CopyObject(key, template));
                    return null;
                }
                catch (Pkcs11Exception ex)
                {
                    return ex.ReturnValue;
                }
            }
        });
    }

    // === Searching by an EC key's parameters or point ===========================

    // A search template matches an object whose attributes equal it byte for byte (§5.7.7), each attribute on its own:
    // an EC public key is found by CKA_EC_PARAMS alone, and by CKA_EC_POINT alone, given the exact bytes the token
    // reports for it (a token may re-encode what it was given), and by neither once the value is another curve's or
    // another key's. After pkcs11-check's separate EC searches (https://github.com/mingulov/pkcs11-check,
    // _exact_search.py, 0.3.1).
    internal static void Assert_EcPublicKey_IsFoundByItsParamsAndByItsPoint(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN);
        WithSession(backend, session =>
        {
            (ObjectHandle publicKey, ObjectHandle privateKey) = TestKeys.GenerateEcP256KeyPair(session);
            try
            {
                byte[] ecParams = Read(session, publicKey, CKA.CKA_EC_PARAMS);
                byte[] ecPoint = Read(session, publicKey, CKA.CKA_EC_POINT);
                using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ECParameters other = ecdsa.ExportParameters(includePrivateParameters: false);

                Assert.True(FindsTheKey(CKA.CKA_EC_PARAMS, ecParams), "A search by the key's CKA_EC_PARAMS alone does not find it.");
                Assert.True(FindsTheKey(CKA.CKA_EC_POINT, ecPoint), "A search by the key's CKA_EC_POINT alone does not find it.");
                Assert.False(FindsTheKey(CKA.CKA_EC_PARAMS, TestKeys.EcP384Oid), "A search by another curve's CKA_EC_PARAMS finds the key.");
                Assert.False(FindsTheKey(CKA.CKA_EC_POINT, TestKeys.DerEcPoint(other.Q.X!, other.Q.Y!)), "A search by another key's CKA_EC_POINT finds the key.");
            }
            finally
            {
                session.DestroyObject(privateKey);
                session.DestroyObject(publicKey);
            }

            bool FindsTheKey(CKA attribute, byte[] value)
            {
                using var attrValue = new ObjectAttribute(attribute, value);
                return session.FindAllObjects([attrValue]).Any(h => h.ObjectId == publicKey.ObjectId);
            }
        });
    }

    // === CKA_CHECK_VALUE =======================================================

    // CKA_CHECK_VALUE identifies a key or a certificate without giving its value (PKCS#11 v3.2 §4.6.2, §4.10): the
    // first three bytes of the ECB encryption of a zero block under an AES key, of the SHA-1 of a generic secret's
    // CKA_VALUE, and of the SHA-1 of an X.509 certificate's CKA_VALUE. The module computes it, and gives it for a
    // sensitive key too. A template that gives the right one is taken; one that gives another is refused with
    // CKR_ATTRIBUTE_VALUE_INVALID and makes nothing; leavesAnObjectBehind records a backend whose refusal still
    // makes the object. The generic secret is 32 bytes: three bytes of the SHA-1 of a short one would tell too much
    // of it, and FreeHSM gives none under 16. FreeHSM gives the attribute from 2.10.0. "The attribute is optional"
    // (§4.10), so a module whose AES key answers it with CKR_ATTRIBUTE_TYPE_INVALID skips; one that has it gives it
    // for all three. The certificate names its issuer and serial number, which NSS asks for.
    internal static void Assert_CheckValue_IdentifiesTheValue(IPkcs11Backend backend, bool leavesAnObjectBehind = false)
    {
        byte[] aesValue = RandomNumberGenerator.GetBytes(32);
        byte[] secretValue = RandomNumberGenerator.GetBytes(32);
        byte[] aesCheck;
        using (var aes = Aes.Create())
        {
            aes.Key = aesValue;
            aesCheck = aes.EncryptEcb(new byte[16], PaddingMode.None)[..3];
        }
        byte[] secretCheck = SHA1.HashData(secretValue)[..3];
        using var rsa = RSA.Create(2048);
        using X509Certificate2 certificate = new CertificateRequest("CN=kl check value", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] der = certificate.RawData;
        byte[] certificateCheck = SHA1.HashData(der)[..3];

        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // keys imported with their value
            string label = $"kl-check-value-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrGeneric = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, true);
            using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
            using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
            using var attrAesValue = new ObjectAttribute(CKA.CKA_VALUE, aesValue);
            using var attrSecretValue = new ObjectAttribute(CKA.CKA_VALUE, secretValue);
            using var attrCertificate = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE);
            using var attrX509 = new ObjectAttribute(CKA.CKA_CERTIFICATE_TYPE, (ulong)CKC.CKC_X_509);
            using var attrSubject = new ObjectAttribute(CKA.CKA_SUBJECT, certificate.SubjectName.RawData);
            using var attrIssuer = new ObjectAttribute(CKA.CKA_ISSUER, certificate.IssuerName.RawData);
            var serial = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
            serial.WriteIntegerUnsigned(certificate.SerialNumberBytes.Span);
            using var attrSerial = new ObjectAttribute(CKA.CKA_SERIAL_NUMBER, serial.Encode());
            using var attrDer = new ObjectAttribute(CKA.CKA_VALUE, der);
            using var attrRightCheck = new ObjectAttribute(CKA.CKA_CHECK_VALUE, aesCheck);
            byte[] wrong = [.. aesCheck];
            wrong[0] ^= 0x01;
            using var attrWrongCheck = new ObjectAttribute(CKA.CKA_CHECK_VALUE, wrong);
            List<ObjectAttribute> aesKey = [attrSecret, attrAes, attrToken, attrLabel, attrSensitive, attrEncrypt, attrAesValue];

            var made = new List<ObjectHandle>();
            try
            {
                made.Add(session.CreateObject(aesKey));
                CK_ATTRIBUTE[] probe = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CHECK_VALUE }];
                CKR supported = backend.Library.LowLevelLibrary!.C_GetAttributeValue((NativeCULong)session.SessionId, (NativeCULong)made[0].ObjectId, probe);
                if (supported == CKR.CKR_ATTRIBUTE_TYPE_INVALID)
                    Assert.Skip("The module does not have the optional CKA_CHECK_VALUE (CKR_ATTRIBUTE_TYPE_INVALID for an AES key).");
                made.Add(session.CreateObject([attrSecret, attrGeneric, attrToken, attrLabel, attrSensitive, attrSign, attrSecretValue]));
                made.Add(session.CreateObject([attrCertificate, attrX509, attrToken, attrLabel, attrSubject, attrIssuer, attrSerial, attrDer]));
                (string What, byte[] Expected)[] cases = [("AES key", aesCheck), ("generic secret", secretCheck), ("X.509 certificate", certificateCheck)];
                for (int i = 0; i < cases.Length; i++)
                {
                    using var read = session.GetAttributeValue(made[i], [CKA.CKA_CHECK_VALUE]);
                    Assert.False(read[0].CannotBeRead, $"The {cases[i].What} gives no CKA_CHECK_VALUE.");
                    Assert.True(read[0].GetValueAsByteArray().AsSpan().SequenceEqual(cases[i].Expected),
                        $"The {cases[i].What}'s CKA_CHECK_VALUE is {Convert.ToHexString(read[0].GetValueAsByteArray())}; it is {Convert.ToHexString(cases[i].Expected)}.");
                }

                made.Add(session.CreateObject([.. aesKey, attrRightCheck]));
                var refusal = Assert.ThrowsAny<Pkcs11Exception>(() => made.Add(session.CreateObject([.. aesKey, attrWrongCheck])));
                Assert.Equal(CKR.CKR_ATTRIBUTE_VALUE_INVALID, refusal.ReturnValue);
                Assert.Equal(made.Count + (leavesAnObjectBehind ? 1 : 0), session.FindAllObjects([attrLabel]).Count);
            }
            finally
            {
                foreach (ObjectHandle handle in session.FindAllObjects([attrLabel]))
                    session.DestroyObject(handle);
            }
        });
    }

    // === Domain parameters =====================================================

    // CKO_DOMAIN_PARAMETERS (PKCS#11 v3.2 §4.12): DSA domain parameters made with C_CreateObject are found by class
    // and read back as given; CKM_DSA_PARAMETER_GEN makes 2048-bit ones from CKA_PRIME_BITS, and a DSA key pair
    // generated over the parameters it made signs a SHA-256 digest under CKM_DSA that the runtime verifies under the
    // public key. FreeHSM has domain parameter objects and their generation from 2.10.0.
#pragma warning disable KLPKCS11009 // DSA is the case's subject, under an AllowInsecure lease
    internal static void Assert_DsaDomainParameters_AreMadeAndGenerated(IPkcs11Backend backend)
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() || OperatingSystem.IsWindows(), "The runtime's DSA cannot check a 2048-bit signature here.");
        backend.RequireMechanisms(CKM.CKM_DSA_PARAMETER_GEN, CKM.CKM_DSA_KEY_PAIR_GEN, CKM.CKM_DSA);
        byte[] digest = SHA256.HashData("domain parameters"u8);

        WithSession(backend, session =>
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // DSA is not approved
            string label = $"kl-domain-{Guid.NewGuid():N}";
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrDomain = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DOMAIN_PARAMETERS);
            using var attrDsa = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_DSA);
            using var attrPrime = new ObjectAttribute(CKA.CKA_PRIME, DSAPkcs11TestCases.P);
            using var attrSubprime = new ObjectAttribute(CKA.CKA_SUBPRIME, DSAPkcs11TestCases.Q);
            using var attrBase = new ObjectAttribute(CKA.CKA_BASE, DSAPkcs11TestCases.G);
            using var attrPrimeBits = new ObjectAttribute(CKA.CKA_PRIME_BITS, 2048UL);

            var made = new List<ObjectHandle>();
            try
            {
                ObjectHandle created = session.CreateObject([attrDomain, attrDsa, attrToken, attrLabel, attrPrime, attrSubprime, attrBase]);
                made.Add(created);
                using (var attrClassOnly = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DOMAIN_PARAMETERS))
                    Assert.Single(session.FindAllObjects([attrClassOnly, attrLabel]));
                using (var read = session.GetAttributeValue(created, [CKA.CKA_PRIME, CKA.CKA_SUBPRIME, CKA.CKA_BASE]))
                {
                    Assert.Equal(DSAPkcs11TestCases.P, read[0].GetValueAsByteArray());
                    Assert.Equal(DSAPkcs11TestCases.Q, read[1].GetValueAsByteArray());
                    Assert.Equal(DSAPkcs11TestCases.G, read[2].GetValueAsByteArray());
                }

                ObjectHandle generated = session.GenerateKey(new Mechanism(CKM.CKM_DSA_PARAMETER_GEN), [attrDomain, attrDsa, attrToken, attrLabel, attrPrimeBits]);
                made.Add(generated);
                byte[] p, q, g;
                using (var read = session.GetAttributeValue(generated, [CKA.CKA_PRIME, CKA.CKA_SUBPRIME, CKA.CKA_BASE]))
                    (p, q, g) = (read[0].GetValueAsByteArray(), read[1].GetValueAsByteArray(), read[2].GetValueAsByteArray());
                Assert.Equal(256, p.Length);
                Assert.True(q.Length is 28 or 32, $"The generated subprime is {q.Length} bytes.");

                using var attrGenPrime = new ObjectAttribute(CKA.CKA_PRIME, p);
                using var attrGenSubprime = new ObjectAttribute(CKA.CKA_SUBPRIME, q);
                using var attrGenBase = new ObjectAttribute(CKA.CKA_BASE, g);
                using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
                using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
                session.GenerateKeyPair(new Mechanism(CKM.CKM_DSA_KEY_PAIR_GEN),
                    [attrToken, attrLabel, attrVerify, attrGenPrime, attrGenSubprime, attrGenBase],
                    [attrToken, attrLabel, attrSign], out ObjectHandle publicKey, out ObjectHandle privateKey);
                made.Add(publicKey);
                made.Add(privateKey);
                byte[] signature = session.Sign(new Mechanism(CKM.CKM_DSA), privateKey, digest);

                using var dsa = DSA.Create();
                dsa.ImportParameters(new DSAParameters { P = p, Q = q, G = g, Y = Read(session, publicKey, CKA.CKA_VALUE) });
                Assert.True(dsa.VerifySignature(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
                    "The signature of the key pair over the generated parameters does not verify under the runtime.");
            }
            finally
            {
                foreach (ObjectHandle handle in made)
                    session.DestroyObject(handle);
            }
        });
    }
#pragma warning restore KLPKCS11009

    // === Searches by a nested template and by a long value, and a nested read into a short buffer ===

    public static TheoryData<CKA> NestedTemplates => [CKA.CKA_WRAP_TEMPLATE, CKA.CKA_UNWRAP_TEMPLATE, CKA.CKA_DERIVE_TEMPLATE];

    // The usage each nested template goes with: a key holds a CKA_WRAP_TEMPLATE for the keys it wraps, a
    // CKA_UNWRAP_TEMPLATE for those it unwraps, a CKA_DERIVE_TEMPLATE for those derived from it (PKCS#11 v3.2 §4.9).
    private static CKA UsageOf(CKA nested) => nested switch
    {
        CKA.CKA_WRAP_TEMPLATE => CKA.CKA_WRAP,
        CKA.CKA_UNWRAP_TEMPLATE => CKA.CKA_UNWRAP,
        _ => CKA.CKA_DERIVE,
    };

    // A generated AES key with the nested template given (CKA_CLASS = CKO_SECRET_KEY, CKA_KEY_TYPE = CKK_AES) and its
    // usage, labelled; skips when the token makes no key with that attribute.
    private static ObjectHandle GenerateKeyWithANestedTemplate(Pkcs11SessionCore session, CKA nested, string label)
    {
        using var innerClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var innerKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var template = new ObjectAttribute(nested, [innerClass, innerKeyType]);
        using var usage = new ObjectAttribute(UsageOf(nested), true);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        try
        {
            return GenerateAesKey(session, usage, template, attrLabel);
        }
        catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_ATTRIBUTE_TYPE_INVALID or CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_TEMPLATE_INCONSISTENT)
        {
            Assert.Skip($"The token makes no key with a {nested} ({ex.ReturnValue}).");
            throw;
        }
    }

    // C_FindObjectsInit matches an object whose attributes have the values given (PKCS#11 v3.2 §5.7, C_FindObjectsInit),
    // the nested templates too: a search by the key's label and its template, in the order it was given, finds the key;
    // a template with another CKA_KEY_TYPE does not. After FreeHSM 2.12.0 (GHSA-36hm-2ff8-352m), whose search read the
    // object's template into memory it had not cleared, wrote the values through whatever pointers were there, and
    // found nothing.
    internal static void Assert_FindObjects_ByANestedTemplate_FindsTheKey(IPkcs11Backend backend, CKA nested)
    {
        WithSession(backend, session =>
        {
            string label = $"kl-find-{nested}-{Guid.NewGuid():N}";
            ObjectHandle key = GenerateKeyWithANestedTemplate(session, nested, label);
            try
            {
                using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
                using var innerClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
                using var innerKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
                using var sameTemplate = new ObjectAttribute(nested, [innerClass, innerKeyType]);
                using var otherKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
                using var otherTemplate = new ObjectAttribute(nested, [innerClass, otherKeyType]);

                Assert.Equal([key.ObjectId], session.FindAllObjects([attrLabel]).Select(h => h.ObjectId));
                Assert.True(session.FindAllObjects([attrLabel, sameTemplate]).Select(h => h.ObjectId).SequenceEqual([key.ObjectId]),
                    $"A search by the key's label and its {nested} does not find it.");
                Assert.True(session.FindAllObjects([attrLabel, otherTemplate]).Count == 0,
                    $"A search by the key's label and a {nested} with another CKA_KEY_TYPE finds it.");
            }
            finally { session.DestroyObject(key); }
        });
    }

    public static TheoryData<int> LongValueLengths => [8193, 20000];

    // A search by a CKA_VALUE longer than 8192 bytes finds the data object that holds it, and one by the same value with
    // its last byte changed does not (PKCS#11 v3.2 §5.7, C_FindObjectsInit). A token that stores no data object that
    // long skips. After FreeHSM 2.12.0, whose search never found a value above 8192 bytes.
    internal static void Assert_FindObjects_ByALongValue_FindsTheObject(IPkcs11Backend backend, int length)
    {
        WithSession(backend, session =>
        {
            byte[] value = RandomNumberGenerator.GetBytes(length);
            string label = $"kl-find-long-{Guid.NewGuid():N}";
            ObjectHandle data;
            try { data = CreateDataObject(session, label, value); }
            catch (Pkcs11Exception ex) when (ex.ReturnValue is CKR.CKR_ATTRIBUTE_VALUE_INVALID or CKR.CKR_DEVICE_MEMORY or CKR.CKR_HOST_MEMORY)
            {
                Assert.Skip($"The token stores no {length}-byte data object ({ex.ReturnValue}).");
                throw;
            }
            try
            {
                using var dataClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
                using var sameValue = new ObjectAttribute(CKA.CKA_VALUE, value);
                byte[] changed = [.. value];
                changed[^1] ^= 0x01;
                using var otherValue = new ObjectAttribute(CKA.CKA_VALUE, changed);
                Assert.True(session.FindAllObjects([dataClass, sameValue]).Select(h => h.ObjectId).SequenceEqual([data.ObjectId]),
                    $"A search by a {length}-byte CKA_VALUE does not find the data object that holds it.");
                Assert.True(session.FindAllObjects([dataClass, otherValue]).Count == 0,
                    $"A search by a {length}-byte CKA_VALUE with its last byte changed finds the data object.");
            }
            finally { session.DestroyObject(data); }
        });
    }

    // C_GetAttributeValue of a nested template into an array whose CKA_KEY_TYPE entry has a 1-byte buffer: the entry
    // is too small for its CK_ULONG, so its ulValueLen becomes CK_UNAVAILABLE_INFORMATION and the call answers
    // CKR_BUFFER_TOO_SMALL (PKCS#11 v3.2 §5.7, C_GetAttributeValue, applied to each attribute of a CKF_ARRAY_ATTRIBUTE
    // array), with nothing written past that buffer, while the CKA_CLASS entry beside it, given room, is read. Through
    // the raw call: the library sizes every buffer itself. After FreeHSM 2.12.0, which answered CKR_OK.
    internal static unsafe void Assert_GetAttributeValue_NestedEntryTooSmall_IsBufferTooSmall(IPkcs11Backend backend, CKA nested)
    {
        WithSession(backend, session =>
        {
            ObjectHandle key = GenerateKeyWithANestedTemplate(session, nested, $"kl-nested-short-{Guid.NewGuid():N}");
            int entry = Pkcs11Marshal.SizeOf<CK_ATTRIBUTE>();
            int ulong_ = sizeof(NativeCULong);
            byte* block = (byte*)NativeMemory.AllocZeroed((nuint)((2 * entry) + ulong_ + 1 + 16));
            try
            {
                byte* classValue = block + (2 * entry);
                byte* keyTypeValue = classValue + ulong_;
                Pkcs11Marshal.WriteStructure((IntPtr)block, new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CLASS, value = (IntPtr)classValue, valueLen = (NativeCULong)ulong_ });
                Pkcs11Marshal.WriteStructure((IntPtr)(block + entry), new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_KEY_TYPE, value = (IntPtr)keyTypeValue, valueLen = (NativeCULong)1 });
                Span<CK_ATTRIBUTE> outer = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)nested, value = (IntPtr)block, valueLen = (NativeCULong)(2 * entry) }];

                CKR rv = backend.Library.LowLevelLibrary!.C_GetAttributeValue((NativeCULong)session.SessionId, (NativeCULong)key.ObjectId, outer);
                CK_ATTRIBUTE readClass = Pkcs11Marshal.ReadStructure<CK_ATTRIBUTE>((IntPtr)block);
                CK_ATTRIBUTE readKeyType = Pkcs11Marshal.ReadStructure<CK_ATTRIBUTE>((IntPtr)(block + entry));

                Assert.True(rv == CKR.CKR_BUFFER_TOO_SMALL,
                    $"C_GetAttributeValue of a {nested} whose CKA_KEY_TYPE entry has a 1-byte buffer returned {rv}.");
                Assert.True((ulong)readClass.valueLen == (ulong)ulong_ && *(NativeCULong*)classValue == (NativeCULong)(ulong)CKO.CKO_SECRET_KEY,
                    $"The CKA_CLASS entry beside it reads {(ulong)readClass.valueLen} bytes.");
                Assert.True(CK.IsCkInformationUnavailable((ulong)readKeyType.valueLen),
                    $"The 1-byte CKA_KEY_TYPE entry's ulValueLen is {(ulong)readKeyType.valueLen}, not CK_UNAVAILABLE_INFORMATION.");
                for (int i = 1; i < 1 + 16; i++)
                    Assert.True(keyTypeValue[i] == 0, $"C_GetAttributeValue wrote past the 1-byte CKA_KEY_TYPE buffer, at byte {i}.");
            }
            finally
            {
                NativeMemory.Free(block);
                session.DestroyObject(key);
            }
        });
    }
}
