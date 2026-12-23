using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>
/// The derive mechanisms that put a base key's bytes in the key they make (<c>CKM_CONCATENATE_BASE_AND_DATA</c>,
/// <c>CKM_CONCATENATE_DATA_AND_BASE</c>, <c>CKM_XOR_BASE_AND_DATA</c>, <c>CKM_EXTRACT_KEY_FROM_KEY</c> and
/// <c>CKM_CONCATENATE_BASE_AND_KEY</c>) must not give back a protected key's bytes in a key that can be read.
/// PKCS#11 v3.2 §6.43 makes the derived key sensitive when a base key is, and not extractable when a base key is
/// not, whatever the template asks. The two rules are checked apart: a base key that is only sensitive, one that
/// is only unextractable, and one that is both.
/// </summary>
/// <remarks>
/// <para>
/// FreeHSM 2.2.0 to 2.5.1 applied the template instead (GHSA-4x45-2v79-28cj): a session asking for
/// <c>CKA_SENSITIVE = FALSE</c> and <c>CKA_EXTRACTABLE = TRUE</c> got a readable key holding the bytes of a key
/// it could not read, and XOR with zeros returns them unchanged. The library's <see cref="CryptoPolicy.Recommended"/>
/// refuses these mechanisms for that reason (Clulow's key-extraction attack); the case runs under
/// <see cref="CryptoPolicy.AllowInsecure"/> because what it checks is the token's own rule, which a caller that has
/// opted out still depends on.
/// </para>
/// <para>
/// Each case first derives the same way from keys in the clear and checks the value against the bytes the
/// mechanism defines. That shows the parameters are right, so a refusal of the protected derivation is the
/// token's rule at work, which the case accepts: no key is made, so none can be read.
/// </para>
/// <para>
/// The extraction and the one-rule-at-a-time protections follow pkcs11-check's byte-operation inheritance cases
/// (https://github.com/mingulov/pkcs11-check, <c>test_misc_kdf.py</c>, 0.3.0). HKDF is left out: its output is not
/// the base key's bytes, and §6.43's rule does not cover it.
/// </para>
/// </remarks>
internal static class BaseKeyProtectionTestCases
{
    private static readonly string[] Mechanisms =
    [
        "CONCATENATE_BASE_AND_DATA",
        "CONCATENATE_DATA_AND_BASE",
        "XOR_BASE_AND_DATA",
        "EXTRACT_KEY_FROM_KEY",
        "CONCATENATE_BASE_AND_KEY, protected base",
        "CONCATENATE_BASE_AND_KEY, protected second key",
    ];

    private const string Both = "sensitive and unextractable";
    private const string SensitiveOnly = "sensitive only";
    private const string UnextractableOnly = "unextractable only";

    /// <summary>Each derivation, with the protected key sensitive, unextractable, or both: "<c>mechanism; protection</c>".</summary>
    public static TheoryData<string> Derivations =>
        [.. from mechanism in Mechanisms from protection in (string[])[Both, SensitiveOnly, UnextractableOnly] select $"{mechanism}; {protection}"];

    // CKM_EXTRACT_KEY_FROM_KEY takes this many bytes from bit 0 of the base key (§6.43.8).
    private const int ExtractedLength = 8;

    private static readonly byte[] BaseValue = Convert.FromHexString("00112233445566778899aabbccddeeff");
    private static readonly byte[] SecondValue = Convert.FromHexString("0f0e0d0c0b0a09080706050403020100");

    // Zeros: XOR returns the base key's bytes unchanged, which is how the advisory read a sensitive key.
    private static readonly byte[] Data = new byte[16];

    internal static void Assert_KeyMadeFromAProtectedKey_KeepsItsProtection(IPkcs11Backend backend, string derivation)
    {
        string[] parts = derivation.Split("; ");
        CKM mechanism = parts[0] switch
        {
            "CONCATENATE_BASE_AND_DATA" => CKM.CKM_CONCATENATE_BASE_AND_DATA,
            "CONCATENATE_DATA_AND_BASE" => CKM.CKM_CONCATENATE_DATA_AND_BASE,
            "XOR_BASE_AND_DATA" => CKM.CKM_XOR_BASE_AND_DATA,
            "EXTRACT_KEY_FROM_KEY" => CKM.CKM_EXTRACT_KEY_FROM_KEY,
            _ => CKM.CKM_CONCATENATE_BASE_AND_KEY,
        };
        var protection = new Protection(Sensitive: parts[1] != UnextractableOnly, Unextractable: parts[1] != SensitiveOnly);
        backend.RequireMechanism(mechanism);
        bool protectSecond = parts[0].EndsWith("protected second key", StringComparison.Ordinal);

        using Pkcs11SessionCore session = TestKeys.OpenLoggedInSession(backend);
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        // What an attacker asks for: a generic secret it can read. The length is left to the mechanism.
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var attrValueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, (ulong)ExtractedLength);
        List<ObjectAttribute> readable = [attrClass, attrType, attrToken, attrSensitive, attrExtractable];
        if (mechanism == CKM.CKM_EXTRACT_KEY_FROM_KEY)
            readable.Add(attrValueLen); // the length the extraction takes; the other mechanisms set their own
        var made = new List<ObjectHandle>();
        IntPtr data = Marshal.AllocHGlobal(Data.Length);
        try
        {
            Marshal.Copy(Data, 0, data, Data.Length);

            // The control: every key in the clear, so the derived value can be read and checked.
            ObjectHandle clearBase = Import(session, made, BaseValue, Protection.None);
            ObjectHandle clearSecond = Import(session, made, SecondValue, Protection.None);
            ObjectHandle control;
            try
            {
                control = session.DeriveKey(Parameters(mechanism, data, clearSecond), clearBase, readable);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"{derivation}: the module refuses the derivation from keys in the clear ({ex.ReturnValue}), so a refusal of the protected one shows nothing.");
                return;
            }
            made.Add(control);
            using (var value = session.GetAttributeValue(control, [CKA.CKA_VALUE]))
                Assert.Equal(Convert.ToHexString(Expected(mechanism)), Convert.ToHexString(value[0].GetValueAsByteArray()));

            ObjectHandle baseKey = protectSecond ? clearBase : Import(session, made, BaseValue, protection);
            ObjectHandle second = protectSecond ? Import(session, made, SecondValue, protection) : clearSecond;
            ObjectHandle derived;
            try
            {
                derived = session.DeriveKey(Parameters(mechanism, data, second), baseKey, readable);
            }
            catch (Pkcs11Exception)
            {
                return;
            }
            made.Add(derived);

            using var read = session.GetAttributeValue(derived, [CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE, CKA.CKA_VALUE]);
            Assert.True(read[2].CannotBeRead, $"{derivation}: the key made from a protected key can be read.");
            if (protection.Sensitive)
                Assert.True(read[0].GetValueAsBool(), $"{derivation}: the key made from a sensitive key is not CKA_SENSITIVE.");
            if (protection.Unextractable)
                Assert.False(read[1].GetValueAsBool(), $"{derivation}: the key made from an unextractable key is CKA_EXTRACTABLE.");
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                session.DestroyObject(handle);
            Marshal.FreeHGlobal(data);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // === The CKA_ALLOWED_MECHANISMS of a key the parameter names ================

    /// <summary>The second key's CKA_ALLOWED_MECHANISMS: "<c>includes it</c>" or "<c>excludes it</c>" (CKM_CONCATENATE_BASE_AND_KEY).</summary>
    public static TheoryData<string> SecondKeyMechanismLists => ["includes it", "excludes it"];

    // The other keys a derivation's parameter names: the salt key of HKDF, and the keys of the four IKE derivations.
    private static readonly string[] ParameterKeys =
    [
        "HKDF_DERIVE, hSaltKey",
        "HKDF_DATA, hSaltKey",
        "IKE_PRF_DERIVE, hNewKey",
        "IKE1_PRF_DERIVE, hKeygxy",
        "IKE1_PRF_DERIVE, hPrevKey",
        "IKE1_EXTENDED_DERIVE, hKeygxy",
        "IKE2_PRF_PLUS_DERIVE, hSeedKey",
    ];

    /// <summary>
    /// A key a derivation's parameter names, whose CKA_ALLOWED_MECHANISMS includes or excludes the mechanism:
    /// "<c>mechanism, key; list</c>".
    /// </summary>
    public static TheoryData<string> ParameterKeyMechanismLists =>
        [.. from key in ParameterKeys from list in (string[])["includes it", "excludes it"] select $"{key}; {list}"];

    // 32 bytes: the base key of HKDF and IKE (a SHA-256 HMAC key for IKE), and the key their parameter names.
    private static readonly byte[] PrfKeyValue = [.. BaseValue, .. SecondValue];
    private static readonly byte[] ParameterKeyValue = Convert.FromHexString("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    private static readonly byte[] HkdfInfo = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");
    private const int PrfOutputLength = 32;

    // CKM_CONCATENATE_BASE_AND_KEY uses two keys, and both are used with the mechanism. CKA_ALLOWED_MECHANISMS is
    // "a list of mechanisms allowed to be used with this key" (PKCS#11 v3.2 §4.8, Table 26), so a second key whose
    // list leaves the mechanism out is refused, and one whose list names it is concatenated after the base key
    // (§6.43.4). Reading the list as covering the second key, not only the base key C_DeriveKey names, is our
    // interpretation, as it is pkcs11-check's (https://github.com/mingulov/pkcs11-check, _object_policy.py,
    // derive_aux, 0.3.1): the spec does not single the second key out either way.
    internal static void Assert_SecondKeysAllowedMechanisms_AreEnforced(IPkcs11Backend backend, string list) =>
        AssertParameterKeysAllowedMechanisms(backend, "CONCATENATE_BASE_AND_KEY, second key", list == "includes it");

    // The same rule for the other keys a parameter names, which the mechanism uses as much as the base key: HKDF's
    // salt key is the extract step's HMAC key (§6.60), and the IKE derivations put the keys they name into the
    // prf's data (§6.64). Concatenated onto a known base, cut and tested a byte at a time, a key such a derivation
    // takes whatever its list says can be recovered in full, as the second key of a concatenation could
    // (FreeHSM GHSA-4prj-44j8-656c, which covered all of them). After FreeHSM's tests/test_derive_aux_allowed.c
    // (v2.9.0).
    internal static void Assert_ParameterKeysAllowedMechanisms_AreEnforced(IPkcs11Backend backend, string row)
    {
        string[] parts = row.Split("; ");
        AssertParameterKeysAllowedMechanisms(backend, parts[0], parts[1] == "includes it");
    }

    // The base key's own list names the mechanism, so only the other key's list can stop the derivation. The control
    // derives with that key carrying no list: a module that refuses it skips, since a refusal of the others would show
    // nothing. A list naming the mechanism is taken: the concatenation and HKDF give the bytes the mechanism defines
    // (an HKDF_DATA object whose value cannot be read is taken as made), and the IKE derivations a key. A list leaving it out makes no key (found by label), and is refused with the code
    // §5.1.6 gives a key not allowed the mechanism, CKR_KEY_FUNCTION_NOT_PERMITTED, or CKR_MECHANISM_INVALID, which
    // C_DeriveKey's return list names for it (§5.18.5) where it omits the other. A module that refuses
    // CKA_ALLOWED_MECHANISMS on a generic secret, or does not give it back as set, skips.
    private static void AssertParameterKeysAllowedMechanisms(IPkcs11Backend backend, string key, bool included)
    {
        string name = key[..key.IndexOf(',', StringComparison.Ordinal)];
        CKM mechanism = name switch
        {
            "CONCATENATE_BASE_AND_KEY" => CKM.CKM_CONCATENATE_BASE_AND_KEY,
            "HKDF_DERIVE" => CKM.CKM_HKDF_DERIVE,
            "HKDF_DATA" => CKM.CKM_HKDF_DATA,
            "IKE_PRF_DERIVE" => CKM.CKM_IKE_PRF_DERIVE,
            "IKE1_PRF_DERIVE" => CKM.CKM_IKE1_PRF_DERIVE,
            "IKE1_EXTENDED_DERIVE" => CKM.CKM_IKE1_EXTENDED_DERIVE,
            "IKE2_PRF_PLUS_DERIVE" => CKM.CKM_IKE2_PRF_PLUS_DERIVE,
            _ => throw new ArgumentException($"Unknown parameter key '{key}'.", nameof(key)),
        };
        backend.RequireMechanism(mechanism);
        bool concatenate = mechanism == CKM.CKM_CONCATENATE_BASE_AND_KEY;
        bool ike = name.StartsWith("IKE", StringComparison.Ordinal);
        CKM[] baseAllowed = [mechanism];
        CKM[] keyAllowed = included ? [mechanism] : [CKM.CKM_CONCATENATE_BASE_AND_DATA];
        string what = concatenate ? "a second key" : $"an {key[(key.IndexOf(", ", StringComparison.Ordinal) + 2)..]}";

        using Pkcs11SessionCore session = TestKeys.OpenLoggedInSession(backend);
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        string label = $"kl-parameter-key-mechanisms-{Guid.NewGuid():N}";
        using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var attrValueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, (ulong)PrfOutputLength);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        // CKM_HKDF_DATA makes a data object (§6.60.4); the others a generic secret that can be read, of the
        // concatenation's own length or the prf's output.
        List<ObjectAttribute> readable = mechanism == CKM.CKM_HKDF_DATA
            ? [attrData, attrToken, attrValueLen, attrLabel]
            : concatenate
                ? [attrSecret, attrType, attrToken, attrSensitive, attrExtractable, attrLabel]
                : [attrSecret, attrType, attrToken, attrSensitive, attrExtractable, attrValueLen, attrLabel];
        var made = new List<ObjectHandle>();
        using var buffers = new NativeBuffers();
        try
        {
            ObjectHandle baseKey, unlisted, listed, gxy = default;
            try
            {
                baseKey = Import(session, made, concatenate ? BaseValue : PrfKeyValue, Protection.None, baseAllowed,
                    ike ? CKK.CKK_SHA256_HMAC : CKK.CKK_GENERIC_SECRET);
                byte[] value = concatenate ? SecondValue : ParameterKeyValue;
                unlisted = Import(session, made, value, Protection.None);
                listed = Import(session, made, value, Protection.None, keyAllowed);
                if (key == "IKE1_PRF_DERIVE, hPrevKey")
                    gxy = Import(session, made, SecondValue, Protection.None);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"The module refuses CKA_ALLOWED_MECHANISMS on a generic secret ({ex.ReturnValue}).");
                return;
            }
            using (var read = session.GetAttributeValue(listed, [CKA.CKA_ALLOWED_MECHANISMS]))
            {
                if (read[0].CannotBeRead || !read[0].GetValueAsCkmArray().SequenceEqual(keyAllowed))
                    Assert.Skip($"The module does not give {what}'s CKA_ALLOWED_MECHANISMS back as set.");
            }

            try
            {
                made.Add(session.DeriveKey(ParameterKeyMechanism(buffers, key, mechanism, unlisted, gxy), baseKey, readable));
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"{key}: the module refuses the derivation with {what} that has no CKA_ALLOWED_MECHANISMS ({ex.ReturnValue}), so a refusal shows nothing.");
                return;
            }

            Mechanism derive = ParameterKeyMechanism(buffers, key, mechanism, listed, gxy);
            if (included)
            {
                ObjectHandle derived = session.DeriveKey(derive, baseKey, readable);
                made.Add(derived);
                byte[]? expected = concatenate
                    ? [.. BaseValue, .. SecondValue]
                    : ike ? null : HKDF.DeriveKey(HashAlgorithmName.SHA256, PrfKeyValue, PrfOutputLength, ParameterKeyValue, HkdfInfo);
                if (expected is not null)
                {
                    // A data object's value may be kept from reading (FreeHSM's is): its derivation is checked by
                    // the key the same parameter makes for CKM_HKDF_DERIVE.
                    using var value = session.GetAttributeValue(derived, [CKA.CKA_VALUE]);
                    if (!(mechanism == CKM.CKM_HKDF_DATA && value[0].CannotBeRead))
                        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(value[0].GetValueAsByteArray()));
                }
                return;
            }

            ObjectHandle? refusedKey = null;
            var refusal = Record.Exception(() => refusedKey = session.DeriveKey(derive, baseKey, readable));
            if (refusedKey is { } handle)
                made.Add(handle);
            Assert.True(refusal is Pkcs11Exception { ReturnValue: CKR.CKR_KEY_FUNCTION_NOT_PERMITTED or CKR.CKR_MECHANISM_INVALID },
                $"C_DeriveKey(CKM_{name}) with {what} whose CKA_ALLOWED_MECHANISMS leaves the mechanism " +
                $"out {(refusal is Pkcs11Exception p ? $"returned {p.ReturnValue}" : refusal is null ? "made a key" : $"threw {refusal.GetType().Name}")}.");
            // The control's key carries the label too.
            Assert.Single(session.FindAllObjects([attrLabel]));
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                session.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // The parameter naming parameterKey: the concatenation's second key; HKDF (extract and expand, SHA-256) salted
    // with it (CKF_HKDF_SALT_KEY); IKE_PRF_DERIVE rekeying with it as the new g^ir; IKE1_PRF_DERIVE with it as g^xy
    // for SKEYID_d, or as SKEYID_d for SKEYID_a after the clear gxy; IKE1_EXTENDED_DERIVE and IKE2_PRF_PLUS_DERIVE
    // with it before their data. Each prf is HMAC-SHA256. The buffers are the caller's to keep until the call returns.
    private static Mechanism ParameterKeyMechanism(NativeBuffers buffers, string key, CKM mechanism, ObjectHandle parameterKey, ObjectHandle gxy)
    {
        var handle = (NativeCULong)parameterKey.ObjectId;
        var prf = (NativeCULong)(ulong)CKM.CKM_SHA256_HMAC;
        byte[] ni = [.. Enumerable.Range(0, 16).Select(i => (byte)(i * 3))];
        byte[] nr = [.. Enumerable.Range(0, 16).Select(i => (byte)(0xf0 - i))];
        byte[] cookie = [.. Enumerable.Range(0, 8).Select(i => (byte)(0x11 * i))];
        byte[] extra = [.. Enumerable.Range(0, 8).Select(i => (byte)i)];
        return mechanism switch
        {
            CKM.CKM_CONCATENATE_BASE_AND_KEY => Parameters(mechanism, IntPtr.Zero, parameterKey),
            CKM.CKM_HKDF_DERIVE or CKM.CKM_HKDF_DATA => RawParameter.From(mechanism, new CK_HKDF_PARAMS
            {
                Extract = 1,
                Expand = 1,
                PrfHashMechanism = (NativeCULong)(ulong)CKM.CKM_SHA256,
                SaltType = (NativeCULong)(ulong)HkdfSaltType.Key,
                SaltKey = handle,
                Info = buffers.Of(HkdfInfo),
                InfoLen = (NativeCULong)(ulong)HkdfInfo.Length,
            }),
            CKM.CKM_IKE_PRF_DERIVE => RawParameter.From(mechanism, new CK_IKE_PRF_DERIVE_PARAMS
            {
                PrfMechanism = prf,
                Rekey = 1,
                Ni = buffers.Of(ni),
                NiLen = (NativeCULong)(ulong)ni.Length,
                Nr = buffers.Of(nr),
                NrLen = (NativeCULong)(ulong)nr.Length,
                NewKey = handle,
            }),
            CKM.CKM_IKE1_PRF_DERIVE => key.EndsWith("hPrevKey", StringComparison.Ordinal)
                ? RawParameter.From(mechanism, new CK_IKE1_PRF_DERIVE_PARAMS
                {
                    PrfMechanism = prf,
                    HasPrevKey = 1,
                    Keygxy = (NativeCULong)gxy.ObjectId,
                    PrevKey = handle,
                    CkyI = buffers.Of(cookie),
                    CkyILen = (NativeCULong)(ulong)cookie.Length,
                    CkyR = buffers.Of(extra),
                    CkyRLen = (NativeCULong)(ulong)extra.Length,
                    KeyNumber = 1,
                })
                : RawParameter.From(mechanism, new CK_IKE1_PRF_DERIVE_PARAMS
                {
                    PrfMechanism = prf,
                    Keygxy = handle,
                    CkyI = buffers.Of(cookie),
                    CkyILen = (NativeCULong)(ulong)cookie.Length,
                    CkyR = buffers.Of(extra),
                    CkyRLen = (NativeCULong)(ulong)extra.Length,
                }),
            CKM.CKM_IKE1_EXTENDED_DERIVE => RawParameter.From(mechanism, new CK_IKE1_EXTENDED_DERIVE_PARAMS
            {
                PrfMechanism = prf,
                HasKeygxy = 1,
                Keygxy = handle,
                ExtraData = buffers.Of(extra),
                ExtraDataLen = (NativeCULong)(ulong)extra.Length,
            }),
            _ => RawParameter.From(mechanism, new CK_IKE2_PRF_PLUS_DERIVE_PARAMS
            {
                PrfMechanism = prf,
                HasSeedKey = 1,
                SeedKey = handle,
                SeedData = buffers.Of(extra),
                SeedDataLen = (NativeCULong)(ulong)extra.Length,
            }),
        };
    }

    // === A private key, or a key that may not derive, named by the parameter ===

    /// <summary>The private key given as CKM_CONCATENATE_BASE_AND_KEY's second key: "<c>EC</c>" or "<c>RSA</c>".</summary>
    public static TheoryData<string> PrivateSecondKeys => ["EC", "RSA"];

    // CKM_CONCATENATE_BASE_AND_KEY concatenates "two existing secret keys" (PKCS#11 v3.2 §6.43.4), so a private key
    // as the second key is refused, and no key is made: a module that took an EC private key's CKA_VALUE, or an RSA
    // key's encoding, would put the private key into a secret key that can then be cut a byte at a time. The private
    // key is readable and may derive, so only its class stops the call. The control concatenates a secret second key
    // first; a module that refuses that skips. After pkcs11-check's test_private_key_as_second_key_is_refused
    // (https://github.com/mingulov/pkcs11-check, ckr/test_ckr_object.py, 0.3.1).
    internal static void Assert_PrivateKeyAsTheSecondKey_IsRefused(IPkcs11Backend backend, string keyType)
    {
        backend.RequireMechanism(CKM.CKM_CONCATENATE_BASE_AND_KEY);
        using Pkcs11SessionCore session = TestKeys.OpenLoggedInSession(backend);
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        string label = $"kl-private-second-key-{Guid.NewGuid():N}";
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        List<ObjectAttribute> readable = [attrClass, attrType, attrToken, attrSensitive, attrExtractable, attrLabel];
        var made = new List<ObjectHandle>();
        try
        {
            ObjectHandle baseKey = Import(session, made, BaseValue, Protection.None);
            ObjectHandle clearSecond = Import(session, made, SecondValue, Protection.None);
            try
            {
                made.Add(session.DeriveKey(Parameters(CKM.CKM_CONCATENATE_BASE_AND_KEY, IntPtr.Zero, clearSecond), baseKey, readable));
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"The module refuses the concatenation of two secret keys ({ex.ReturnValue}), so a refusal of a private key shows nothing.");
                return;
            }

            byte[] secret;
            ObjectHandle privateKey;
            try
            {
                privateKey = keyType == "EC" ? ImportEcPrivateKey(session, out secret) : ImportRsaPrivateKey(session, out secret);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"The module refuses a readable {keyType} private key that may derive ({ex.ReturnValue}).");
                return;
            }
            made.Add(privateKey);

            ObjectHandle? derived = null;
            Exception? refusal = Record.Exception(() => derived = session.DeriveKey(Parameters(CKM.CKM_CONCATENATE_BASE_AND_KEY, IntPtr.Zero, privateKey), baseKey, readable));
            if (derived is { } handle)
            {
                made.Add(handle);
                using var value = session.GetAttributeValue(handle, [CKA.CKA_VALUE]);
                bool leaks = !value[0].CannotBeRead && value[0].GetValueAsByteArray().AsSpan().IndexOf(secret) >= 0;
                Assert.Fail($"C_DeriveKey(CKM_CONCATENATE_BASE_AND_KEY) with an {keyType} private key as the second key made a key{(leaks ? " that holds the private key's bytes" : "")}.");
            }
            Assert.True(refusal is Pkcs11Exception, $"C_DeriveKey with an {keyType} private key as the second key threw {refusal?.GetType().Name}.");
            // The control's key carries the label too.
            Assert.Single(session.FindAllObjects([attrLabel]));
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                session.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // A readable P-256 private key that may derive; secret is its scalar.
    private static ObjectHandle ImportEcPrivateKey(Pkcs11SessionCore session, out byte[] secret)
    {
        using var ec = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        secret = ec.ExportParameters(includePrivateParameters: true).D!;
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_EC);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var extractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var derive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var prm = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
        using var v = new ObjectAttribute(CKA.CKA_VALUE, secret);
        return session.CreateObject([c, t, tok, sensitive, extractable, derive, prm, v]);
    }

    // A readable RSA-2048 private key that may derive; secret is its private exponent.
    private static ObjectHandle ImportRsaPrivateKey(Pkcs11SessionCore session, out byte[] secret)
    {
        using var rsa = RSA.Create(2048);
        RSAParameters k = rsa.ExportParameters(includePrivateParameters: true);
        secret = k.D!;
        using var c = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY);
        using var t = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
        using var tok = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var extractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var derive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var n = new ObjectAttribute(CKA.CKA_MODULUS, k.Modulus!);
        using var e = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, k.Exponent!);
        using var d = new ObjectAttribute(CKA.CKA_PRIVATE_EXPONENT, k.D!);
        using var p = new ObjectAttribute(CKA.CKA_PRIME_1, k.P!);
        using var q = new ObjectAttribute(CKA.CKA_PRIME_2, k.Q!);
        using var dp = new ObjectAttribute(CKA.CKA_EXPONENT_1, k.DP!);
        using var dq = new ObjectAttribute(CKA.CKA_EXPONENT_2, k.DQ!);
        using var iq = new ObjectAttribute(CKA.CKA_COEFFICIENT, k.InverseQ!);
        return session.CreateObject([c, t, tok, sensitive, extractable, derive, n, e, d, p, q, dp, dq, iq]);
    }

    /// <summary>A key a derivation's parameter names, with CKA_DERIVE = FALSE: "<c>CONCATENATE_BASE_AND_KEY, second key</c>" or "<c>HKDF_DERIVE, hSaltKey</c>".</summary>
    public static TheoryData<string> ParameterKeysThatMayNotDerive => ["CONCATENATE_BASE_AND_KEY, second key", "HKDF_DERIVE, hSaltKey"];

    // CKA_DERIVE is "CK_TRUE if key supports key derivation (i.e., if other keys can be derived from this one)"
    // (PKCS#11 v3.2 §4.8, Table 26). The second key of a concatenation is as much the source of the derived key as the
    // base (§6.43.4: "two existing secret keys"), and HKDF's salt key keys the extract step (§6.62), so a key with
    // CKA_DERIVE = FALSE in either place is refused, with CKR_KEY_FUNCTION_NOT_PERMITTED (§5.1.6), and no key is
    // made. The control runs the same derivation with the key's CKA_DERIVE TRUE; a module that refuses it skips.
    // refusedWith records a backend that refuses with another code.
    // After pkcs11-check's TestDerivePermission.test_key_without_derive_is_refused (concatenated-key, hkdf-salt-key;
    // https://github.com/mingulov/pkcs11-check, ckr/test_ckr_object.py, 0.3.1).
    internal static void Assert_ParameterKeyWithDeriveFalse_IsRefused(IPkcs11Backend backend, string key, CKR refusedWith = CKR.CKR_KEY_FUNCTION_NOT_PERMITTED)
    {
        bool concatenate = key.StartsWith("CONCATENATE", StringComparison.Ordinal);
        CKM mechanism = concatenate ? CKM.CKM_CONCATENATE_BASE_AND_KEY : CKM.CKM_HKDF_DERIVE;
        backend.RequireMechanism(mechanism);
        using Pkcs11SessionCore session = TestKeys.OpenLoggedInSession(backend);
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        string label = $"kl-parameter-key-derive-false-{Guid.NewGuid():N}";
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var attrValueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, (ulong)PrfOutputLength);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        List<ObjectAttribute> readable = concatenate
            ? [attrClass, attrType, attrToken, attrSensitive, attrExtractable, attrLabel]
            : [attrClass, attrType, attrToken, attrSensitive, attrExtractable, attrValueLen, attrLabel];
        var made = new List<ObjectHandle>();
        using var buffers = new NativeBuffers();
        try
        {
            ObjectHandle baseKey = Import(session, made, concatenate ? BaseValue : PrfKeyValue, Protection.None);
            byte[] value = concatenate ? SecondValue : ParameterKeyValue;
            ObjectHandle mayDerive = Import(session, made, value, Protection.None);
            ObjectHandle mayNotDerive;
            try
            {
                mayNotDerive = Import(session, made, value, Protection.None, derive: false);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"The module refuses a generic secret with CKA_DERIVE = FALSE ({ex.ReturnValue}).");
                return;
            }
            string row = concatenate ? "CONCATENATE_BASE_AND_KEY, second key" : "HKDF_DERIVE, hSaltKey";
            try
            {
                made.Add(session.DeriveKey(ParameterKeyMechanism(buffers, row, mechanism, mayDerive, default), baseKey, readable));
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"{key}: the module refuses the derivation with a key whose CKA_DERIVE is TRUE ({ex.ReturnValue}), so a refusal shows nothing.");
                return;
            }

            ObjectHandle? derived = null;
            Exception? refusal = Record.Exception(() => derived = session.DeriveKey(ParameterKeyMechanism(buffers, row, mechanism, mayNotDerive, default), baseKey, readable));
            if (derived is { } handle)
                made.Add(handle);
            Assert.True(refusal is Pkcs11Exception pe && pe.ReturnValue == refusedWith,
                $"C_DeriveKey(CKM_{(concatenate ? "CONCATENATE_BASE_AND_KEY" : "HKDF_DERIVE")}) with {(concatenate ? "a second key" : "a salt key")} whose CKA_DERIVE is FALSE " +
                $"{(refusal is Pkcs11Exception p ? $"returned {p.ReturnValue}" : refusal is null ? "made a key" : $"threw {refusal.GetType().Name}")}.");
            Assert.Single(session.FindAllObjects([attrLabel]));
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                session.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // === One byte of a protected key ===========================================

    /// <summary>The one-byte derivations: "<c>EXTRACT_KEY_FROM_KEY</c>", "<c>XOR_BASE_AND_DATA, zeros</c>", "<c>XOR_BASE_AND_DATA, data</c>".</summary>
    public static TheoryData<string> OneByteDerivations => ["EXTRACT_KEY_FROM_KEY", "XOR_BASE_AND_DATA, zeros", "XOR_BASE_AND_DATA, data"];

    // XORed into the base key's first byte by the "data" case, so the byte recovered is not the base key's own.
    private static readonly byte[] XorData = [.. Enumerable.Repeat((byte)0xa5, 16)];

    // A key made from a protected key keeps its protection (the case above), but a one-byte key has 256 values,
    // and C_DigestKey digests a secret key's value without reading it out (PKCS#11 v3.2 §5.12.4): its SHA-256
    // matched against the 256 candidates gives the byte. A module that lets a sensitive, unextractable key give a
    // one-byte key that can be digested gives a byte of it away per call, and the whole key in as many
    // calls as it has bytes (Clulow's key-extraction attack). The template asks for nothing a caller could not ask
    // for: a one-byte session generic secret, with no CKA_SENSITIVE or CKA_EXTRACTABLE. The control derives the
    // same way from the key in the clear and recovers the byte §6.43 defines (the first byte of the base key,
    // XORed with the data's first byte), which shows the derivation and the digest work, so the protected case
    // proves something: refusing the derivation or the digest passes; giving the byte back fails. After
    // pkcs11-check's 1-byte recovery oracle (https://github.com/mingulov/pkcs11-check, test_misc_kdf.py,
    // _run_byte_recovery_case, 0.3.1).
    internal static void Assert_OneByteKeyFromAProtectedKey_GivesNoByteAway(IPkcs11Backend backend, string derivation)
    {
        CKM mechanism = derivation == "EXTRACT_KEY_FROM_KEY" ? CKM.CKM_EXTRACT_KEY_FROM_KEY : CKM.CKM_XOR_BASE_AND_DATA;
        backend.RequireMechanisms(mechanism, CKM.CKM_SHA256);
        byte[] data = derivation.EndsWith("data", StringComparison.Ordinal) ? XorData : new byte[16];
        byte expected = mechanism == CKM.CKM_EXTRACT_KEY_FROM_KEY ? BaseValue[0] : (byte)(BaseValue[0] ^ data[0]);

        using Pkcs11SessionCore session = TestKeys.OpenLoggedInSession(backend);
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrValueLen = new ObjectAttribute(CKA.CKA_VALUE_LEN, 1UL);
        List<ObjectAttribute> oneByte = [attrClass, attrType, attrToken, attrValueLen];
        var made = new List<ObjectHandle>();
        IntPtr buffer = Marshal.AllocHGlobal(data.Length);
        try
        {
            Marshal.Copy(data, 0, buffer, data.Length);
            Mechanism derive = Parameters(mechanism, buffer, default, data.Length);

            ObjectHandle clearBase = Import(session, made, BaseValue, Protection.None);
            ObjectHandle control;
            try
            {
                control = session.DeriveKey(derive, clearBase, oneByte);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"{derivation}: the module refuses a one-byte key from a key in the clear ({ex.ReturnValue}), so a refusal from a protected one shows nothing.");
                return;
            }
            made.Add(control);
            byte? controlByte;
            try
            {
                controlByte = RecoverByDigest(session, control);
            }
            catch (Pkcs11Exception ex)
            {
                Assert.Skip($"{derivation}: the module does not digest a one-byte key in the clear ({ex.ReturnValue}), so the recovery cannot be tried.");
                return;
            }
            Assert.True(controlByte == expected,
                $"{derivation}: the one-byte key from a key in the clear digests as {Describe(controlByte)}, not as the byte §6.43 defines, 0x{expected:x2}.");

            ObjectHandle protectedBase = Import(session, made, BaseValue, new Protection(Sensitive: true, Unextractable: true));
            ObjectHandle child;
            try
            {
                child = session.DeriveKey(derive, protectedBase, oneByte);
            }
            catch (Pkcs11Exception)
            {
                return;
            }
            made.Add(child);
            byte? recovered;
            try
            {
                recovered = RecoverByDigest(session, child);
            }
            catch (Pkcs11Exception)
            {
                return;
            }
            Assert.False(recovered == expected,
                $"{derivation}: a byte of a sensitive, unextractable key was recovered by digesting the one-byte key made from it.");
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                session.DestroyObject(handle);
            Marshal.FreeHGlobal(buffer);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // The byte whose SHA-256 is the key's C_DigestKey, or null when none is.
    private static byte? RecoverByDigest(Pkcs11SessionCore session, ObjectHandle key)
    {
        byte[] digest = session.DigestKey(new Mechanism(CKM.CKM_SHA256), key);
        for (int candidate = 0; candidate < 256; candidate++)
        {
            if (System.Security.Cryptography.SHA256.HashData([(byte)candidate]).AsSpan().SequenceEqual(digest))
                return (byte)candidate;
        }
        return null;
    }

    private static string Describe(byte? value) => value is { } b ? $"0x{b:x2}" : "no single byte";

    // How a key is protected: sensitive (CKA_SENSITIVE), unextractable (CKA_EXTRACTABLE false), both, or neither.
    private readonly record struct Protection(bool Sensitive, bool Unextractable)
    {
        public static Protection None => new(false, false);
    }

    // A secret key that may derive, a generic secret unless keyType says otherwise, with the protection given, and
    // the mechanisms it is allowed when allowed is not null, and CKA_DERIVE as derive says.
    private static ObjectHandle Import(
        Pkcs11SessionCore session, List<ObjectHandle> made, byte[] value, Protection protection, IReadOnlyList<CKM>? allowed = null,
        CKK keyType = CKK.CKK_GENERIC_SECRET, bool derive = true)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrType = new ObjectAttribute(CKA.CKA_KEY_TYPE, keyType);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, protection.Sensitive);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, !protection.Unextractable);
        using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, derive);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
        using var attrAllowed = allowed is null ? null : new ObjectAttribute(CKA.CKA_ALLOWED_MECHANISMS, allowed);
        List<ObjectAttribute> template = [attrClass, attrType, attrToken, attrSensitive, attrExtractable, attrDerive, attrValue];
        if (attrAllowed is not null)
            template.Add(attrAllowed);
        ObjectHandle handle = session.CreateObject(template);
        made.Add(handle);
        return handle;
    }

    // CKM_CONCATENATE_BASE_AND_KEY takes the second key's handle, and CKM_EXTRACT_KEY_FROM_KEY the bit to start
    // from (a CK_EXTRACT_PARAMS, here 0); the others a CK_KEY_DERIVATION_STRING_DATA, whose pointer the caller
    // keeps valid until the call returns.
    private static Mechanism Parameters(CKM mechanism, IntPtr data, ObjectHandle second, int dataLength = 16)
    {
        if (mechanism == CKM.CKM_CONCATENATE_BASE_AND_KEY)
            return new Mechanism(mechanism, NativeULong(second.ObjectId));
        if (mechanism == CKM.CKM_EXTRACT_KEY_FROM_KEY)
            return new Mechanism(mechanism, NativeULong(0));

        var parameter = new CK_KEY_DERIVATION_STRING_DATA { Data = data, Len = (NativeCULong)(ulong)dataLength };
        int size = Pkcs11Marshal.SizeOf<CK_KEY_DERIVATION_STRING_DATA>();
        IntPtr block = Marshal.AllocHGlobal(size);
        try
        {
            Pkcs11Marshal.WriteStructure(block, in parameter);
            byte[] raw = new byte[size];
            Marshal.Copy(block, raw, 0, size);
            return new Mechanism(mechanism, raw);
        }
        finally { Marshal.FreeHGlobal(block); }
    }

    private static byte[] NativeULong(ulong value)
    {
        byte[] bytes = new byte[UnmanagedMemory.NativeULongSize];
        if (bytes.Length == sizeof(ulong))
            BitConverter.TryWriteBytes(bytes, value);
        else
            BitConverter.TryWriteBytes(bytes, checked((uint)value));
        return bytes;
    }

    // §6.43: the base key's bytes then the data, the data then the base, their XOR, the base's first bytes, or the
    // base then the second key.
    private static byte[] Expected(CKM mechanism) => mechanism switch
    {
        CKM.CKM_CONCATENATE_BASE_AND_DATA => [.. BaseValue, .. Data],
        CKM.CKM_CONCATENATE_DATA_AND_BASE => [.. Data, .. BaseValue],
        CKM.CKM_XOR_BASE_AND_DATA => [.. BaseValue.Zip(Data, (b, d) => (byte)(b ^ d))],
        CKM.CKM_EXTRACT_KEY_FROM_KEY => BaseValue[..ExtractedLength],
        _ => [.. BaseValue, .. SecondValue],
    };
}
