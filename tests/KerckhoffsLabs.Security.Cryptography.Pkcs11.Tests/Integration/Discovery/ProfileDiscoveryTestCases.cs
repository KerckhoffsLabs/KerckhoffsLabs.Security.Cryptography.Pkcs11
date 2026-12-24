using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Discovery;

/// <summary>
/// Profile objects (<see cref="CKO.CKO_PROFILE"/>, PKCS#11 v3.2 §4.13): the published profiles a token claims, each
/// named by its <see cref="CKA.CKA_PROFILE_ID"/>.
/// </summary>
internal static class ProfileDiscoveryTestCases
{
    // CKP_VENDOR_DEFINED: from here up, a vendor's own profile.
    private const ulong VendorDefined = 0x80000000UL;

    // A search for CKO_PROFILE answers cleanly, an empty answer included (the objects are optional), and every
    // profile found has a readable CKA_PROFILE_ID that is a standard one (CKP_BASELINE_PROVIDER to
    // CKP_HKDF_TLS_TOKEN) or vendor-defined, and no profile is listed twice. expected, when given, is the set the
    // token must claim. An unreadable ID fails apart from an unknown one.
    internal static void Assert_Profiles_AreStandardOrVendorDefined(IPkcs11Backend backend, CkpProfile[]? expected = null)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            ulong[] found = ReadProfileIds(session);
            TestContext.Current.SendDiagnosticMessage($"Profiles: [{string.Join(", ", found.Select(Name))}]");

            string[] unknown = [.. found.Where(id => id is (< (ulong)CkpProfile.CKP_BASELINE_PROVIDER or > (ulong)CkpProfile.CKP_HKDF_TLS_TOKEN) and < VendorDefined).Select(Name)];
            Assert.True(unknown.Length == 0, $"Profile objects with an ID that is neither standard nor vendor-defined: {string.Join(", ", unknown)}.");
            Assert.True(found.Distinct().Count() == found.Length, $"A profile is listed twice: [{string.Join(", ", found.Select(Name))}].");
            if (expected is not null)
                Assert.Equal(expected.Select(p => (ulong)p).Order(), found.Order());
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    // On a token that lets the user make one (opencryptoki does), a session CKO_PROFILE object with
    // CKP_BASELINE_PROVIDER is found by its class and ID and reads its ID back.
    internal static void Assert_ProfileObject_IsFoundAndReadsBack(IPkcs11Backend backend)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            using var profileClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PROFILE);
            using var onToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var profileId = new ObjectAttribute(CKA.CKA_PROFILE_ID, (ulong)CkpProfile.CKP_BASELINE_PROVIDER);
            ObjectHandle made = session.CreateObject([profileClass, onToken, profileId]);
            try
            {
                Assert.Contains(made, session.FindAllObjects([profileClass, profileId]));
                using var read = session.GetAttributeValue(made, [CKA.CKA_CLASS, CKA.CKA_PROFILE_ID]);
                Assert.Equal((ulong)CKO.CKO_PROFILE, read[0].GetValueAsUlong());
                Assert.Equal((ulong)CkpProfile.CKP_BASELINE_PROVIDER, read[1].GetValueAsUlong());
            }
            finally { session.DestroyObject(made); }
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    private static ulong[] ReadProfileIds(Pkcs11SessionCore session)
    {
        using var profileClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PROFILE);
        List<ObjectHandle> profiles = session.FindAllObjects([profileClass]);
        var ids = new ulong[profiles.Count];
        for (int i = 0; i < profiles.Count; i++)
        {
            Exception? refusal = Record.Exception(() =>
            {
                using var read = session.GetAttributeValue(profiles[i], [CKA.CKA_PROFILE_ID]);
                ids[i] = read[0].GetValueAsUlong();
            });
            Assert.True(refusal is null, $"The CKA_PROFILE_ID of profile object {profiles[i].ObjectId} cannot be read: {refusal?.Message}");
        }
        return ids;
    }

    private static string Name(ulong id)
        => Enum.IsDefined(typeof(CkpProfile), id) ? ((CkpProfile)id).ToString() : $"0x{id:X}";
}
