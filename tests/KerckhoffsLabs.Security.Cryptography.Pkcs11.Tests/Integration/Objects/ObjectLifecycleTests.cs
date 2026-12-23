using System.Text;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Objects;

/// <summary>Real backends only: create a data object, find it by label, destroy it.</summary>
internal static class ObjectLifecycleTestCases
{
    internal static void Assert_CreateFindDestroy_DataObject(IPkcs11Backend backend)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            string label = "phase-4a-test-" + Guid.NewGuid().ToString("N");
            byte[] value = Encoding.UTF8.GetBytes("phase-4a object lifecycle");

            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value);
            var template = new List<ObjectAttribute> { attrClass, attrToken, attrLabel, attrValue };

            ObjectHandle created = session.CreateObject(template);
            try
            {
                // Find it back by label.
                using var findClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
                using var findLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
                var found = session.FindAllObjects([findClass, findLabel]);
                var obj = Assert.Single(found);

                // GetAttributeValue retrieves the value.
                using var attrs = session.GetAttributeValue(obj, [CKA.CKA_VALUE]);
                var attr = Assert.Single(attrs);
                Assert.Equal(value, attr.GetValueAsByteArray());
            }
            finally
            {
                session.DestroyObject(created);
            }

            // After destroy, the same Find returns empty.
            {
                using var verifyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
                using var verifyLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
                var afterDestroy = session.FindAllObjects([verifyClass, verifyLabel]);
                Assert.Empty(afterDestroy);
            }
        }
        finally
        {
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // A handle names one live object: destroying the lowest-handled of three objects and creating another must not
    // hand out a survivor's handle, and each object stays findable, readable and destroyable on its own.
    // tpm2-pkcs11 before 088f306 (tpm2-software/tpm2-pkcs11#931) numbered new objects as if the token's lowest
    // handle were never freed, so once it was (here, on a token holding no older object) a new object took a
    // survivor's handle.
    internal static void Assert_DestroyingALowHandle_DoesNotAliasANewObject(IPkcs11Backend backend)
    {
        using var session = TestKeys.OpenLoggedInSession(backend);
        string prefix = "kl-handle-reuse-" + Guid.NewGuid().ToString("N") + "-";
        var live = new Dictionary<string, ObjectHandle>();
        try
        {
            foreach (string name in new[] { "a", "b", "c" })
                live[name] = CreateData(session, prefix + name);

            string lowest = live.MinBy(pair => pair.Value.ObjectId).Key;
            session.DestroyObject(live[lowest]);
            live.Remove(lowest);

            ObjectHandle fresh = CreateData(session, prefix + "d");
            Assert.False(live.Values.Any(h => h.ObjectId == fresh.ObjectId), $"The new object got handle {fresh.ObjectId}, which a live object has.");
            live["d"] = fresh;

            foreach ((string name, ObjectHandle handle) in live)
                AssertIsItsOwn(session, prefix + name, handle);

            // Destroying the new object leaves the survivors in place.
            session.DestroyObject(fresh);
            live.Remove("d");
            foreach ((string name, ObjectHandle handle) in live)
                AssertIsItsOwn(session, prefix + name, handle);
        }
        finally
        {
            foreach (ObjectHandle handle in live.Values)
                session.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, session);
        }

        static ObjectHandle CreateData(Pkcs11SessionCore session, string label)
        {
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, Encoding.UTF8.GetBytes(label));
            return session.CreateObject([attrClass, attrToken, attrLabel, attrValue]);
        }

        static void AssertIsItsOwn(Pkcs11SessionCore session, string label, ObjectHandle handle)
        {
            using var findClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var findLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            Assert.Equal([handle.ObjectId], session.FindAllObjects([findClass, findLabel]).Select(h => h.ObjectId));
            using var attrs = session.GetAttributeValue(handle, [CKA.CKA_LABEL, CKA.CKA_VALUE]);
            Assert.Equal(label, attrs[0].GetValueAsString());
            Assert.Equal(Encoding.UTF8.GetBytes(label), attrs[1].GetValueAsByteArray());
        }
    }
}
