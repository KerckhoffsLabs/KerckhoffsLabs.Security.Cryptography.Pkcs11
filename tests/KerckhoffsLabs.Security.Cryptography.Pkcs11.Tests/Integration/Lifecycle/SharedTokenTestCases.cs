using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Lifecycle;

/// <summary>
/// Two processes on one token: this one, through the fixture's library, and a child that <see cref="LifecycleProbe"/>
/// starts over the same module and token store (<see cref="ProbeScenario.ChangeTheToken"/>). A token object is
/// visible to every application with the token open (PKCS#11 v3.2 §4.4), so an object one process makes the other
/// finds, one it destroys the other no longer finds, and a later change by either does not undo the other's. After
/// FreeHSM 2.12.0 (GHSA-4663-8x76-6q6f): each process kept the token as it had read it and wrote that back, so a
/// destroyed object returned and one made elsewhere was lost, every call answering CKR_OK.
/// </summary>
internal static class SharedTokenTestCases
{
    /// <summary>How the child loads the module: its C_Initialize parameters, and the variables it gets on top of this
    /// process's environment.</summary>
    internal sealed record Child(string? ModuleParameters = null, IReadOnlyDictionary<string, string>? Environment = null);

    /// <summary>Runs one <see cref="ProbeScenario.ChangeTheToken"/> change in a child and returns what it reported.</summary>
    internal static IReadOnlyList<string> Change(IPkcs11Backend backend, Child? child, string change, string label,
        IReadOnlyDictionary<string, string>? more = null, IReadOnlyList<byte[]>? pins = null)
    {
        var environment = new Dictionary<string, string>(child?.Environment ?? new Dictionary<string, string>())
        {
            [LifecycleProbeChild.ChangeVariable] = change,
            [LifecycleProbeChild.LabelVariable] = label,
        };
        foreach ((string name, string value) in more ?? new Dictionary<string, string>())
            environment[name] = value;
        ProbeOutcome outcome = LifecycleProbe.Run(backend, ProbeScenario.ChangeTheToken, child?.ModuleParameters, environment: environment, pins: pins);
        LifecycleProbe.Assert_Completes(outcome);
        return outcome.Report;
    }

    // A token object made in a child is found here; then this process makes one of its own, and a second child finds
    // both: this process's write kept the first.
    internal static void Assert_ObjectMadeByAnotherProcess_IsFoundAndKept(IPkcs11Backend backend, Child? child = null)
    {
        if (!backend.SupportsTokenObjects)
            Assert.Skip("The backend's token keeps no token object.");
        string theirs = Label("theirs");
        string ours = Label("ours");
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            Assert.Equal(["created"], Change(backend, child, "create", theirs));
            Assert.True(Count(session, theirs) == 1, "The token object another process made is not found here.");
            CreateTokenObject(session, ours);
            Assert.Equal([$"{theirs}: 1", $"{ours}: 1"], Change(backend, child, "count", $"{theirs};{ours}"));
        }
        finally
        {
            DestroyAll(session, theirs);
            DestroyAll(session, ours);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // A token object this process made is destroyed in a child, and is no longer found here; then this process makes
    // another, and a second child still does not find the first: this process's write did not bring it back.
    internal static void Assert_ObjectDestroyedByAnotherProcess_StaysDestroyed(IPkcs11Backend backend, Child? child = null)
    {
        if (!backend.SupportsTokenObjects)
            Assert.Skip("The backend's token keeps no token object.");
        string destroyed = Label("destroyed");
        string later = Label("later");
        using var session = TestKeys.OpenLoggedInSession(backend);
        try
        {
            CreateTokenObject(session, destroyed);
            Assert.Equal(["destroyed 1"], Change(backend, child, "destroy", destroyed));
            Assert.True(Count(session, destroyed) == 0, "The token object another process destroyed is still found here.");
            CreateTokenObject(session, later);
            Assert.Equal([$"{destroyed}: 0", $"{later}: 1"], Change(backend, child, "count", $"{destroyed};{later}"));
        }
        finally
        {
            DestroyAll(session, destroyed);
            DestroyAll(session, later);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    private static string Label(string what) => $"kl-shared-{what}-{Guid.NewGuid():N}";

    private static void CreateTokenObject(Pkcs11SessionCore session, string label)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, "made by this process"u8);
        _ = session.CreateObject([attrClass, attrToken, attrLabel, attrValue]);
    }

    private static int Count(Pkcs11SessionCore session, string label)
    {
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        return session.FindAllObjects([attrLabel]).Count;
    }

    // Cleanup, in a finally: a module that still lists an object another process destroyed may refuse to destroy it,
    // and that refusal must not hide the assertion that failed.
    private static void DestroyAll(Pkcs11SessionCore session, string label)
    {
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        foreach (ObjectHandle handle in session.FindAllObjects([attrLabel]))
        {
            try
            {
                session.DestroyObject(handle);
            }
            catch (Pkcs11Exception ex)
            {
                TestContext.Current.SendDiagnosticMessage($"Cleanup could not destroy an object labelled '{label}': {ex.Message}");
            }
        }
    }
}
