using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.CompilerServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.ModuleBehavior;

/// <summary>
/// Keeps <see cref="ModuleBehaviorState"/> the one home of vendor-quirk caches: a <see cref="ConcurrentDictionary{TKey, TValue}"/>
/// or <see cref="ConditionalWeakTable{TKey, TValue}"/> field anywhere else in the library is the shape a new ad-hoc quirk
/// cache takes, and fails here until it moves into the state or is listed below with the reason it is no quirk.
/// </summary>
public sealed class ModuleBehaviorHomeTests
{
    // Concurrent tables that hold no fact about how a module behaves, each with what it holds instead.
    private static readonly Dictionary<string, string> NotQuirks = new(StringComparer.Ordinal)
    {
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.UnmanagedMemory._allocations"] = "the library's own unmanaged allocations, for leak accounting",
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.MechanismParameterScope.s_carves"] = "parameter-block carves a test records",
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.Pkcs11ModuleHandle.s_durable"] = "per-module state that outlives a load (logins, refused PINs)",
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.Pkcs11ModuleHandle+Loads.Shared"] = "per-module state shared by the loads of the module",
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal.TokenLoginRegistry+RefusedPinsBySlot._slots"] = "PINs a token refused, per slot",
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal.Pkcs11SessionCore._exportsWarned"] = "policies already warned of an export",
        ["KerckhoffsLabs.Security.Cryptography.Pkcs11.Pkcs11SessionPool._prototypes"] = "the pool's per-key prototypes",
    };

    [Fact]
    public void QuirkCaches_LiveOnlyInModuleBehaviorState()
    {
        Type[] tables = [typeof(ConcurrentDictionary<,>), typeof(ConditionalWeakTable<,>)];
        List<string> found = [];
        foreach (Type type in typeof(Pkcs11Library).Assembly.GetTypes())
        {
            if (type == typeof(ModuleBehaviorState))
                continue;
            foreach (FieldInfo field in type.GetFields(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public
                         | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            {
                if (field.FieldType.IsGenericType && tables.Contains(field.FieldType.GetGenericTypeDefinition()))
                    found.Add($"{type.FullName}.{field.Name}");
            }
        }

        string[] unlisted = [.. found.Where(name => !NotQuirks.ContainsKey(name))];
        Assert.True(unlisted.Length == 0, "A concurrent table outside ModuleBehaviorState: " + string.Join(", ", unlisted));
        string[] gone = [.. NotQuirks.Keys.Where(name => !found.Contains(name))];
        Assert.True(gone.Length == 0, "Listed but no longer there: " + string.Join(", ", gone));
    }
}
