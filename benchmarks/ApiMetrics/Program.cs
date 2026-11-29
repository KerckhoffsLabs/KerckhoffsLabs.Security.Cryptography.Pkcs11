// System.CommandLine-style API-surface metrics of a compiled assembly, read with MetadataLoadContext
// (nothing is executed or loaded for execution).
//   ApiMetrics <assembly.dll> [<directory with its dependencies>...]
// "public" = visible outside the assembly (public, or nested public inside public types).
// Methods exclude constructors and property/event accessors; operators are counted separately.
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

if (args.Length == 0)
{
    Console.Error.WriteLine("usage: ApiMetrics <assembly.dll> [dependency dirs...]");
    return 2;
}

string target = Path.GetFullPath(args[0]);
var paths = new List<string>(Directory.GetFiles(RuntimeEnvironment.GetRuntimeDirectory(), "*.dll"));
foreach (string dir in args.Skip(1).Append(Path.GetDirectoryName(target)!))
    paths.AddRange(Directory.GetFiles(dir, "*.dll"));
var resolver = new PathAssemblyResolver(paths.Distinct(StringComparer.Ordinal).GroupBy(Path.GetFileName).Select(g => g.First()).Append(target));

using var mlc = new MetadataLoadContext(resolver);
Assembly asm = mlc.LoadFromAssemblyPath(target);
Type[] all = asm.GetTypes();

static bool IsCompilerGenerated(Type t)
    => t.Name.Contains('<') || t.Name.StartsWith("__", StringComparison.Ordinal)
       || t.CustomAttributes.Any(a => a.AttributeType.FullName == typeof(CompilerGeneratedAttribute).FullName)
       || (t.DeclaringType is { } d && IsCompilerGenerated(d));

static string Kind(Type t)
{
    if (t.IsInterface) return "interface";
    if (t.IsEnum) return "enum";
    if (t.IsValueType) return "struct";
    if (t.BaseType?.FullName == "System.MulticastDelegate") return "delegate";
    return "class";
}

Type[] pub = all.Where(t => t.IsVisible).ToArray();
Type[] nonPub = all.Where(t => !t.IsVisible).ToArray();
Type[] nonPubUser = nonPub.Where(t => !IsCompilerGenerated(t)).ToArray();

const BindingFlags Declared = BindingFlags.DeclaredOnly | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
int methods = 0, operators = 0, ctors = 0, properties = 0, events = 0, fields = 0, enumMembers = 0;
int protectedMethods = 0;
foreach (Type t in pub)
{
    if (t.IsEnum)
    {
        enumMembers += t.GetFields(BindingFlags.Public | BindingFlags.Static).Length;
        continue;
    }
    MethodInfo[] declared = t.GetMethods(Declared).Where(m => !IsAccessor(m)).ToArray();
    int declaredOperators = declared.Count(IsOperator);
    operators += declaredOperators;
    methods += declared.Length - declaredOperators;
    if (!t.IsSealed && !t.IsInterface)
        protectedMethods += t.GetMethods(BindingFlags.DeclaredOnly | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static)
            .Count(m => (m.IsFamily || m.IsFamilyOrAssembly) && !m.IsSpecialName);
    ctors += t.GetConstructors(BindingFlags.Public | BindingFlags.Instance).Length;
    properties += t.GetProperties(Declared).Length;
    events += t.GetEvents(Declared).Length;
    fields += t.GetFields(Declared).Length;
}

var byKind = pub.GroupBy(Kind).ToDictionary(g => g.Key, g => g.Count());
int K(string k) => byKind.TryGetValue(k, out int n) ? n : 0;

Console.WriteLine($"Assembly: {Path.GetFileName(target)}  ({new FileInfo(target).Length:N0} bytes = {new FileInfo(target).Length / 1024.0:F1} KB)");
Console.WriteLine($"Public namespaces:            {pub.Select(t => t.Namespace).Distinct().Count()}  [{string.Join(", ", pub.Select(t => t.Namespace).Distinct().Order())}]");
Console.WriteLine($"Public types:                 {pub.Length}");
Console.WriteLine($"  interfaces:                 {K("interface")}  [{string.Join(", ", pub.Where(t => t.IsInterface).Select(t => t.Name))}]");
Console.WriteLine($"  classes (non-delegate):     {K("class")}");
Console.WriteLine($"  structs (non-enum):         {K("struct")}");
Console.WriteLine($"  classes + structs:          {K("class") + K("struct")}");
Console.WriteLine($"  enums:                      {K("enum")}  ({enumMembers} members)");
Console.WriteLine($"  delegates:                  {K("delegate")}  [{string.Join(", ", pub.Where(t => Kind(t) == "delegate").Select(t => t.Name))}]");
Console.WriteLine($"Public methods (no ctors/accessors/operators): {methods}");
Console.WriteLine($"Public operators:             {operators}");
Console.WriteLine($"Public constructors:          {ctors}");
Console.WriteLine($"Public properties:            {properties}");
Console.WriteLine($"Public events:                {events}");
Console.WriteLine($"Public fields (incl. consts): {fields}");
Console.WriteLine($"Protected methods on unsealed public types: {protectedMethods}");
Console.WriteLine($"Non-public types:             {nonPub.Length}  (excluding compiler-generated: {nonPubUser.Length})");
Console.WriteLine($"Total types:                  {all.Length}  (excluding compiler-generated: {all.Count(t => !IsCompilerGenerated(t))})");
Console.WriteLine($"Generic type definitions:     {all.Count(t => t.IsGenericTypeDefinition)}");
Console.WriteLine($"Referenced assemblies:        {asm.GetReferencedAssemblies().Length}  [{string.Join(", ", asm.GetReferencedAssemblies().Select(a => a.Name).Order())}]");
Console.WriteLine();
Console.WriteLine("Public types by namespace:");
foreach (var g in pub.GroupBy(t => t.Namespace).OrderBy(g => g.Key))
    Console.WriteLine($"  {g.Key}: {g.Count()} ({string.Join(", ", g.GroupBy(Kind).Select(k => $"{k.Key} {k.Count()}"))})");
Console.WriteLine();
Console.WriteLine("Non-public (non-compiler-generated) types by namespace:");
foreach (var g in nonPubUser.GroupBy(t => t.Namespace).OrderBy(g => g.Key))
    Console.WriteLine($"  {g.Key}: {g.Count()}");
return 0;

// Property and event accessors, which the metrics count as their property or event, not as methods.
static bool IsAccessor(MethodInfo m)
    => m.IsSpecialName && (m.Name.StartsWith("get_") || m.Name.StartsWith("set_") || m.Name.StartsWith("add_") || m.Name.StartsWith("remove_"));

static bool IsOperator(MethodInfo m) => m.IsSpecialName && m.Name.StartsWith("op_");
