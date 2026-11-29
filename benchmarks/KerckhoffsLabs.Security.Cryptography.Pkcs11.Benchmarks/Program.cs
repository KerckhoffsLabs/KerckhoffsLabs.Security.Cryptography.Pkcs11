using System.Reflection;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks;

// Run in Release, never under a debugger:
//   benchmarks/run-benchmarks.sh --filter '*Noop_SignVerify*'
// Classes come in pairs: Noop_* (benchmarks/noop-module, pure wrapper overhead, Default job unless the
// class says otherwise) and SoftHsm_* (SoftHSMv2 on a throwaway token, MediumRun/ShortRun as attributed).
//   --smoke [substring]  runs every benchmark method once per [Params] combination (setup sanity only).
public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--smoke")
            return Smoke(args.Length > 1 ? args[1] : "", countCalls: false);
        if (args.Length > 0 && args[0] == "--calls")
            return Smoke(args.Length > 1 ? args[1] : "Noop_", countCalls: true);
        BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
        return 0;
    }

    private static int Smoke(string filter, bool countCalls)
    {
        int failures = 0;
        var types = typeof(Program).Assembly.GetTypes()
            .Where(t => !t.IsAbstract && t.GetMethods().Any(m => m.GetCustomAttribute<BenchmarkAttribute>() != null))
            .Where(t => t.FullName!.Contains(filter, StringComparison.Ordinal));
        foreach (Type type in types)
        {
            var paramProps = type.GetProperties().Where(p => p.GetCustomAttribute<ParamsAttribute>() != null).ToArray();
            IEnumerable<object?[]> combos = [[]];
            foreach (var p in paramProps)
            {
                object?[] values = p.GetCustomAttribute<ParamsAttribute>()!.Values;
                combos = combos.SelectMany(c => values.Select(v => c.Append(v).ToArray()));
            }
            foreach (object?[] combo in combos)
            {
                string label = $"{type.Name}({string.Join(",", combo)})";
                object instance = Activator.CreateInstance(type)!;
                for (int i = 0; i < paramProps.Length; i++) paramProps[i].SetValue(instance, combo[i]);
                try
                {
                    Invoke<GlobalSetupAttribute>(instance);
                    foreach (var m in type.GetMethods().Where(m => m.GetCustomAttribute<BenchmarkAttribute>() != null))
                    {
                        var sw = System.Diagnostics.Stopwatch.StartNew();
                        object? r = m.Invoke(instance, null);
                        if (!countCalls)
                        {
                            Console.WriteLine($"  ok   {label}.{m.Name} -> {r} ({sw.Elapsed.TotalMilliseconds:F3} ms)");
                            continue;
                        }
                        const int K = 4;
                        Infrastructure.NoopCallCounter.Reset();
                        Infrastructure.NoopCallCounter.Enable(true);
                        for (int k = 0; k < K; k++) m.Invoke(instance, null);
                        Infrastructure.NoopCallCounter.Enable(false);
                        ulong[] c = Infrastructure.NoopCallCounter.Snapshot();
                        ulong total = 0;
                        var parts = new List<string>();
                        for (int i = 0; i < c.Length; i++)
                            if (c[i] > 0) { total += c[i]; parts.Add($"{Infrastructure.NoopCallCounter.Names[i]} {c[i] / (double)K:0.##}"); }
                        Console.WriteLine($"| {label}.{m.Name} | {total / (double)K:0.##} | {string.Join(", ", parts)} |");
                    }
                }
                catch (TargetInvocationException ex)
                {
                    // Every setup and benchmark runs through reflection, which wraps what it throws.
                    failures++;
                    Console.WriteLine($"  FAIL {label}: {ex.InnerException ?? ex}");
                }
                finally
                {
                    try { Invoke<GlobalCleanupAttribute>(instance); }
                    catch (TargetInvocationException ex) { Console.WriteLine($"  cleanup FAIL {label}: {ex.InnerException ?? ex}"); failures++; }
                }
            }
        }
        Console.WriteLine(failures == 0 ? "SMOKE OK" : $"SMOKE FAILURES: {failures}");
        return failures == 0 ? 0 : 1;
    }

    private static void Invoke<TAttribute>(object instance) where TAttribute : Attribute
    {
        foreach (var m in instance.GetType().GetMethods().Where(m => m.GetCustomAttribute<TAttribute>() != null))
            m.Invoke(instance, null);
    }
}
