using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.CompilerServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests;

/// <summary>
/// Read-only access to <see cref="UnmanagedMemory"/>'s registry of live blocks (address and size), for
/// tests that check what the library lends a module: a pointer it builds into a structure must lie in a
/// live block, with its stated length inside that block.
/// </summary>
/// <remarks>
/// <para>
/// The registry is private, and reached here by reflection, so that the library ships no lookup or view
/// of it: <see cref="UnmanagedMemory.Free"/> zeroizes each block by the size recorded there, so nothing
/// outside <see cref="UnmanagedMemory"/> should be able to reach the dictionary, let alone change it. This
/// class only enumerates it.
/// </para>
/// <para>
/// The field is looked up by name and type. If <see cref="UnmanagedMemory"/> is refactored, every use fails
/// with a message naming what is missing, rather than the bounds checks passing without checking anything.
/// </para>
/// <para>
/// A <see cref="MechanismParameterScope"/> carves a call's parameters out of one chunk, so the chunk is the
/// live block and an overrun from one carve into the next would stay inside it. The scope records each
/// carve's start and requested size in a registry of its own, off unless something turns it on; this class
/// turns it on as the test assembly loads, before any scope exists, and looks a carve up before a block.
/// </para>
/// </remarks>
internal static class LiveAllocations
{
    private const string RegistryField = "_allocations";
    private const string CarvesField = "s_carves";

    private static readonly Lazy<ConcurrentDictionary<IntPtr, int>> s_registry = new(FindRegistry);
    private static ConcurrentDictionary<IntPtr, int> s_carves = null!;

    /// <summary>Turns on the record of carves for the whole test run, as the assembly loads.</summary>
    [ModuleInitializer]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "CA2255:The 'ModuleInitializer' attribute should not be used in libraries",
        Justification = "A test assembly, not a library: every scope must record its carves from the first one on, or a bounds check made during it would not see them.")]
    internal static void RecordCarves()
    {
        FieldInfo field = typeof(MechanismParameterScope).GetField(CarvesField, BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException(
                $"{nameof(MechanismParameterScope)} has no private static field '{CarvesField}': update {nameof(LiveAllocations)} to its record of carves.");
        if (field.FieldType != typeof(ConcurrentDictionary<IntPtr, int>))
            throw new InvalidOperationException(
                $"{nameof(MechanismParameterScope)}.{CarvesField} is a {field.FieldType}, not the ConcurrentDictionary<IntPtr, int> {nameof(LiveAllocations)} writes.");
        s_carves = new ConcurrentDictionary<IntPtr, int>();
        field.SetValue(null, s_carves);
    }

    private static ConcurrentDictionary<IntPtr, int> FindRegistry()
    {
        FieldInfo field = typeof(UnmanagedMemory).GetField(RegistryField, BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException(
                $"{nameof(UnmanagedMemory)} has no private static field '{RegistryField}': update {nameof(LiveAllocations)} to its allocation registry.");
        return field.GetValue(null) as ConcurrentDictionary<IntPtr, int>
            ?? throw new InvalidOperationException(
                $"{nameof(UnmanagedMemory)}.{RegistryField} is a {field.FieldType}, not the ConcurrentDictionary<IntPtr, int> {nameof(LiveAllocations)} reads.");
    }

    /// <summary>
    /// Finds the live block that holds <paramref name="address"/>: the start and size of a carve, or else of
    /// an allocation, not yet freed whose bytes include it (a zero-size block holds only its own address). A
    /// linear scan; a block freed concurrently may or may not be found.
    /// </summary>
    /// <returns><see langword="false"/> when no live block holds the address.</returns>
    public static bool TryFind(IntPtr address, out IntPtr start, out int size)
        => TryFindIn(s_carves, address, out start, out size) || TryFindIn(s_registry.Value, address, out start, out size);

    /// <summary>
    /// Finds the live <see cref="UnmanagedMemory"/> allocation that holds <paramref name="address"/>, ignoring
    /// carves: for a carved pointer, the chunk it was carved from.
    /// </summary>
    public static bool TryFindAllocation(IntPtr address, out IntPtr start, out int size)
        => TryFindIn(s_registry.Value, address, out start, out size);

    private static bool TryFindIn(ConcurrentDictionary<IntPtr, int> blocks, IntPtr address, out IntPtr start, out int size)
    {
        foreach ((IntPtr block, int length) in blocks)
        {
            if ((nuint)address >= (nuint)block && (nuint)address - (nuint)block < (nuint)Math.Max(length, 1))
            {
                start = block;
                size = length;
                return true;
            }
        }

        start = IntPtr.Zero;
        size = 0;
        return false;
    }
}
