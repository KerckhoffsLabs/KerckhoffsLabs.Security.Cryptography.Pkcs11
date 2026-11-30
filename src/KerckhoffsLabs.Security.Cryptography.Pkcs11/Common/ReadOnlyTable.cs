using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

/// <summary>
/// A lookup table filled once and never changed: a private <see cref="Dictionary{TKey, TValue}"/> copied in at
/// construction, read through members that cannot change it. The policy tables are shared by every library in the
/// process, so a caller that could change one would weaken the policy everywhere.
/// </summary>
/// <remarks>
/// It replaces <c>FrozenDictionary</c>: freezing analyses the keys to pick a faster lookup, which pays only for
/// tables read far more than they are built, and the built-in policies build theirs at library load. A plain dictionary
/// is built in one pass and its lookups are as fast for these small tables. The members are sealed, not virtual, so a
/// lookup is a direct call into the dictionary.
/// </remarks>
/// <typeparam name="TKey">The key type.</typeparam>
/// <typeparam name="TValue">The value type.</typeparam>
internal sealed class ReadOnlyTable<TKey, TValue> : IReadOnlyDictionary<TKey, TValue>
    where TKey : notnull
{
    private readonly Dictionary<TKey, TValue> _items;

    /// <summary>A copy of <paramref name="items"/>, compared with <paramref name="comparer"/>.</summary>
    /// <param name="items">The entries; a later change to their source does not reach the table.</param>
    /// <param name="comparer">The key comparer; <see cref="EqualityComparer{T}.Default"/> when <see langword="null"/>.</param>
    internal ReadOnlyTable(IEnumerable<KeyValuePair<TKey, TValue>> items, IEqualityComparer<TKey>? comparer = null)
        => _items = new Dictionary<TKey, TValue>(items, comparer);

    /// <summary>A table with no entries.</summary>
    public static ReadOnlyTable<TKey, TValue> Empty { get; } = new([]);

    /// <inheritdoc/>
    public int Count => _items.Count;

    /// <inheritdoc/>
    public TValue this[TKey key] => _items[key];

    /// <summary>The keys, as a read-only view.</summary>
    public Dictionary<TKey, TValue>.KeyCollection Keys => _items.Keys;

    /// <summary>The values, as a read-only view.</summary>
    public Dictionary<TKey, TValue>.ValueCollection Values => _items.Values;

    IEnumerable<TKey> IReadOnlyDictionary<TKey, TValue>.Keys => _items.Keys;

    IEnumerable<TValue> IReadOnlyDictionary<TKey, TValue>.Values => _items.Values;

    /// <inheritdoc/>
    public bool ContainsKey(TKey key) => _items.ContainsKey(key);

    /// <inheritdoc/>
    public bool TryGetValue(TKey key, [MaybeNullWhen(false)] out TValue value) => _items.TryGetValue(key, out value);

    /// <summary>Enumerates the entries without allocating.</summary>
    /// <returns>The dictionary's struct enumerator.</returns>
    public Dictionary<TKey, TValue>.Enumerator GetEnumerator() => _items.GetEnumerator();

    IEnumerator<KeyValuePair<TKey, TValue>> IEnumerable<KeyValuePair<TKey, TValue>>.GetEnumerator() => _items.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => _items.GetEnumerator();
}

/// <summary>
/// A set filled once and never changed: a private <see cref="HashSet{T}"/> copied in at construction, read through
/// members that cannot change it. As <see cref="ReadOnlyTable{TKey, TValue}"/>, it replaces <c>FrozenSet</c>.
/// </summary>
/// <typeparam name="T">The element type.</typeparam>
[CollectionBuilder(typeof(ReadOnlyHashSet), nameof(ReadOnlyHashSet.Create))]
internal sealed class ReadOnlyHashSet<T> : IReadOnlySet<T>
{
    private readonly HashSet<T> _items;

    /// <summary>A copy of <paramref name="items"/>, compared with <paramref name="comparer"/>.</summary>
    /// <param name="items">The elements; a later change to their source does not reach the set.</param>
    /// <param name="comparer">The comparer; <see cref="EqualityComparer{T}.Default"/> when <see langword="null"/>.</param>
    internal ReadOnlyHashSet(IEnumerable<T> items, IEqualityComparer<T>? comparer = null)
        => _items = new HashSet<T>(items, comparer);

    /// <summary>A set with no elements.</summary>
    public static ReadOnlyHashSet<T> Empty { get; } = new(Array.Empty<T>());

    /// <inheritdoc/>
    public int Count => _items.Count;

    /// <inheritdoc/>
    public bool Contains(T item) => _items.Contains(item);

    /// <inheritdoc/>
    public bool IsProperSubsetOf(IEnumerable<T> other) => _items.IsProperSubsetOf(other);

    /// <inheritdoc/>
    public bool IsProperSupersetOf(IEnumerable<T> other) => _items.IsProperSupersetOf(other);

    /// <inheritdoc/>
    public bool IsSubsetOf(IEnumerable<T> other) => _items.IsSubsetOf(other);

    /// <inheritdoc/>
    public bool IsSupersetOf(IEnumerable<T> other) => _items.IsSupersetOf(other);

    /// <inheritdoc/>
    public bool Overlaps(IEnumerable<T> other) => _items.Overlaps(other);

    /// <inheritdoc/>
    public bool SetEquals(IEnumerable<T> other) => _items.SetEquals(other);

    /// <summary>Enumerates the elements without allocating.</summary>
    /// <returns>The set's struct enumerator.</returns>
    public HashSet<T>.Enumerator GetEnumerator() => _items.GetEnumerator();

    IEnumerator<T> IEnumerable<T>.GetEnumerator() => _items.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => _items.GetEnumerator();
}

/// <summary>Creates <see cref="ReadOnlyHashSet{T}"/>s, inferring the element type as <c>FrozenSet.ToFrozenSet</c> did.</summary>
internal static class ReadOnlyHashSet
{
    /// <summary>A set of <paramref name="items"/>, compared with <paramref name="comparer"/>.</summary>
    /// <typeparam name="T">The element type.</typeparam>
    /// <param name="items">The elements, copied.</param>
    /// <param name="comparer">The comparer; <see cref="EqualityComparer{T}.Default"/> when <see langword="null"/>.</param>
    /// <returns>The set.</returns>
    internal static ReadOnlyHashSet<T> Of<T>(IEnumerable<T> items, IEqualityComparer<T>? comparer = null) => new(items, comparer);

    /// <summary>The set a collection expression (<c>[a, b]</c>, <c>[]</c>) builds.</summary>
    /// <typeparam name="T">The element type.</typeparam>
    /// <param name="items">The elements, copied.</param>
    /// <returns>The set; the shared <see cref="ReadOnlyHashSet{T}.Empty"/> for <c>[]</c>, which allocates nothing.</returns>
    internal static ReadOnlyHashSet<T> Create<T>(ReadOnlySpan<T> items) => items.IsEmpty ? ReadOnlyHashSet<T>.Empty : new(items.ToArray());
}
