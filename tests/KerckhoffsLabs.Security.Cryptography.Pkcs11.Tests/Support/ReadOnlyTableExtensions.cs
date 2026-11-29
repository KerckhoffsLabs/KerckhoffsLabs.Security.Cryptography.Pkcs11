using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;

/// <summary>
/// Builds the library's <see cref="ReadOnlyTable{TKey, TValue}"/> and <see cref="ReadOnlyHashSet{T}"/> from a sequence,
/// for tests that assemble a policy catalogue or a check by hand (the library builds them in one place each).
/// </summary>
internal static class ReadOnlyTableExtensions
{
    public static ReadOnlyTable<TKey, TValue> ToReadOnlyTable<TKey, TValue>(
        this IEnumerable<KeyValuePair<TKey, TValue>> items, IEqualityComparer<TKey>? comparer = null)
        where TKey : notnull
        => new(items, comparer);

    public static ReadOnlyTable<TKey, TValue> ToReadOnlyTable<TSource, TKey, TValue>(
        this IEnumerable<TSource> items, Func<TSource, TKey> key, Func<TSource, TValue> value, IEqualityComparer<TKey>? comparer = null)
        where TKey : notnull
        => new(items.Select(i => KeyValuePair.Create(key(i), value(i))), comparer);

    public static ReadOnlyHashSet<T> ToReadOnlyHashSet<T>(this IEnumerable<T> items, IEqualityComparer<T>? comparer = null)
        => new(items, comparer);
}
