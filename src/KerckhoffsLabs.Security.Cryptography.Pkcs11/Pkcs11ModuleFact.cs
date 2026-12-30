namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>One resolved fact of <see cref="Pkcs11Library.EffectiveModuleBehavior"/>: its value and where it came from.</summary>
/// <typeparam name="T">The fact's type.</typeparam>
/// <param name="Value">The value, or <see langword="default"/> when <see cref="Source"/> is <see cref="Pkcs11ModuleBehaviorSource.Unresolved"/>.</param>
/// <param name="Source">Whether the value was set, detected or learned, or is not known yet.</param>
public readonly record struct Pkcs11ModuleFact<T>(T Value, Pkcs11ModuleBehaviorSource Source)
{
    /// <summary>Whether the fact is known: <see cref="Source"/> is not <see cref="Pkcs11ModuleBehaviorSource.Unresolved"/>.</summary>
    public bool IsResolved => Source != Pkcs11ModuleBehaviorSource.Unresolved;
}
