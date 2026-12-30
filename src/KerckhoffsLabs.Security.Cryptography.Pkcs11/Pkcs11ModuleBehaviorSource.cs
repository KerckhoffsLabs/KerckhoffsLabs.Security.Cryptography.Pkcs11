namespace KerckhoffsLabs.Security.Cryptography.Pkcs11;

/// <summary>Where a <see cref="Pkcs11ModuleFact{T}"/> of <see cref="Pkcs11Library.EffectiveModuleBehavior"/> came from.</summary>
public enum Pkcs11ModuleBehaviorSource
{
    /// <summary>Not known yet: the call that learns or detects it has not been made, and it was not set.</summary>
    Unresolved = 0,

    /// <summary>Set through <see cref="Pkcs11LibraryOptions.ModuleBehavior"/>, and used as given.</summary>
    Explicit,

    /// <summary>Worked out from the module's binding or identity: the interface bound, <c>C_GetSlotInfo</c> or <c>C_GetInfo</c>.</summary>
    Detected,

    /// <summary>Learned from how the module answered a call, and kept for the life of the <see cref="Pkcs11Library"/>.</summary>
    Learned,
}
