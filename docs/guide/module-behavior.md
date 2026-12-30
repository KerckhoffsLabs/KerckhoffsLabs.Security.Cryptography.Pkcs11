# Modules that depart from the standard

PKCS#11 modules disagree in places the standard leaves ambiguous, or where a module reads a field its own way. The
library works around each such difference in one place, `Pkcs11ModuleBehavior`, and decides every fact in the same
order:

1. **Explicit**: what you set through `Pkcs11LibraryOptions.ModuleBehavior`. It always wins, and the library then
   neither detects nor learns that fact.
2. **Detected**: what the module's binding or identity says: the interface it was bound through
   (`Pkcs11Library.InterfaceVersion`), the manufacturer and version a slot reports in `C_GetSlotInfo`, the Cryptoki
   version in `C_GetInfo`.
3. **Learned**: what only a call can show. The library makes the conventional call first and, on a refusal the
   module reports before it has used the call's input, the other form, then keeps the answer for the life of the
   `Pkcs11Library`.

The facts:

| Fact | Unset | Why it varies |
|---|---|---|
| `MaximumInterfaceVersion` | the newest interface the module offers, up to v3.2 | a module whose newer function table is broken |
| `Pbkdf2ParametersLayout` | detected per slot | v2.40 defined `CK_PKCS5_PBKD2_PARAMS` with a pointer for the password length, later corrected; NSS softoken reads the original until 3.114 |
| `GcmSendsIvBits` | detected from the interface bound | v2.40's `CK_GCM_PARAMS` was ambiguous about `ulIvBits`; a module that reads the five-field form dereferences it |
| `ChaCha20Poly1305NonceLengthInBits` | learned at the first single-part call | the v3.2 text says bits; most modules read bytes |
| `MlKemDecapsulateTemplateIncludesValueLen` | learned at the first decapsulation | SoftHSM refuses `CKA_VALUE_LEN` on the decapsulated key as read-only; opencryptoki requires it |
| `DecryptWantsInputSizedOutput` | learned per slot and mechanism | some modules size an AEAD decryption's output from its input |

## Setting a fact

Set a fact only for a module whose documentation or observed behaviour calls for it. Several of them decide the
layout of a mechanism parameter, and a module given the wrong one can crash the process or derive or encrypt with
other values than yours, without an error. The library logs a warning when a library is loaded with
`Pbkdf2ParametersLayout`, `GcmSendsIvBits`, `ChaCha20Poly1305NonceLengthInBits` or
`MlKemDecapsulateTemplateIncludesValueLen` set.

```csharp
var options = new Pkcs11LibraryOptions
{
    // This HSM's documentation says ulNonceLen is in bits: skip the probe and its failed C_EncryptInit, which
    // shows in the HSM's audit log.
    ModuleBehavior = new Pkcs11ModuleBehavior { ChaCha20Poly1305NonceLengthInBits = true },
};
using var library = Pkcs11Library.Load(modulePath, options);
```

`Pkcs11LibraryOptions.Pbkdf2ParametersLayout` and `Pkcs11LibraryOptions.MaximumInterfaceVersion` are shorthands for
the same two facts of `ModuleBehavior`; both forms of one fact must agree. The settings apply to the
`Pkcs11Library` they are loaded with: another load of the same module resolves its own.

## Seeing what was decided

`Pkcs11Library.EffectiveModuleBehavior` is a snapshot of what each fact has resolved to so far, and where it came
from (`Pkcs11ModuleBehaviorSource.Explicit`, `Detected` or `Learned`, or `Unresolved` until the call that decides
it has been made):

```csharp
Pkcs11EffectiveModuleBehavior behavior = library.EffectiveModuleBehavior;
Console.WriteLine(behavior.ChaCha20Poly1305NonceLengthInBits);   // Pkcs11ModuleFact { Value = True, Source = Learned }
Console.WriteLine(behavior.GetPbkdf2ParametersLayout(slotId));    // decided per slot
```

The library also logs each fact it learns, once, at `Information`, under the `KerckhoffsLabs.Security.Cryptography.Pkcs11`
category, so the question "why did this call go differently on that HSM" can be answered from the logs.

## What the tested modules resolve to

The test suite declares, for every module it runs against, what the library detects and learns there, and fails
when a module stops behaving so: a vendor fix shows up as a failing test rather than as a workaround that goes on
silently. This table is generated from those declarations. A dash is a fact the module leaves unresolved: it does
not list the mechanism, or runs it only through the v3.0 message API, which the fact does not concern.

<!-- BEGIN GENERATED: module-behavior matrix (ModuleBehaviorDocsAreCurrentTests) -->

| Module | `CK_GCM_PARAMS.ulIvBits` | ChaCha20-Poly1305 `ulNonceLen` | ML-KEM decapsulated key's `CKA_VALUE_LEN` | AES-GCM `C_Decrypt` output buffer | `CKM_PKCS5_PBKD2` parameter |
|---|---|---|---|---|---|
| BouncyHSM | IV length in bits | bytes | given | — | — |
| Craton HSM | 0 | — | — | — | — |
| FreeHSM | IV length in bits | bytes | given | — | `CK_PKCS5_PBKD2_PARAMS2` |
| Kryoptic | IV length in bits | bytes | given | — | `CK_PKCS5_PBKD2_PARAMS2` |
| NSS softoken | IV length in bits | bytes | given | — | `CK_PKCS5_PBKD2_PARAMS2` |
| NSS softoken 3.51 | 0 | — | — | — | `CK_PKCS5_PBKD2_PARAMS` |
| opencryptoki (soft token) | IV length in bits | — | given | — | — |
| SoftHSMv2 | IV length in bits | bits | given | input-sized | — |
| SoftHSM 2.5 | 0 | — | — | input-sized | — |
| tpm2-pkcs11 | IV length in bits | — | — | — | — |
| wolfPKCS11 | IV length in bits | — | given | — | `CK_PKCS5_PBKD2_PARAMS2` |

<!-- END GENERATED: module-behavior matrix -->
