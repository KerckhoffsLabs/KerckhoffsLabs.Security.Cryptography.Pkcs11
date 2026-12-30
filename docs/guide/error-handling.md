# Handling errors

A failed PKCS#11 call throws a `Pkcs11Exception`. Like every exception the library throws for a failure of the
token, the module or a policy, it derives from `System.Security.Cryptography.CryptographicException`, so code written
against the BCL shapes (`RSA`, `ECDsa`, `AesGcm`) catches it where it already catches everything else. This page
shows how to tell failures apart when you need to: by type, by category, by trait, or by the raw code.

The examples use the namespaces `KerckhoffsLabs.Security.Cryptography.Pkcs11`, `.Common` and `.Exceptions`.

## What an exception carries

| Member | What it is |
|---|---|
| `ReturnValue` | The raw `CKR` code the module returned, when `Origin` is `Module`. When `Origin` is `Library`, see below. Vendor-defined codes are kept as they came. |
| `Origin` | Who decided the call failed (`Pkcs11ErrorOrigin`): the `Module`, or the `Library` on its own knowledge. |
| `Method` | The PKCS#11 function that returned it, such as `C_SignInit`. |
| `Category` | What the code is about (`Pkcs11ErrorCategory`): the key, the template, the session, the token, and so on. |
| `Traits` | What the code implies for your next step (`Pkcs11ErrorTraits`): retry, open a new session, log in again. |
| `Message` | The function, the code and, where the code's name does not say it all, a likely cause or what to do, such as `PKCS#11 method C_SignInit returned CKR_KEY_TYPE_INCONSISTENT: the key's type is not one the mechanism accepts.` |

Every code PKCS#11 v3.2 defines has a category and traits. A vendor-defined code, or one newer than the library, is
`Pkcs11ErrorCategory.Unclassified` with no trait, and its message gives the code in hex, the form vendor
documentation uses.

## Who raised it: `Origin`

Most exceptions relay a module's answer: `Origin` is `Pkcs11ErrorOrigin.Module`, and `ReturnValue` is the code the
module returned. Some failures are found by the library itself, and `Origin` is `Pkcs11ErrorOrigin.Library`. Then no
module call returned `ReturnValue` for this call, and the code means something else:

| Raised by the library | `ReturnValue` |
|---|---|
| A call PKCS#11 forbids in a state the library knows, refused before the module (a second login, a read-only session for `C_SetPIN`, `C_InitToken` with sessions open), or a PIN the token refused before, not sent again | The code the module would have answered, such as `CKR_USER_ALREADY_LOGGED_IN` or `CKR_PIN_INCORRECT` |
| `Pkcs11LoginEndedException`: a login that has ended | `CKR_USER_NOT_LOGGED_IN`, the code the module would answer |
| `Pkcs11ContextAuthenticationException`: a context login that cannot be made | `CKR_USER_NOT_LOGGED_IN`, the code the module would answer |
| `Pkcs11ForeignLoginException`: a login held outside this library | The module's answer the conclusion rests on, `CKR_USER_ALREADY_LOGGED_IN` or `CKR_USER_ANOTHER_ALREADY_LOGGED_IN` |
| `Pkcs11ObjectNotFoundException`, `Pkcs11AmbiguousObjectException`, `Pkcs11AmbiguousTokenException`: a lookup that matched no object, or several | `CKR_OK`: every call succeeded |
| `Pkcs11NotSupportedException` with `RequiredApi` set: a function the interface the module was bound through does not have, refused before the module (see [below](#a-function-the-module-was-not-bound-with)) | `CKR_FUNCTION_NOT_SUPPORTED`, the code the module would answer |
| An attribute the module reported unreadable, or a value no key can have, found while reading a key | The code that names it, such as `CKR_ATTRIBUTE_SENSITIVE` |

So when you log or report what a module did, print `ReturnValue` as its answer only for `Origin == Module`:

```csharp
catch (Pkcs11Exception ex)
{
    if (ex.Origin == Pkcs11ErrorOrigin.Module)
        logger.LogError("{Method} returned {Code}", ex.Method, ex.ReturnValue);
    else
        logger.LogError("Refused by the library ({Category}): {Message}", ex.Category, ex.Message);
    throw;
}
```

## A module that breaks its contract

`Pkcs11ModuleContractException` is raised when the module answers `CKR_OK` but gets its output wrong: it reports a
length it cannot have written, or an output whose length the mechanism fixes (a ciphertext, a signature, a MAC, a
wrapped key, a derived or shared secret) comes back longer or shorter. The output is refused rather than truncated or
padded, and whatever was copied to your buffer is cleared. `Origin` is `Module`, `ReturnValue` is `CKR_OK` (what the
module returned), and `Category` is `General`. The BCL-shaped adapters (`AesGcmPkcs11`, `HMACPkcs11`, `MLDsaPkcs11`
and the rest) raise it too, and it is a `CryptographicException`, so a `catch (CryptographicException)` written
against `AesGcm` catches it.

It is a fault of the module, not of your call, and retrying does not help. It is the exception to attach to a report
to the module's vendor: `Method` names the function, the message gives both lengths, and `Pkcs11Library.GetInfo()`
gives the module's manufacturer and library version.

## Catching by type

The exception types stand for the categories callers most often catch:

| Type | Category | Typical codes |
|---|---|---|
| `Pkcs11AuthenticationException` | `Authentication` | `CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, `CKR_USER_NOT_LOGGED_IN` |
| `Pkcs11SessionException` | `Session` | `CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_COUNT`, `CKR_SESSION_READ_ONLY` |
| `Pkcs11TokenException` | `Token` | `CKR_TOKEN_NOT_PRESENT`, `CKR_DEVICE_REMOVED`, `CKR_TOKEN_NOT_INITIALIZED` |
| `Pkcs11MechanismException` | `Mechanism` | `CKR_MECHANISM_INVALID`, `CKR_MECHANISM_PARAM_INVALID`, `CKR_KEY_FUNCTION_NOT_PERMITTED` |
| `Pkcs11KeyException` | `Key` | `CKR_KEY_TYPE_INCONSISTENT`, `CKR_KEY_SIZE_RANGE`, `CKR_KEY_UNEXTRACTABLE`, `CKR_WRAPPED_KEY_INVALID` |
| `Pkcs11TemplateException` | `Template` | `CKR_TEMPLATE_INCOMPLETE`, `CKR_TEMPLATE_INCONSISTENT`, `CKR_ATTRIBUTE_VALUE_INVALID` |
| `Pkcs11ObjectException` | `Object` | `CKR_OBJECT_HANDLE_INVALID`, `CKR_KEY_HANDLE_INVALID`, `CKR_ATTRIBUTE_SENSITIVE` |
| `Pkcs11ArgumentException` | `Argument` | `CKR_ARGUMENTS_BAD`, `CKR_DATA_LEN_RANGE`, `CKR_BUFFER_TOO_SMALL` |
| `Pkcs11NotSupportedException` | `NotSupported` | `CKR_FUNCTION_NOT_SUPPORTED`, `CKR_CURVE_NOT_SUPPORTED`, `CKR_PARAMETER_SET_NOT_SUPPORTED`, `CKR_OPERATION_NOT_VALIDATED` |
| `Pkcs11UnclassifiedException` | the others | see below |

`Pkcs11TemplateException` derives from `Pkcs11ObjectException`, so a `catch (Pkcs11ObjectException)` catches
template errors too. The library raises a few types of its own, for its login model, lookups and modules that break
their contract: `Pkcs11LoginEndedException`, `Pkcs11ForeignLoginException` and `Pkcs11ContextAuthenticationException`
(all `Pkcs11AuthenticationException`s), `Pkcs11ObjectNotFoundException` and `Pkcs11AmbiguousObjectException` (both
`Pkcs11ObjectException`s), `Pkcs11AmbiguousTokenException`, and `Pkcs11ModuleContractException`.

The remaining categories have no type of their own and are raised as `Pkcs11UnclassifiedException`: tell them apart
by `Category`.

| Category | Typical codes |
|---|---|
| `Verification` | `CKR_SIGNATURE_INVALID`, `CKR_SIGNATURE_LEN_RANGE`, `CKR_ENCRYPTED_DATA_INVALID`, `CKR_AEAD_DECRYPT_FAILED` |
| `OperationState` | `CKR_OPERATION_ACTIVE`, `CKR_OPERATION_NOT_INITIALIZED` |
| `LibraryState` | `CKR_CRYPTOKI_NOT_INITIALIZED`, `CKR_CRYPTOKI_ALREADY_INITIALIZED` |
| `Cancelled` | `CKR_FUNCTION_CANCELED`, `CKR_FUNCTION_REJECTED` |
| `General` | `CKR_GENERAL_ERROR`, `CKR_FUNCTION_FAILED`, `CKR_HOST_MEMORY` |
| `Unclassified` | vendor-defined codes, and codes newer than the library |

A category may gain a type of its own in a later version. Code that branches on one of these categories should test
`Category`, which does not move, rather than catch `Pkcs11UnclassifiedException`.

The library's own refusals keep the same shape: a call PKCS#11 forbids in the token's state is refused before the
module with the code the module would have answered, so `CKR_USER_ALREADY_LOGGED_IN` for a second login is a
`Pkcs11AuthenticationException` whichever side noticed.

`CKR_MECHANISM_INVALID` is a `Pkcs11MechanismException`, not a `Pkcs11NotSupportedException`, even though it often
means "this token does not do that": it is the answer about the mechanism a caller chose, and code already catches
it as one.

## A function the module was not bound with

When a module is loaded, the library asks it for the newest PKCS#11 interface it knows (`C_GetInterface` for v3.2,
then v3.1, then v3.0), and falls back to `C_GetFunctionList` (v2.40) when the module has none. The function table
that comes back is what every later call goes through. `Pkcs11Library.InterfaceVersion` is the version of that table,
and `Pkcs11Library.ApiSet` the groups of v3.x functions it has (`Pkcs11ApiSet`: message-based encryption, KEM,
`C_LoginUser`, `C_SessionCancel` and so on).

A call to a v3.x function the table lacks is refused before the module, as a `Pkcs11NotSupportedException` with
`Origin == Library`, `ReturnValue == CKR_FUNCTION_NOT_SUPPORTED` and `RequiredApi` naming the group. A module that
has the function but does not implement it answers the same code, and the same type is raised with
`Origin == Module` and `RequiredApi == null`. So one `catch (Pkcs11NotSupportedException)` handles both; tell them
apart only if you need to:

```csharp
try
{
    key.EncapsulateSecret(mechanism, ciphertext, sharedSecret);
}
catch (Pkcs11NotSupportedException ex) when (ex.RequiredApi is { } api)
{
    // Not sent: the module was bound through an interface without C_EncapsulateKey (library.ApiSet lacks api).
}
catch (Pkcs11NotSupportedException)
{
    // Sent, and the module answered that it does not implement it.
}
```

`InterfaceVersion` is not what `Pkcs11Library.GetInfo()` or `SupportsCryptokiVersion` report: those give the version
the module claims in `C_GetInfo`. The two differ for a module that claims v3.0 but exports only `C_GetFunctionList`
(the library then binds v2.40), for a proxy such as p11-kit, and when the binding is capped (below).

`Pkcs11LibraryOptions.MaximumInterfaceVersion` caps the negotiation: with `new Version(3, 0)` the library asks for no
newer interface than v3.0, and with `new Version(2, 40)` it binds `C_GetFunctionList` only. Use it for a module whose
newer interface is broken, or to test that code works against an older module. The cap applies to that load only.
It is one of the module-behaviour facts described in [Modules that depart from the standard](module-behavior.md).

## Choosing what to do next

```csharp
try
{
    byte[] signature = key.Sign(mechanism, data);
}
catch (Pkcs11KeyException ex)
{
    // The wrong key for the mechanism (type or size), or one that cannot be used again: a fault of the request.
    logger.LogError("{Method} refused the key: {Code}", ex.Method, ex.ReturnValue);
    throw;
}
catch (Pkcs11Exception ex) when (ex.Traits.HasFlag(Pkcs11ErrorTraits.InvalidatesSession))
{
    // The session is gone (closed by the module, or the token went): open a new one.
    // When the login is gone too (InvalidatesLogin), log in again first.
}
catch (Pkcs11Exception ex) when (ex.Category == Pkcs11ErrorCategory.NotSupported)
{
    // The module does not implement this: fall back, or report the module as unsuitable.
}
```

The traits:

- **`Transient`**: the same call may succeed later (`CKR_SESSION_COUNT`, `CKR_DEVICE_MEMORY`, `CKR_HOST_MEMORY`).
  Retry after a delay, with a bound on the number of attempts.
- **`InvalidatesSession`**: the session is gone. Every later call on it fails, and the library refuses them before
  they reach the module. Open a new session; a pool discards the session rather than returning it.
- **`InvalidatesLogin`**: the application is no longer logged in to the token. Log in again, then open your sessions
  and keys again.
- **`TokenGone`**: the token was removed, or the device holding it is gone. Implies both of the above.
- **`CallerError`**: the call as made is what the module refused, every time: an argument, a length, a template, a
  mechanism parameter, a key choice, or a PIN. Fix the call; retrying it unchanged cannot succeed.

**Never retry a login on a trait.** No authentication code is `Transient`: a `C_Login` retried unchanged sends the
same PIN again, and each refusal counts toward the token's lockout. The library also remembers a PIN the token
refused, and refuses to send it again (see the [security model](security-model.md)).

**Traits are hints, not guarantees.** They come from what the specification says a code means. Modules differ, and
many answer `CKR_GENERAL_ERROR` or `CKR_FUNCTION_FAILED` for anything, which carries no trait. Treat a trait as a
reason to act, and the absence of one as "not known", not as "safe to reuse".

## Context logins and concurrent use

A key with `CKA_ALWAYS_AUTHENTICATE` needs a context login for each signature or decryption, with the PIN from the
session's `ContextAuthentication`. When none can be made (the session has no `ContextAuthentication`, the PIN callback
returned no PIN or a disposed one, or it is the pinpad on a token without a protected authentication path), the
operation is refused before it starts with `Pkcs11ContextAuthenticationException`. Its `Traits` is `CallerError`
alone: the token login is untouched, so do not log in again; configure the source its message names. The message never
names a PIN. An exception your PIN callback throws reaches you unchanged.

A session runs one operation at a time. A second operation on it from another thread, while one is in progress, is
refused with `InvalidOperationException` ("Concurrent access to a PKCS#11 Session is not supported"), the BCL's
exception for misuse of an object's state, and not a `CryptographicException`. That holds through the adapters too:
an `RSAPkcs11` or `ECDsaPkcs11` built over one key is not safe for concurrent use, so a host that signs from several
threads at once gives each thread its own session and key, or serializes its calls.

## Verification failures

A signature that does not verify is the expected outcome for forged or corrupted data, not a fault of the call, so
the `Verification` codes carry no `CallerError`. The BCL-shaped adapters answer them as the BCL does: an AEAD
decryption whose tag does not match throws `AuthenticationTagMismatchException`, with the module's exception inside,
and the plaintext buffer cleared. Do not report the difference between `CKR_ENCRYPTED_DATA_INVALID` and other
decryption failures to a remote party: telling a padding failure apart from others is what padding-oracle attacks
need.

## Logging

`Message`, `Method`, `ReturnValue` and `Category` never carry a PIN, key material or plaintext, and are safe to log.
Log the outcome of an operation, never its inputs.
