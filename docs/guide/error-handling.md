# Handling errors

A failed PKCS#11 call throws a `Pkcs11Exception`. Like every exception the library throws for a failure of the
token, the module or a policy, it derives from `System.Security.Cryptography.CryptographicException`, so code written
against the BCL shapes (`RSA`, `ECDsa`, `AesGcm`) catches it where it already catches everything else. This page
shows how to tell failures apart when you need to: by type, by category, by trait, or by the raw code.

The examples use the namespaces `KerckhoffsLabs.Security.Cryptography.Pkcs11`, `.Common` and `.Exceptions`.

## What an exception carries

| Member | What it is |
|---|---|
| `ReturnValue` | The raw `CKR` code the module returned (or the code the module would have returned, for a call the library refused before it). Vendor-defined codes are kept as they came. |
| `Method` | The PKCS#11 function that returned it, such as `C_SignInit`. |
| `Category` | What the code is about (`Pkcs11ErrorCategory`): the key, the template, the session, the token, and so on. |
| `Traits` | What the code implies for your next step (`Pkcs11ErrorTraits`): retry, open a new session, log in again. |
| `Message` | The function, the code and, where the code's name does not say it all, a likely cause or what to do, such as `PKCS#11 method C_SignInit returned CKR_KEY_TYPE_INCONSISTENT: the key's type is not one the mechanism accepts.` |

Every code PKCS#11 v3.2 defines has a category and traits. A vendor-defined code, or one newer than the library, is
`Pkcs11ErrorCategory.Unclassified` with no trait, and its message gives the code in hex, the form vendor
documentation uses.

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
| `Pkcs11UnclassifiedException` | the others | see below |

`Pkcs11TemplateException` derives from `Pkcs11ObjectException`, so a `catch (Pkcs11ObjectException)` catches
template errors too. The library raises a few types of its own, for its login model and lookups:
`Pkcs11LoginEndedException` and `Pkcs11ForeignLoginException` (both `Pkcs11AuthenticationException`s),
`Pkcs11ObjectNotFoundException` and `Pkcs11AmbiguousObjectException` (both `Pkcs11ObjectException`s), and
`Pkcs11AmbiguousTokenException`.

The remaining categories have no type of their own and are raised as `Pkcs11UnclassifiedException`: tell them apart
by `Category`.

| Category | Typical codes |
|---|---|
| `Verification` | `CKR_SIGNATURE_INVALID`, `CKR_SIGNATURE_LEN_RANGE`, `CKR_ENCRYPTED_DATA_INVALID`, `CKR_AEAD_DECRYPT_FAILED` |
| `OperationState` | `CKR_OPERATION_ACTIVE`, `CKR_OPERATION_NOT_INITIALIZED` |
| `NotSupported` | `CKR_FUNCTION_NOT_SUPPORTED`, `CKR_CURVE_NOT_SUPPORTED`, `CKR_PARAMETER_SET_NOT_SUPPORTED` |
| `LibraryState` | `CKR_CRYPTOKI_NOT_INITIALIZED`, `CKR_CRYPTOKI_ALREADY_INITIALIZED` |
| `Cancelled` | `CKR_FUNCTION_CANCELED`, `CKR_FUNCTION_REJECTED` |
| `General` | `CKR_GENERAL_ERROR`, `CKR_FUNCTION_FAILED`, `CKR_HOST_MEMORY` |
| `Unclassified` | vendor-defined codes, and codes newer than the library |

A category may gain a type of its own in a later version. Code that branches on one of these categories should test
`Category`, which does not move, rather than catch `Pkcs11UnclassifiedException`.

The library's own refusals keep the same shape: a call PKCS#11 forbids in the token's state is refused before the
module with the code the module would have answered, so `CKR_USER_ALREADY_LOGGED_IN` for a second login is a
`Pkcs11AuthenticationException` whichever side noticed.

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
