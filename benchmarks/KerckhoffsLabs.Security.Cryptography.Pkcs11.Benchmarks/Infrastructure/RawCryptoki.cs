using System.Runtime.InteropServices;
using System.Text;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;

// The raw baseline: the module's own CK_FUNCTION_LIST, called through delegate* unmanaged[Cdecl] with
// pre-pinned buffers and no wrapper code in between. Deliberately independent of the library under test
// (its own struct layouts, its own table reader), so the baseline cannot inherit a wrapper cost.
//
// LP64 only (Linux/macOS x64/arm64): CK_ULONG = nuint, natural alignment. The benchmarks never run on
// Windows, where CK_ULONG is 4 bytes and structs are packed.

[StructLayout(LayoutKind.Sequential)]
public struct CK_MECHANISM_RAW
{
    public nuint Mechanism;
    public nint Parameter;
    public nuint ParameterLen;
}

[StructLayout(LayoutKind.Sequential)]
public struct CK_ATTRIBUTE_RAW
{
    public nuint Type;
    public nint Value;
    public nuint ValueLen;
}

// v2.40 errata / v3.x layout (with ulIvBits), which SoftHSMv2 2.7.0 uses.
[StructLayout(LayoutKind.Sequential)]
public struct CK_GCM_PARAMS_RAW
{
    public nint Iv;
    public nuint IvLen;
    public nuint IvBits;
    public nint Aad;
    public nuint AadLen;
    public nuint TagBits;
}

public static class Ck
{
    public const nuint CKR_OK = 0;
    public const nuint CKR_USER_ALREADY_LOGGED_IN = 0x100;
    public const nuint CKF_RW_SESSION = 0x2, CKF_SERIAL_SESSION = 0x4;
    public const nuint CKU_USER = 1;
    public const nuint CKA_CLASS = 0x0, CKA_TOKEN = 0x1, CKA_LABEL = 0x3, CKA_VALUE = 0x11, CKA_KEY_TYPE = 0x100,
        CKA_SENSITIVE = 0x103, CKA_ENCRYPT = 0x104, CKA_DECRYPT = 0x105, CKA_EXTRACTABLE = 0x162, CKA_VALUE_LEN = 0x161;
    public const nuint CKO_PUBLIC_KEY = 2, CKO_PRIVATE_KEY = 3, CKO_SECRET_KEY = 4;
    public const nuint CKK_AES = 0x1F;
    public const nuint CKM_ECDSA = 0x1041, CKM_SHA256 = 0x250, CKM_SHA256_HMAC = 0x251, CKM_AES_GCM = 0x1087,
        CKM_AES_KEY_GEN = 0x1080;
}

/// <summary>A module's v2.40 function list read straight from <c>C_GetFunctionList</c>.</summary>
public sealed unsafe class RawCryptoki
{
    // Slot indices in CK_FUNCTION_LIST (PKCS#11 v2.40 pkcs11f.h order).
    private const int I_GetSlotList = 4, I_GetTokenInfo = 6, I_OpenSession = 12, I_CloseSession = 13,
        I_Login = 18, I_Logout = 19, I_CreateObject = 20, I_DestroyObject = 22, I_GetAttributeValue = 24,
        I_FindObjectsInit = 26, I_FindObjects = 27, I_FindObjectsFinal = 28, I_EncryptInit = 29, I_Encrypt = 30,
        I_DecryptInit = 33, I_Decrypt = 34, I_DigestInit = 37, I_Digest = 38, I_SignInit = 42, I_Sign = 43,
        I_VerifyInit = 48, I_Verify = 49, I_GenerateKey = 58, I_GenerateRandom = 64;

    private readonly nint* _fn;

    public RawCryptoki(string libraryPath)
    {
        // Same path => dlopen returns the handle the library under test already holds: one module, one
        // Cryptoki state. C_Initialize is the wrapper's job (it runs first in every setup).
        nint lib = NativeLibrary.Load(libraryPath);
        var getFunctionList = (delegate* unmanaged[Cdecl]<nint*, nuint>)NativeLibrary.GetExport(lib, "C_GetFunctionList");
        nint list;
        Check(getFunctionList(&list), "C_GetFunctionList");
        _fn = (nint*)(list + IntPtr.Size); // CK_VERSION (2 bytes) padded to pointer alignment
        Handle = lib;
    }

    public nint Handle { get; }

    public static void Check(nuint rv, string what)
    {
        if (rv != Ck.CKR_OK)
            throw new InvalidOperationException($"{what} returned 0x{(ulong)rv:X}");
    }

    public nuint GetSlotList(nuint* list, nuint* count)
        => ((delegate* unmanaged[Cdecl]<byte, nuint*, nuint*, nuint>)_fn[I_GetSlotList])(1, list, count);

    public nuint OpenSession(nuint slot, nuint* session)
        => ((delegate* unmanaged[Cdecl]<nuint, nuint, nint, nint, nuint*, nuint>)_fn[I_OpenSession])(
            slot, Ck.CKF_SERIAL_SESSION | Ck.CKF_RW_SESSION, 0, 0, session);

    public nuint CloseSession(nuint session) => ((delegate* unmanaged[Cdecl]<nuint, nuint>)_fn[I_CloseSession])(session);

    public nuint Login(nuint session, byte* pin, nuint pinLen)
        => ((delegate* unmanaged[Cdecl]<nuint, nuint, byte*, nuint, nuint>)_fn[I_Login])(session, Ck.CKU_USER, pin, pinLen);

    public nuint Logout(nuint session) => ((delegate* unmanaged[Cdecl]<nuint, nuint>)_fn[I_Logout])(session);

    public nuint CreateObject(nuint s, CK_ATTRIBUTE_RAW* t, nuint n, nuint* h)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_ATTRIBUTE_RAW*, nuint, nuint*, nuint>)_fn[I_CreateObject])(s, t, n, h);

    public nuint DestroyObject(nuint s, nuint h) => ((delegate* unmanaged[Cdecl]<nuint, nuint, nuint>)_fn[I_DestroyObject])(s, h);

    public nuint GetAttributeValue(nuint s, nuint h, CK_ATTRIBUTE_RAW* t, nuint n)
        => ((delegate* unmanaged[Cdecl]<nuint, nuint, CK_ATTRIBUTE_RAW*, nuint, nuint>)_fn[I_GetAttributeValue])(s, h, t, n);

    public nuint FindObjectsInit(nuint s, CK_ATTRIBUTE_RAW* t, nuint n)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_ATTRIBUTE_RAW*, nuint, nuint>)_fn[I_FindObjectsInit])(s, t, n);

    public nuint FindObjects(nuint s, nuint* h, nuint max, nuint* found)
        => ((delegate* unmanaged[Cdecl]<nuint, nuint*, nuint, nuint*, nuint>)_fn[I_FindObjects])(s, h, max, found);

    public nuint FindObjectsFinal(nuint s) => ((delegate* unmanaged[Cdecl]<nuint, nuint>)_fn[I_FindObjectsFinal])(s);

    public nuint EncryptInit(nuint s, CK_MECHANISM_RAW* m, nuint k)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_MECHANISM_RAW*, nuint, nuint>)_fn[I_EncryptInit])(s, m, k);

    public nuint Encrypt(nuint s, byte* d, nuint dl, byte* o, nuint* ol)
        => ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint, byte*, nuint*, nuint>)_fn[I_Encrypt])(s, d, dl, o, ol);

    public nuint DecryptInit(nuint s, CK_MECHANISM_RAW* m, nuint k)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_MECHANISM_RAW*, nuint, nuint>)_fn[I_DecryptInit])(s, m, k);

    public nuint Decrypt(nuint s, byte* d, nuint dl, byte* o, nuint* ol)
        => ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint, byte*, nuint*, nuint>)_fn[I_Decrypt])(s, d, dl, o, ol);

    public nuint DigestInit(nuint s, CK_MECHANISM_RAW* m)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_MECHANISM_RAW*, nuint>)_fn[I_DigestInit])(s, m);

    public nuint Digest(nuint s, byte* d, nuint dl, byte* o, nuint* ol)
        => ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint, byte*, nuint*, nuint>)_fn[I_Digest])(s, d, dl, o, ol);

    public nuint SignInit(nuint s, CK_MECHANISM_RAW* m, nuint k)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_MECHANISM_RAW*, nuint, nuint>)_fn[I_SignInit])(s, m, k);

    public nuint Sign(nuint s, byte* d, nuint dl, byte* o, nuint* ol)
        => ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint, byte*, nuint*, nuint>)_fn[I_Sign])(s, d, dl, o, ol);

    public nuint VerifyInit(nuint s, CK_MECHANISM_RAW* m, nuint k)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_MECHANISM_RAW*, nuint, nuint>)_fn[I_VerifyInit])(s, m, k);

    public nuint Verify(nuint s, byte* d, nuint dl, byte* sig, nuint sl)
        => ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint, byte*, nuint, nuint>)_fn[I_Verify])(s, d, dl, sig, sl);

    public nuint GenerateKey(nuint s, CK_MECHANISM_RAW* m, CK_ATTRIBUTE_RAW* t, nuint n, nuint* h)
        => ((delegate* unmanaged[Cdecl]<nuint, CK_MECHANISM_RAW*, CK_ATTRIBUTE_RAW*, nuint, nuint*, nuint>)_fn[I_GenerateKey])(s, m, t, n, h);

    public nuint GenerateRandom(nuint s, byte* p, nuint n)
        => ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint, nuint>)_fn[I_GenerateRandom])(s, p, n);

    /// <summary>The first slot whose token label (blank-padded) is <paramref name="label"/>.</summary>
    public nuint FindSlotByTokenLabel(string label)
    {
        nuint count = 0;
        Check(GetSlotList(null, &count), "C_GetSlotList");
        nuint* slots = stackalloc nuint[(int)count];
        Check(GetSlotList(slots, &count), "C_GetSlotList");
        byte* info = stackalloc byte[512]; // CK_TOKEN_INFO is 208 bytes on LP64; label is its first 32
        for (int i = 0; i < (int)count; i++)
        {
            nuint rv = ((delegate* unmanaged[Cdecl]<nuint, byte*, nuint>)_fn[I_GetTokenInfo])(slots[i], info);
            if (rv != Ck.CKR_OK) continue;
            string l = Encoding.UTF8.GetString(info, 32).TrimEnd(' ', '\0');
            if (l == label) return slots[i];
        }
        throw new InvalidOperationException($"No slot with token '{label}'.");
    }

    /// <summary>Handles of objects with <paramref name="label"/> and <paramref name="objectClass"/>.</summary>
    public List<nuint> FindByLabel(nuint session, string label, nuint objectClass)
    {
        byte[] l = Encoding.UTF8.GetBytes(label);
        nuint cls = objectClass;
        var result = new List<nuint>();
        fixed (byte* lp = l)
        {
            CK_ATTRIBUTE_RAW* t = stackalloc CK_ATTRIBUTE_RAW[2];
            t[0] = new CK_ATTRIBUTE_RAW { Type = Ck.CKA_CLASS, Value = (nint)(&cls), ValueLen = (nuint)sizeof(nuint) };
            t[1] = new CK_ATTRIBUTE_RAW { Type = Ck.CKA_LABEL, Value = (nint)lp, ValueLen = (nuint)l.Length };
            Check(FindObjectsInit(session, t, 2), "C_FindObjectsInit");
            nuint* h = stackalloc nuint[64];
            nuint found;
            do
            {
                Check(FindObjects(session, h, 64, &found), "C_FindObjects");
                for (int i = 0; i < (int)found; i++) result.Add(h[i]);
            } while (found == 64);
            Check(FindObjectsFinal(session), "C_FindObjectsFinal");
        }
        return result;
    }
}
