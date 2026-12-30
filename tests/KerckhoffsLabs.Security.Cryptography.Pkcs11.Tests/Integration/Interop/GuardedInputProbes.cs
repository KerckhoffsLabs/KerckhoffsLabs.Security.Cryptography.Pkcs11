using System.Security.Cryptography;
using System.Text;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Interop;

/// <summary>The calls a <see cref="GuardedInputProbes"/> child process makes, one child per family.</summary>
public enum GuardedInputFamily
{
    /// <summary><c>C_Sign</c>/<c>C_SignUpdate</c> data, <c>C_Verify</c>/<c>C_VerifyFinal</c> signatures and MACs,
    /// full-length and one byte short, the data they cover and the PSS parameters.</summary>
    SignAndVerify,

    /// <summary><c>C_Decrypt</c>/<c>C_DecryptUpdate</c> ciphertexts, whole and one byte short (shorter than the tag
    /// for AES-GCM), with the IV, GCM and OAEP parameters they take.</summary>
    Decrypt,

    /// <summary><c>C_EncryptInit</c> IVs and GCM parameters, of the right length and short, and the plaintext.</summary>
    EncryptInit,

    /// <summary><c>C_CreateObject</c> attribute values: a data object and each kind of key the other families import.</summary>
    CreateObject,

    /// <summary><c>C_UnwrapKey</c> wrapped keys, whole and one byte short, and the unwrap template's values.</summary>
    UnwrapKey,
}

/// <summary>
/// Runs in a <see cref="Lifecycle.LifecycleProbeChild"/> child process: calls the module through the low-level layer,
/// which hands it the caller's spans and parameter pointers as they are, with every input (signature, MAC, ciphertext,
/// IV, mechanism parameter, attribute value, data, wrapped key) in a <see cref="GuardedMemory"/> buffer that ends at a
/// page the process may not read. A module that reads one byte past the length it is given then faults, on every
/// run, and the child dies in the step that names the call (<see cref="Lifecycle.LifecycleProbeChild.Step"/>).
/// </summary>
/// <remarks>
/// Each probe opens a session of its own, imports the keys it uses (from BCL-made values, through the same guarded
/// <c>C_CreateObject</c>), and closes it, which destroys them. A probe whose mechanism the token does not list for the
/// operation, whose key the token will not import, or whose well-formed call it refuses as unsupported, is reported
/// unavailable, not failed: the point is what the module reads, which the other shared cases do not see. What a probe
/// checks besides is that the well-formed input works (the full signature verifies, the ciphertext decrypts to the
/// plaintext), so the guarded buffer really is the one the module used; a malformed one (short) may be refused with any
/// code, or even accepted, which other cases judge.
/// </remarks>
internal sealed unsafe class GuardedInputProbes : IDisposable
{
    /// <summary>What the child reports for a probe that ran (<see cref="Lifecycle.ProbeOutcome.Report"/>).</summary>
    internal const string Ran = "ran ";

    /// <summary>What the child reports for a probe the token could not run.</summary>
    internal const string Unavailable = "unavailable ";

    private static readonly byte[] Message = Encoding.ASCII.GetBytes("guarded input probe, 37 bytes long..");
    private static readonly byte[] P256Oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

    private readonly LowLevelPkcs11Library _lowLevel;
    private readonly Func<Pkcs11Session> _openSession;
    private readonly Pkcs11Slot _slot;
    private readonly Action<string> _step;
    private readonly Action<string> _report;
    private readonly IReadOnlySet<string> _skip;
    private readonly string? _only;
    private readonly bool _checksAnswers;
    private readonly List<GuardedMemory> _held = [];
    private readonly Dictionary<CKM, MechanismFlags?> _flags = [];
    private IReadOnlySet<CKM>? _mechanisms;
    private RSA? _rsa;
    private ECDsa? _ecdsa;
    private NativeCULong _session;
    private string _probe = string.Empty;
    private CKR? _answer;

    /// <param name="lowLevel">The module's low-level layer.</param>
    /// <param name="slot">The token's slot, for its mechanism list.</param>
    /// <param name="openSession">Opens a read/write session over the token, logged in where it needs a login.</param>
    /// <param name="step">Records the call the child is about to make.</param>
    /// <param name="report">Adds a line to what the child reports once it completes.</param>
    /// <param name="skip">The probes not to run: those a backend crashes on, which a tripwire runs alone.</param>
    /// <param name="only">The one probe to run, for a tripwire; <see langword="null"/> for all.</param>
    /// <param name="checksAnswers">False for a module whose answers are canned (pkcs11-mock), whose results are not
    /// checked: only what it reads is.</param>
    internal GuardedInputProbes(LowLevelPkcs11Library lowLevel, Pkcs11Slot slot, Func<Pkcs11Session> openSession, Action<string> step,
        Action<string> report, IReadOnlySet<string> skip, string? only, bool checksAnswers)
    {
        _lowLevel = lowLevel;
        _slot = slot;
        _openSession = openSession;
        _step = step;
        _report = report;
        _skip = skip;
        _only = only;
        _checksAnswers = checksAnswers;
    }

    /// <summary>Runs every probe of the family the token can, each named <c>function/mechanism/variant</c>.</summary>
    internal void Run(GuardedInputFamily family)
    {
        switch (family)
        {
            case GuardedInputFamily.SignAndVerify: SignAndVerify(); break;
            case GuardedInputFamily.Decrypt: Decrypt(); break;
            case GuardedInputFamily.EncryptInit: EncryptInit(); break;
            case GuardedInputFamily.CreateObject: CreateObject(); break;
            case GuardedInputFamily.UnwrapKey: UnwrapKey(); break;
            default: throw new ArgumentOutOfRangeException(nameof(family), family, "No such family.");
        }
    }

    /// <summary>Releases the RSA and ECDSA keys the probes made their signatures with.</summary>
    public void Dispose()
    {
        _rsa?.Dispose();
        _ecdsa?.Dispose();
    }

    private RSA Rsa => _rsa ??= RSA.Create(2048);

    private ECDsa Ecdsa => _ecdsa ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);

    // =====================================================================================================
    // C_Sign, C_Verify, C_VerifyFinal
    // =====================================================================================================

    private void SignAndVerify()
    {
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        byte[] mac = HMACSHA256.HashData(hmacKey, Message);
        Probe("C_Sign/CKM_SHA256_HMAC", CKM.CKM_SHA256_HMAC, f => f.Sign, () =>
        {
            NativeCULong key = ImportHmacKey(hmacKey);
            Check(Init(CKM.CKM_SHA256_HMAC, key, (s, m, k) => _lowLevel.C_SignInit(s, in m, k)), "C_SignInit");
            byte[] output = new byte[mac.Length];
            Call($"C_Sign of {Message.Length} bytes of data", () => _lowLevel.C_Sign(_session, Guarded(Message), output, lengthOnly: false, out _), expectOk: true);
            Same(mac, output, "C_Sign's MAC");
        });
        Probe("C_SignUpdate/CKM_SHA256_HMAC", CKM.CKM_SHA256_HMAC, f => f.Sign, () =>
        {
            NativeCULong key = ImportHmacKey(hmacKey);
            Check(Init(CKM.CKM_SHA256_HMAC, key, (s, m, k) => _lowLevel.C_SignInit(s, in m, k)), "C_SignInit");
            Call($"C_SignUpdate of {Message.Length} bytes of data", () => _lowLevel.C_SignUpdate(_session, Guarded(Message)), expectOk: true);
            byte[] output = new byte[mac.Length];
            Check(_lowLevel.C_SignFinal(_session, output, lengthOnly: false, out _), "C_SignFinal");
            Same(mac, output, "C_SignFinal's MAC");
        });
        VerifyBoth(CKM.CKM_SHA256_HMAC, Message, mac, () => ImportHmacKey(hmacKey), multipart: true);

        byte[] digest = SHA256.HashData(Message);
        byte[] pss = Rsa.SignData(Message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        var pssParameters = new CK_RSA_PKCS_PSS_PARAMS
        {
            HashAlg = (NativeCULong)(ulong)CKM.CKM_SHA256,
            Mgf = (NativeCULong)(ulong)CKG.CKG_MGF1_SHA256,
            Len = (NativeCULong)(ulong)SHA256.HashSizeInBytes,
        };
        VerifyBoth(CKM.CKM_SHA256_RSA_PKCS_PSS, Message, pss, ImportRsaPublicKey, multipart: true, pssParameters);
        VerifyBoth(CKM.CKM_RSA_PKCS_PSS, digest, pss, ImportRsaPublicKey, multipart: false, pssParameters);

        byte[] ecdsa = Ecdsa.SignHash(digest);
        VerifyBoth(CKM.CKM_ECDSA, digest, ecdsa, ImportEcPublicKey, multipart: false);
        VerifyBoth(CKM.CKM_ECDSA_SHA256, Message, Ecdsa.SignData(Message, HashAlgorithmName.SHA256), ImportEcPublicKey, multipart: true);
    }

    // C_Verify (and C_VerifyUpdate + C_VerifyFinal when the mechanism is multi-part) of the full signature, which must
    // verify, and of one a byte short, as a buffer of its own that ends at the guard page.
    private void VerifyBoth<T>(CKM mechanism, byte[] data, byte[] signature, Func<NativeCULong> key, bool multipart, T parameter)
        where T : unmanaged
        => VerifyBoth(mechanism, data, signature, key, multipart, () => GuardStruct(in parameter), Pkcs11Marshal.SizeOf<T>());

    private void VerifyBoth(CKM mechanism, byte[] data, byte[] signature, Func<NativeCULong> key, bool multipart)
        => VerifyBoth(mechanism, data, signature, key, multipart, () => IntPtr.Zero, 0);

    private void VerifyBoth(CKM mechanism, byte[] data, byte[] signature, Func<NativeCULong> key, bool multipart, Func<IntPtr> parameter, int parameterLength)
    {
        foreach (bool full in (bool[])[true, false])
        {
            byte[] given = full ? signature : signature[..^1];
            string variant = full ? "full" : "short";
            string what = $"a {given.Length}-byte signature (the signature is {signature.Length} bytes)";
            Probe($"C_Verify/{mechanism}/{variant}", mechanism, f => f.Verify, () =>
            {
                NativeCULong handle = key();
                Check(Init(mechanism, handle, parameter(), parameterLength, (s, m, k) => _lowLevel.C_VerifyInit(s, in m, k)), "C_VerifyInit");
                Call($"C_Verify of {what} over {data.Length} bytes of data", () => _lowLevel.C_Verify(_session, Guarded(data), Guarded(given)), expectOk: full);
            });
            if (!multipart)
                continue;
            Probe($"C_VerifyFinal/{mechanism}/{variant}", mechanism, f => f.Verify, () =>
            {
                NativeCULong handle = key();
                Check(Init(mechanism, handle, parameter(), parameterLength, (s, m, k) => _lowLevel.C_VerifyInit(s, in m, k)), "C_VerifyInit");
                Call($"C_VerifyUpdate of {data.Length} bytes of data", () => _lowLevel.C_VerifyUpdate(_session, Guarded(data)), expectOk: true);
                Call($"C_VerifyFinal of {what}", () => _lowLevel.C_VerifyFinal(_session, Guarded(given)), expectOk: full);
            });
        }
    }

    // =====================================================================================================
    // C_Decrypt
    // =====================================================================================================

    private void Decrypt()
    {
        byte[] aesKey = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] aad = Encoding.ASCII.GetBytes("13 bytes aad.");

        byte[] gcm = new byte[Message.Length + 16];
        using (var aes = new AesGcm(aesKey, 16))
            aes.Encrypt(nonce, Message, gcm.AsSpan(0, Message.Length), gcm.AsSpan(Message.Length), aad);
        foreach (bool full in (bool[])[true, false])
        {
            // A short one is shorter than the tag: a module that takes the tag from the last 16 bytes reads before it.
            byte[] given = full ? gcm : gcm[..15];
            Probe($"C_Decrypt/CKM_AES_GCM/{(full ? "full" : "short")}", CKM.CKM_AES_GCM, f => f.Decrypt, () =>
            {
                NativeCULong key = ImportAesKey(aesKey);
                Check(Init(CKM.CKM_AES_GCM, key, GcmParameters(nonce, aad), Pkcs11Marshal.SizeOf<CK_GCM_PARAMS>(),
                    (s, m, k) => _lowLevel.C_DecryptInit(s, in m, k)), "C_DecryptInit");
                DecryptOnce($"C_Decrypt of a {given.Length}-byte AES-GCM ciphertext and tag", given, full ? Message : null);
            });
        }

        byte[] cbcPad;
        byte[] cbc;
        using (var aes = Aes.Create())
        {
            aes.Key = aesKey;
            cbcPad = aes.EncryptCbc(Message, iv, PaddingMode.PKCS7);
            cbc = aes.EncryptCbc(Message.AsSpan(0, 32), iv, PaddingMode.None);
        }
        foreach ((CKM mechanism, byte[] ciphertext, byte[] plaintext) in ((CKM, byte[], byte[])[])[(CKM.CKM_AES_CBC_PAD, cbcPad, Message), (CKM.CKM_AES_CBC, cbc, Message[..32])])
        {
            foreach (bool full in (bool[])[true, false])
            {
                byte[] given = full ? ciphertext : ciphertext[..^1];
                Probe($"C_Decrypt/{mechanism}/{(full ? "full" : "short")}", mechanism, f => f.Decrypt, () =>
                {
                    NativeCULong key = ImportAesKey(aesKey);
                    Check(Init(mechanism, key, Guard(iv), iv.Length, (s, m, k) => _lowLevel.C_DecryptInit(s, in m, k)), "C_DecryptInit");
                    DecryptOnce($"C_Decrypt of a {given.Length}-byte {mechanism} ciphertext", given, full ? plaintext : null);
                });
            }
        }
        Probe("C_DecryptUpdate/CKM_AES_CBC_PAD", CKM.CKM_AES_CBC_PAD, f => f.Decrypt, () =>
        {
            NativeCULong key = ImportAesKey(aesKey);
            Check(Init(CKM.CKM_AES_CBC_PAD, key, Guard(iv), iv.Length, (s, m, k) => _lowLevel.C_DecryptInit(s, in m, k)), "C_DecryptInit");
            byte[] output = new byte[cbcPad.Length + 16];
            NativeCULong produced = default;
            Call($"C_DecryptUpdate of a {cbcPad.Length}-byte ciphertext", () => _lowLevel.C_DecryptUpdate(_session, Guarded(cbcPad), output, lengthOnly: false, out produced), expectOk: true);
            int first = (int)(ulong)produced;
            Check(_lowLevel.C_DecryptFinal(_session, output.AsSpan(first), lengthOnly: false, out NativeCULong last), "C_DecryptFinal");
            Same(Message, output[..(first + (int)(ulong)last)], "C_DecryptUpdate's plaintext");
        });

        byte[] secret = RandomNumberGenerator.GetBytes(32);
        byte[] oaep = Rsa.Encrypt(secret, RSAEncryptionPadding.OaepSHA256);
        foreach (bool full in (bool[])[true, false])
        {
            byte[] given = full ? oaep : oaep[..^1];
            Probe($"C_Decrypt/CKM_RSA_PKCS_OAEP/{(full ? "full" : "short")}", CKM.CKM_RSA_PKCS_OAEP, f => f.Decrypt, () =>
            {
                NativeCULong key = ImportRsaPrivateKey();
                Check(Init(CKM.CKM_RSA_PKCS_OAEP, key, OaepParameters(), Pkcs11Marshal.SizeOf<CK_RSA_PKCS_OAEP_PARAMS>(),
                    (s, m, k) => _lowLevel.C_DecryptInit(s, in m, k)), "C_DecryptInit");
                DecryptOnce($"C_Decrypt of a {given.Length}-byte RSA-OAEP ciphertext (the modulus is 256 bytes)", given, full ? secret : null);
            });
        }
    }

    // A single-part C_Decrypt of the guarded ciphertext, into a buffer large enough for any plaintext of it.
    private void DecryptOnce(string what, byte[] ciphertext, byte[]? plaintext)
    {
        byte[] output = new byte[ciphertext.Length + 256];
        NativeCULong produced = default;
        Call(what, () => _lowLevel.C_Decrypt(_session, Guarded(ciphertext), output, lengthOnly: false, out produced), expectOk: plaintext is not null);
        if (plaintext is not null)
            Same(plaintext, output[..(int)(ulong)produced], "the plaintext");
    }

    // =====================================================================================================
    // C_EncryptInit
    // =====================================================================================================

    private void EncryptInit()
    {
        byte[] aesKey = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] aad = Encoding.ASCII.GetBytes("13 bytes aad.");

        byte[] cbcPad;
        using (var aes = Aes.Create())
        {
            aes.Key = aesKey;
            cbcPad = aes.EncryptCbc(Message, iv, PaddingMode.PKCS7);
        }
        foreach (bool full in (bool[])[true, false])
        {
            // A 15-byte IV: a module that takes the block it needs reads a byte past it.
            byte[] given = full ? iv : iv[..^1];
            Probe($"C_EncryptInit/CKM_AES_CBC_PAD/{(full ? "full" : "short")}", CKM.CKM_AES_CBC_PAD, f => f.Encrypt, () =>
            {
                NativeCULong key = ImportAesKey(aesKey);
                CKR rv = Call($"C_EncryptInit with a {given.Length}-byte IV", () => Init(CKM.CKM_AES_CBC_PAD, key, Guard(given), given.Length,
                    (s, m, k) => _lowLevel.C_EncryptInit(s, in m, k)), expectOk: full);
                if (rv == CKR.CKR_OK)
                    EncryptOnce(full ? cbcPad : null);
            });
        }

        byte[] gcm = new byte[Message.Length + 16];
        using (var aes = new AesGcm(aesKey, 16))
            aes.Encrypt(nonce, Message, gcm.AsSpan(0, Message.Length), gcm.AsSpan(Message.Length), aad);
        foreach (bool full in (bool[])[true, false])
        {
            // An 8-byte IV, given as such: a module that takes the 12 bytes of the usual one reads past it.
            byte[] given = full ? nonce : nonce[..8];
            Probe($"C_EncryptInit/CKM_AES_GCM/{(full ? "full" : "short")}", CKM.CKM_AES_GCM, f => f.Encrypt, () =>
            {
                NativeCULong key = ImportAesKey(aesKey);
                CKR rv = Call($"C_EncryptInit with AES-GCM parameters of a {given.Length}-byte IV and {aad.Length} bytes of AAD",
                    () => Init(CKM.CKM_AES_GCM, key, GcmParameters(given, aad), Pkcs11Marshal.SizeOf<CK_GCM_PARAMS>(),
                        (s, m, k) => _lowLevel.C_EncryptInit(s, in m, k)), expectOk: full);
                if (rv == CKR.CKR_OK)
                    EncryptOnce(full ? gcm : null);
            });
        }
    }

    // A single-part C_Encrypt of the guarded message, ending the operation C_EncryptInit began.
    private void EncryptOnce(byte[]? expected)
    {
        byte[] output = new byte[Message.Length + 64];
        NativeCULong produced = default;
        Call($"C_Encrypt of {Message.Length} bytes", () => _lowLevel.C_Encrypt(_session, Guarded(Message), output, lengthOnly: false, out produced), expectOk: expected is not null);
        if (expected is not null)
            Same(expected, output[..(int)(ulong)produced], "the ciphertext");
    }

    // =====================================================================================================
    // C_CreateObject
    // =====================================================================================================

    private void CreateObject()
    {
        Probe("C_CreateObject/CKO_DATA", null, null, () => Create("a data object",
            (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_DATA)), (CKA.CKA_TOKEN, Bool(false)),
            (CKA.CKA_LABEL, Encoding.UTF8.GetBytes("kl guarded data")), (CKA.CKA_APPLICATION, Encoding.UTF8.GetBytes("kl-guarded")),
            (CKA.CKA_VALUE, Encoding.ASCII.GetBytes("13 byte value"))));
        Probe("C_CreateObject/CKK_AES", null, null, () => ImportAesKey(RandomNumberGenerator.GetBytes(32)));
        Probe("C_CreateObject/CKK_GENERIC_SECRET", null, null, () => ImportHmacKey(RandomNumberGenerator.GetBytes(32)));
        Probe("C_CreateObject/CKK_RSA public", null, null, () => ImportRsaPublicKey());
        Probe("C_CreateObject/CKK_RSA private", null, null, () => ImportRsaPrivateKey());
        Probe("C_CreateObject/CKK_EC public", null, null, () => ImportEcPublicKey());
    }

    // =====================================================================================================
    // C_UnwrapKey
    // =====================================================================================================

    private void UnwrapKey()
    {
        byte[] wrappingKey = RandomNumberGenerator.GetBytes(32);
        byte[] target = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        foreach (CKM mechanism in (CKM[])[CKM.CKM_AES_KEY_WRAP, CKM.CKM_AES_KEY_WRAP_KWP, CKM.CKM_AES_CBC_PAD])
        {
            bool cbc = mechanism == CKM.CKM_AES_CBC_PAD;
            foreach (bool full in (bool[])[true, false])
            {
                Probe($"C_UnwrapKey/{mechanism}/{(full ? "full" : "short")}", mechanism, f => f.Wrap && f.Unwrap, () =>
                {
                    NativeCULong wrapping = ImportAesWrappingKey(wrappingKey);
                    NativeCULong extractable = ImportExtractableAesKey(target);
                    // Wrapped by the token itself (the BCL has no AES key wrap), from managed buffers.
                    byte[] wrapped = new byte[target.Length + 64];
                    CKR wrap;
                    NativeCULong length;
                    fixed (byte* ivPointer = iv)
                    {
                        var m = new CK_MECHANISM { Mechanism = (NativeCULong)(ulong)mechanism, Parameter = cbc ? (IntPtr)ivPointer : IntPtr.Zero, ParameterLen = (NativeCULong)(ulong)(cbc ? iv.Length : 0) };
                        wrap = _lowLevel.C_WrapKey(_session, in m, wrapping, extractable, wrapped, lengthOnly: false, out length);
                    }
                    if (wrap != CKR.CKR_OK)
                        throw new ProbeUnavailableException($"C_WrapKey answered {wrap}");
                    byte[] whole = wrapped[..(int)(ulong)length];
                    byte[] given = full ? whole : whole[..^1];
                    var unwrapMechanism = new CK_MECHANISM
                    {
                        Mechanism = (NativeCULong)(ulong)mechanism,
                        Parameter = cbc ? Guard(iv) : IntPtr.Zero,
                        ParameterLen = (NativeCULong)(ulong)(cbc ? iv.Length : 0),
                    };
                    NativeCULong unwrapped = default;
                    CK_ATTRIBUTE[] template = Template(
                        (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_AES)),
                        (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_ENCRYPT, Bool(true)), (CKA.CKA_DECRYPT, Bool(true)));
                    CKR rv = Call($"C_UnwrapKey of a {given.Length}-byte wrapped key (the key wraps to {whole.Length}), each template value ending at a guard page",
                        () => _lowLevel.C_UnwrapKey(_session, in unwrapMechanism, wrapping, Guarded(given), template, out unwrapped), expectOk: full);
                    if (rv == CKR.CKR_OK)
                        _ = _lowLevel.C_DestroyObject(_session, unwrapped);
                });
            }
        }

        byte[] oaep = Rsa.Encrypt(target, RSAEncryptionPadding.OaepSHA256);
        foreach (bool full in (bool[])[true, false])
        {
            byte[] given = full ? oaep : oaep[..^1];
            Probe($"C_UnwrapKey/CKM_RSA_PKCS_OAEP/{(full ? "full" : "short")}", CKM.CKM_RSA_PKCS_OAEP, f => f.Unwrap, () =>
            {
                NativeCULong key = ImportRsaPrivateKey();
                var m = new CK_MECHANISM
                {
                    Mechanism = (NativeCULong)(ulong)CKM.CKM_RSA_PKCS_OAEP,
                    Parameter = OaepParameters(),
                    ParameterLen = (NativeCULong)(ulong)Pkcs11Marshal.SizeOf<CK_RSA_PKCS_OAEP_PARAMS>(),
                };
                NativeCULong unwrapped = default;
                CK_ATTRIBUTE[] template = Template(
                    (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_AES)),
                    (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_ENCRYPT, Bool(true)), (CKA.CKA_DECRYPT, Bool(true)));
                CKR rv = Call($"C_UnwrapKey of a {given.Length}-byte RSA-OAEP wrapped key (the modulus is 256 bytes), each template value ending at a guard page",
                    () => _lowLevel.C_UnwrapKey(_session, in m, key, Guarded(given), template, out unwrapped), expectOk: full);
                if (rv == CKR.CKR_OK)
                    _ = _lowLevel.C_DestroyObject(_session, unwrapped);
            });
        }
    }

    // =====================================================================================================
    // Keys, imported through guarded attribute values
    // =====================================================================================================

    private NativeCULong ImportHmacKey(byte[] value) => Create("a generic secret key",
        (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_GENERIC_SECRET)),
        (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_SIGN, Bool(true)), (CKA.CKA_VERIFY, Bool(true)), (CKA.CKA_VALUE, value));

    private NativeCULong ImportAesKey(byte[] value) => Create("an AES key",
        (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_AES)),
        (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_ENCRYPT, Bool(true)), (CKA.CKA_DECRYPT, Bool(true)), (CKA.CKA_VALUE, value));

    private NativeCULong ImportAesWrappingKey(byte[] value) => Create("an AES wrapping key",
        (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_AES)),
        (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_WRAP, Bool(true)), (CKA.CKA_UNWRAP, Bool(true)), (CKA.CKA_VALUE, value));

    private NativeCULong ImportExtractableAesKey(byte[] value) => Create("an extractable AES key",
        (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_SECRET_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_AES)),
        (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_EXTRACTABLE, Bool(true)), (CKA.CKA_ENCRYPT, Bool(true)), (CKA.CKA_VALUE, value));

    private NativeCULong ImportRsaPublicKey()
    {
        RSAParameters key = Rsa.ExportParameters(includePrivateParameters: false);
        return Create("an RSA public key",
            (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_PUBLIC_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_RSA)),
            (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_VERIFY, Bool(true)), (CKA.CKA_MODULUS, key.Modulus!), (CKA.CKA_PUBLIC_EXPONENT, key.Exponent!));
    }

    private NativeCULong ImportRsaPrivateKey()
    {
        RSAParameters key = Rsa.ExportParameters(includePrivateParameters: true);
        return Create("an RSA private key",
            (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_PRIVATE_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_RSA)),
            (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_DECRYPT, Bool(true)), (CKA.CKA_UNWRAP, Bool(true)),
            (CKA.CKA_MODULUS, key.Modulus!), (CKA.CKA_PUBLIC_EXPONENT, key.Exponent!), (CKA.CKA_PRIVATE_EXPONENT, key.D!),
            (CKA.CKA_PRIME_1, key.P!), (CKA.CKA_PRIME_2, key.Q!), (CKA.CKA_EXPONENT_1, key.DP!), (CKA.CKA_EXPONENT_2, key.DQ!),
            (CKA.CKA_COEFFICIENT, key.InverseQ!));
    }

    private NativeCULong ImportEcPublicKey()
    {
        ECPoint q = Ecdsa.ExportParameters(includePrivateParameters: false).Q;
        byte[] point = [0x04, 0x41, 0x04, .. q.X!, .. q.Y!];
        return Create("a P-256 public key",
            (CKA.CKA_CLASS, Ulong((ulong)CKO.CKO_PUBLIC_KEY)), (CKA.CKA_KEY_TYPE, Ulong((ulong)CKK.CKK_EC)),
            (CKA.CKA_TOKEN, Bool(false)), (CKA.CKA_VERIFY, Bool(true)), (CKA.CKA_EC_PARAMS, P256Oid), (CKA.CKA_EC_POINT, point));
    }

    // C_CreateObject of the attributes, each value in a buffer of its own that ends at a guard page. A refusal makes the
    // probe unavailable: the module would not take the key, which is not what the probe is about.
    private NativeCULong Create(string what, params (CKA Type, byte[] Value)[] attributes)
    {
        CK_ATTRIBUTE[] template = Template(attributes);
        NativeCULong handle = default;
        CKR rv = Call($"C_CreateObject of {what}, each attribute value ending at a guard page",
            () => _lowLevel.C_CreateObject(_session, template, out handle), expectOk: false);
        if (rv != CKR.CKR_OK)
            throw new ProbeUnavailableException($"C_CreateObject of {what} answered {rv}");
        return handle;
    }

    private CK_ATTRIBUTE[] Template(params (CKA Type, byte[] Value)[] attributes)
        => [.. attributes.Select(a => new CK_ATTRIBUTE { type = (NativeCULong)(ulong)a.Type, value = Guard(a.Value), valueLen = (NativeCULong)(ulong)a.Value.Length })];

    private static byte[] Ulong(ulong value)
    {
        var native = (NativeCULong)value;
        return new ReadOnlySpan<byte>(&native, sizeof(NativeCULong)).ToArray();
    }

    // A CK_BBOOL is one byte: a module that reads it as a CK_ULONG reads past it.
    private static byte[] Bool(bool value) => [value ? (byte)1 : (byte)0];

    // =====================================================================================================
    // Mechanism parameters, guarded too
    // =====================================================================================================

    private IntPtr GcmParameters(byte[] nonce, byte[] aad) => GuardStruct(new CK_GCM_PARAMS
    {
        Iv = Guard(nonce),
        IvLen = (NativeCULong)(ulong)nonce.Length,
        IvBits = (NativeCULong)(ulong)(nonce.Length * 8),
        AAD = Guard(aad),
        AADLen = (NativeCULong)(ulong)aad.Length,
        TagBits = (NativeCULong)128UL,
    });

    private IntPtr OaepParameters() => GuardStruct(new CK_RSA_PKCS_OAEP_PARAMS
    {
        HashAlg = (NativeCULong)(ulong)CKM.CKM_SHA256,
        Mgf = (NativeCULong)(ulong)CKG.CKG_MGF1_SHA256,
        Source = (NativeCULong)(ulong)CKZ.CKZ_DATA_SPECIFIED,
    });

    // =====================================================================================================
    // The probe machinery
    // =====================================================================================================

    // Runs one probe in a session of its own, when the token lists the mechanism for the operation and it is neither
    // skipped nor excluded by the one asked for; reports what became of it.
    private void Probe(string id, CKM? mechanism, Func<MechanismFlags, bool>? operation, Action body)
    {
        if (_skip.Contains(id) || (_only is not null && _only != id))
            return;
        if (mechanism is { } m && (Flags(m) is not { } flags || !operation!(flags)))
        {
            _report($"{Unavailable}{id}: the token does not list {m} for it");
            return;
        }

        _probe = id;
        _answer = null;
        using Pkcs11Session session = _openSession();
        using var held = new HeldMemory(_held);
        _session = (NativeCULong)session.Core.SessionId;
        try
        {
            body();
            _report($"{Ran}{id}: last answer {_answer}");
        }
        catch (ProbeUnavailableException e)
        {
            _report($"{Unavailable}{id}: {e.Message}");
        }
    }

    // The guarded buffers one probe lent the module, released when the probe ends, whatever became of it.
    private readonly struct HeldMemory(List<GuardedMemory> held) : IDisposable
    {
        public void Dispose()
        {
            held.ForEach(memory => memory.Dispose());
            held.Clear();
        }
    }

    private MechanismFlags? Flags(CKM mechanism)
    {
        _mechanisms ??= new HashSet<CKM>(_slot.GetMechanismList());
        if (!_flags.TryGetValue(mechanism, out MechanismFlags? flags))
            _flags[mechanism] = flags = _mechanisms.Contains(mechanism) ? _slot.GetMechanismInfo(mechanism).MechanismFlags : null;
        return flags;
    }

    // Records the call as the child's step (the probe's id, then what it gives the module), makes it, and checks a
    // well-formed one answered CKR_OK.
    private CKR Call(string what, Func<CKR> call, bool expectOk)
    {
        _step($"{_probe}: {what}");
        CKR rv = call();
        _answer = rv;
        if (expectOk)
            Check(rv, what);
        return rv;
    }

    // A well-formed call must answer CKR_OK. One the token refuses as unsupported (a mechanism it lists but will not run
    // that way, multi-part or with those parameters) makes the probe unavailable: other cases judge that. Any other
    // answer fails it, as a wrong result does: the probe's input was not the one the module used.
    private void Check(CKR rv, string what)
    {
        if (!_checksAnswers || rv == CKR.CKR_OK)
            return;
        if (rv is CKR.CKR_MECHANISM_INVALID or CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_FUNCTION_NOT_SUPPORTED
            or CKR.CKR_KEY_TYPE_INCONSISTENT or CKR.CKR_KEY_FUNCTION_NOT_PERMITTED or CKR.CKR_KEY_SIZE_RANGE)
            throw new ProbeUnavailableException($"{what} answered {rv}");
        throw new Xunit.Sdk.XunitException($"{_probe}: {what} answered {rv}, not CKR_OK.");
    }

    private void Same(byte[] expected, byte[] actual, string what)
    {
        if (_checksAnswers && !expected.AsSpan().SequenceEqual(actual))
            throw new Xunit.Sdk.XunitException($"{_probe}: {what} is not the one the BCL computes.");
    }

    private delegate CKR InitCall(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key);

    private CKR Init(CKM mechanism, NativeCULong key, InitCall init) => Init(mechanism, key, IntPtr.Zero, 0, init);

    private CKR Init(CKM mechanism, NativeCULong key, IntPtr parameter, int parameterLength, InitCall init)
    {
        var m = new CK_MECHANISM { Mechanism = (NativeCULong)(ulong)mechanism, Parameter = parameter, ParameterLen = (NativeCULong)(ulong)parameterLength };
        return init(_session, m, key);
    }

    // A copy of the bytes in a buffer that ends at a guard page, held until the probe ends.
    private IntPtr Guard(byte[] contents)
    {
        var memory = GuardedMemory.Of(contents);
        _held.Add(memory);
        return memory.Address;
    }

    // The same, as the span the low-level layer hands the module as it is.
    private ReadOnlySpan<byte> Guarded(byte[] contents) => new((void*)Guard(contents), contents.Length);

    // The struct as this platform lays it out, in a buffer that ends at a guard page.
    private IntPtr GuardStruct<T>(in T value) where T : unmanaged
    {
        var memory = GuardedMemory.Allocate(Pkcs11Marshal.SizeOf<T>());
        _held.Add(memory);
        Pkcs11Marshal.WriteStructure(memory.Address, in value);
        return memory.Address;
    }

    private sealed class ProbeUnavailableException(string message) : Exception(message);
}
