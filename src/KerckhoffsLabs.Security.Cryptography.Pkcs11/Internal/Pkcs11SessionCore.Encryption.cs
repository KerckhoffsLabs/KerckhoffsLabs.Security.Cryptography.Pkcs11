using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

using static KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal.Pkcs11Operations;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

internal sealed partial class Pkcs11SessionCore
{
    /// <summary>
    /// Encrypts <paramref name="data"/> using the given mechanism and key. Throws
    /// <see cref="CryptoPolicyViolationException"/> if <paramref name="mechanism"/> is on the
    /// insecure-by-default list and the session's policy refuses the mechanism.
    /// </summary>
    /// <param name="mechanism">The encryption mechanism to use.</param>
    /// <param name="keyHandle">Handle of the key to encrypt with.</param>
    /// <param name="data">Plaintext to encrypt.</param>
    /// <returns>A freshly-allocated byte array containing the ciphertext.</returns>
    public byte[] Encrypt(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> data)
    {
        // Size the output for the largest single-block expansion a symmetric mechanism adds — a full
        // block of PKCS padding (AES block = 16) or a 16-byte AEAD tag — so block and AEAD ciphers
        // finish in one C_Encrypt without a null-length probe (which makes some AEAD tokens run the
        // whole operation on the probe). This also sidesteps NSS softoken's broken single-part CBC-PAD
        // path, whose short-buffer C_Encrypt feeds the input through EncryptUpdate/Final and does not
        // report the required length. RSA and other output-larger-than-input mechanisms still grow via
        // the CKR_BUFFER_TOO_SMALL retry.
        byte[] encryptedData = new byte[data.Length + 16];
        RunSinglePart(mechanism, keyHandle, data, encryptedData, new SinglePartOptions(Encrypt: true, GrowIfNeeded: true),
            out int written, out byte[]? grown);
        return grown ?? ReportedLength.Trim(encryptedData, (NativeCULong)(ulong)written, OpEncrypt);
    }

    /// <summary>
    /// Encrypts single-part data
    /// </summary>
    /// <param name="mechanism">Encryption mechanism</param>
    /// <param name="keyHandle">Handle of the encryption key</param>
    /// <param name="data">Data to be encrypted</param>
    /// <returns>Encrypted data</returns>
    public byte[] Encrypt(Mechanism mechanism, ObjectHandle keyHandle, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Encrypt(mechanism, keyHandle, data.AsSpan());
    }

    /// <summary>
    /// Encrypts multi-part data
    /// </summary>
    /// <param name="mechanism">Encryption mechanism</param>
    /// <param name="keyHandle">Handle of the encryption key</param>
    /// <param name="inputStream">Input stream from which data to be encrypted should be read</param>
    /// <param name="outputStream">Output stream where encrypted data should be written</param>
    public void Encrypt(Mechanism mechanism, ObjectHandle keyHandle, Stream inputStream, Stream outputStream)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);


        Enforce(mechanism, CryptoOperation.Encrypt);
        // The key is judged once, by the overload this delegates to.

        Log.SessionTrace(_logger, (ulong)_sessionId, "Encrypt2");

        ArgumentNullException.ThrowIfNull(inputStream);

        ArgumentNullException.ThrowIfNull(outputStream);

        Encrypt(mechanism, keyHandle, inputStream, outputStream, 4096);
    }

    /// <summary>
    /// Encrypts multi-part data
    /// </summary>
    /// <param name="mechanism">Encryption mechanism</param>
    /// <param name="keyHandle">Handle of the encryption key</param>
    /// <param name="inputStream">Input stream from which data to be encrypted should be read</param>
    /// <param name="outputStream">Output stream where encrypted data should be written</param>
    /// <param name="bufferLength">Size of read buffer in bytes</param>
    public void Encrypt(Mechanism mechanism, ObjectHandle keyHandle, Stream inputStream, Stream outputStream, int bufferLength)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);


        Enforce(mechanism, CryptoOperation.Encrypt);
        EnforceKeyStrength(keyHandle, KeyStrengthSource.ExistingKey, CryptoOperation.Encrypt);

        Log.SessionTrace(_logger, (ulong)_sessionId, "Encrypt3");

        ArgumentNullException.ThrowIfNull(inputStream);

        ArgumentNullException.ThrowIfNull(outputStream);

        if (bufferLength < 1)
            throw new ArgumentException(ValueMustBePositive, nameof(bufferLength));

        using var scope = new SessionParameterScope(this);
        CK_MECHANISM ckMechanism = mechanism.Marshal(scope, out Pkcs11ParameterBlock? mechParams);

        using var operation = BeginOperation("Encrypt");
        CKR rv = _pkcs11Library.C_EncryptInit(_sessionId, in ckMechanism, (NativeCULong)(keyHandle.ObjectId));
        operation.Begin(CKF.CKF_ENCRYPT, rv, OpEncryptInit);

        bool nothingHeldBack = PumpStreamThrough(inputStream, outputStream, bufferLength,
            (ReadOnlySpan<byte> input, Span<byte> output, out NativeCULong outputLen)
                => _pkcs11Library.C_EncryptUpdate(_sessionId, input, output, lengthOnly: false, out outputLen),
            OpEncryptUpdate) && !FinalCarriesATag(mechanism.Type);

        byte[] lastEncryptedPart = CallFinal(
            (Span<byte> buffer, bool lengthOnly, out NativeCULong length) => _pkcs11Library.C_EncryptFinal(_sessionId, buffer, lengthOnly, out length),
            OpEncryptFinal, bufferLength, nothingHeldBack);
        operation.Completed();

        mechanism.AbsorbOutput(mechParams);

        outputStream.Write(lastEncryptedPart, 0, lastEncryptedPart.Length);
    }

    /// <summary>
    /// True when the loaded PKCS#11 library exposes the v3.0 message-based AEAD API
    /// (<see cref="MessageEncrypt"/> / <see cref="MessageDecrypt"/> use it). False on
    /// v2.40 libraries — callers must use <see cref="Encrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte})"/> / <see cref="Decrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte})"/>
    /// with the legacy CK_GCM_PARAMS / CK_CCM_PARAMS / CK_SALSA20_CHACHA20_POLY1305_PARAMS
    /// instead.
    /// </summary>
    public bool SupportsMessageApi => _pkcs11Library.IsMessageApiSupported;

    /// <summary>
    /// Encrypts <paramref name="data"/> into <paramref name="destination"/>. Returns <see langword="false"/>
    /// only when the ciphertext is longer than <paramref name="destination"/>; <paramref name="written"/>
    /// is then its length, the operation has still been completed, and <paramref name="destination"/>
    /// is cleared.
    /// </summary>
    /// <param name="mechanism">The encryption mechanism to use.</param>
    /// <param name="keyHandle">Handle of the key to encrypt with.</param>
    /// <param name="data">Plaintext to encrypt.</param>
    /// <param name="destination">Where the ciphertext goes.</param>
    /// <param name="written">The ciphertext's length, whether or not it fit.</param>
    internal bool TryEncrypt(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> data, Span<byte> destination, out int written)
        => RunSinglePart(mechanism, keyHandle, data, destination, new SinglePartOptions(Encrypt: true, GrowIfNeeded: false),
            out written, out _);

    /// <summary>
    /// Whether <c>CK_GCM_PARAMS</c> sent to this session's module carries the IV length in
    /// <c>ulIvBits</c>, rather than 0: as <see cref="Pkcs11ModuleBehavior.GcmSendsIvBits"/> sets it, or else when
    /// the module was bound through a v3.x interface. See <see cref="CkmAesGcmParams"/>.
    /// </summary>
    internal bool SendsGcmIvBits => _behavior.GcmSendsIvBits(_pkcs11Library.IsBoundThroughV3Interface);

    /// <summary>
    /// Whether <c>CKM_PKCS5_PBKD2</c> must send this session's slot the original
    /// <c>CK_PKCS5_PBKD2_PARAMS</c>, whose <c>ulPasswordLen</c> is a pointer: as
    /// <see cref="Pkcs11ModuleBehavior.Pbkdf2ParametersLayout"/> configured it, or else as detected the
    /// first time a session on this slot asks (<see cref="DetectPbkdf2PasswordLengthByReference"/>).
    /// </summary>
    /// <remarks>
    /// A method, not a property: the first call on a slot asks the module through <c>C_GetSlotInfo</c>
    /// and possibly <c>C_GetInfo</c>, and may throw.
    /// </remarks>
    /// <exception cref="Pkcs11Exception"><c>C_GetSlotInfo</c> or <c>C_GetInfo</c> failed.</exception>
    internal bool ResolvePbkdf2PasswordLengthByReference()
    {
        ModuleBehaviorState behavior = _behavior;
        if (behavior.Pbkdf2PasswordLengthByReference((ulong)_slotId) is bool known)
            return known;

        bool byReference = DetectPbkdf2PasswordLengthByReference(_slotId, out string reason);
        Log.Pbkdf2Layout(_logger, (ulong)_sessionId,
            byReference ? "CK_PKCS5_PBKD2_PARAMS" : "CK_PKCS5_PBKD2_PARAMS2", (ulong)_slotId, reason);
        return behavior.DetectPbkdf2PasswordLengthByReference((ulong)_slotId, byReference);
    }

    /// <summary>
    /// Whether the module behind <paramref name="slotId"/> reads the original
    /// <c>CK_PKCS5_PBKD2_PARAMS</c>: an NSS softoken slot before 3.114, recognized from
    /// <c>C_GetSlotInfo</c> whether NSS is loaded directly or behind a proxy such as p11-kit's; or else a
    /// module implementing a Cryptoki version before 2.40, from <c>C_GetInfo</c>. See
    /// <see cref="CkmPkcs5Pbkd2Params.ReadsPasswordLengthByReference(SlotInfo)"/>.
    /// </summary>
    /// <remarks>
    /// A module that does not implement one of those functions is judged without it. Any other failure
    /// throws and decides nothing: guessing would crash the process on an NSS slot, and a later call may
    /// well succeed.
    /// </remarks>
    /// <exception cref="Pkcs11Exception"><c>C_GetSlotInfo</c> or <c>C_GetInfo</c> failed.</exception>
    private bool DetectPbkdf2PasswordLengthByReference(NativeCULong slotId, out string reason)
    {
        CKR rv = _pkcs11Library.C_GetSlotInfo(slotId, out CK_SLOT_INFO slot);
        if (rv != CKR.CKR_FUNCTION_NOT_SUPPORTED)
        {
            ThrowIfError(rv, OpGetSlotInfo);
            var slotInfo = new SlotInfo(slotId, slot);
            if (CkmPkcs5Pbkd2Params.IsNss(slotInfo))
            {
                reason = $"NSS {slotInfo.HardwareVersion}";
                return CkmPkcs5Pbkd2Params.ReadsPasswordLengthByReference(slotInfo);
            }
        }

        rv = _pkcs11Library.C_GetInfo(out CK_INFO info);
        if (rv == CKR.CKR_FUNCTION_NOT_SUPPORTED)
        {
            reason = "module version unknown";
            return false;
        }
        ThrowIfError(rv, OpGetInfo);
        var libraryInfo = new LibraryInfo(info);
        reason = $"Cryptoki {libraryInfo.CryptokiVersion}";
        return CkmPkcs5Pbkd2Params.ReadsPasswordLengthByReference(libraryInfo);
    }

    /// <summary>
    /// One-shot AEAD encrypt via the PKCS#11 v3.0 message-based API
    /// (C_MessageEncryptInit + C_EncryptMessage + C_MessageEncryptFinal). The per-message
    /// nonce / IV / tag flow lives entirely in <paramref name="messageParams"/>; the
    /// authentication tag is read back through the wrapper's <c>CopyTagTo</c> /
    /// <c>CopyMacTo</c> method after this call.
    /// </summary>
    /// <param name="mechanism">AEAD mechanism (CKM_AES_GCM / CKM_AES_CCM / CKM_CHACHA20_POLY1305 / CKM_SALSA20_POLY1305). Without a parameter of its own, <c>C_MessageEncryptInit</c> receives <paramref name="messageParams"/> as its parameter.</param>
    /// <param name="keyHandle">Symmetric key handle.</param>
    /// <param name="messageParams">Per-message parameters (e.g. <see cref="CkmGcmMessageParams"/>).</param>
    /// <param name="associatedData">Optional Additional Authenticated Data.</param>
    /// <param name="plaintext">Bytes to encrypt.</param>
    /// <returns>Ciphertext (without the tag — tag is in <paramref name="messageParams"/>).</returns>
    /// <exception cref="Pkcs11NotSupportedException">The bound interface lacks the message API (<see cref="LowLevelPkcs11Library.ApiSet"/>), so nothing was sent.</exception>
    public byte[] MessageEncrypt(
        Mechanism mechanism,
        ObjectHandle keyHandle,
        MechanismParameters messageParams,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(messageParams);

        EnforceMessage(mechanism, messageParams, CryptoOperation.Encrypt);
        EnforceKeyStrength(keyHandle, KeyStrengthSource.ExistingKey, CryptoOperation.Encrypt);

        Log.SessionTrace(_logger, (ulong)_sessionId, "MessageEncrypt");
        _pkcs11Library.ThrowIfNotSupported(Pkcs11ApiSet.MessageEncryption, OpMessageEncryptInit, OpEncryptMessage);

        // One scope for the whole operation: it owns the mechanism's parameter block and the
        // per-message block below, and outlives every native call that reads or writes them.
        using var scope = new SessionParameterScope(this);
        // The per-message parameter stands in for a mechanism without its own (see MessageInitMechanism); it is
        // marshalled again for the message, and what the Init leaves in this copy is not read back.
        Mechanism init = MessageInitMechanism(mechanism, messageParams);
        CK_MECHANISM ckMechanism = init.Marshal(scope, out Pkcs11ParameterBlock? mechParams);
        CKR rv = _pkcs11Library.C_MessageEncryptInit(_sessionId, in ckMechanism, (NativeCULong)keyHandle.ObjectId);
        ThrowIfError(rv, OpMessageEncryptInit);

        if (ReferenceEquals(init, mechanism))
            mechanism.AbsorbOutput(mechParams);

        try
        {
            Pkcs11ParameterBlock messageBlock = messageParams.BuildMarshalable(scope);

            var state = (Core: this, Message: messageBlock);
            byte[] ct = CallWithLengthProbe(in state, associatedData, plaintext,
                static (in s, ad, pt, buf, lengthOnly, out len)
                    => s.Core._pkcs11Library.C_EncryptMessage(s.Core._sessionId, s.Message.Pointer, (NativeCULong)s.Message.Length, ad, pt, buf, lengthOnly, out len),
                OpEncryptMessage,
                KeepsTagInTheParameter(mechanism.Type) ? plaintext.Length : null);

            // The token wrote the authentication tag into the scope-owned block; copy it back into
            // the wrapper before `scope` is disposed and the bytes are zeroized.
            messageParams.AbsorbOutput(messageBlock);

            return ct;
        }
        finally
        {
            CKR finalRv = _pkcs11Library.C_MessageEncryptFinal(_sessionId);
            if (finalRv != CKR.CKR_OK)
                Log.MessageEncryptFinalFailed(_logger, finalRv);
        }
    }

    /// <summary>
    /// Decrypts <paramref name="encryptedData"/> using the given mechanism and key. Throws
    /// <see cref="CryptoPolicyViolationException"/> if <paramref name="mechanism"/> is on the
    /// insecure-by-default list and the session's policy refuses the mechanism.
    /// </summary>
    /// <param name="mechanism">The decryption mechanism to use.</param>
    /// <param name="keyHandle">Handle of the key to decrypt with.</param>
    /// <param name="encryptedData">Ciphertext to decrypt.</param>
    /// <returns>A freshly-allocated byte array containing the plaintext.</returns>
    public byte[] Decrypt(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> encryptedData)
        => Decrypt(mechanism, keyHandle, encryptedData, checkInput: null);

    /// <inheritdoc cref="Decrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte})"/>
    /// <param name="mechanism">The decryption mechanism to use.</param>
    /// <param name="keyHandle">Handle of the key to decrypt with.</param>
    /// <param name="encryptedData">Ciphertext to decrypt.</param>
    /// <param name="checkInput">Refuses a ciphertext the key cannot have produced; see <see cref="InputCheck"/>.</param>
    /// <param name="context">
    /// The context login for a key with <c>CKA_ALWAYS_AUTHENTICATE</c>, prepared before the lease
    /// (<see cref="ContextLogin.Prepare"/>), or <see langword="null"/>: sent between <c>C_DecryptInit</c> and <c>C_Decrypt</c> (see
    /// <see cref="AuthenticateContext"/>).
    /// </param>
    internal byte[] Decrypt(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> encryptedData, InputCheck? checkInput, ContextLogin? context = null)
    {
        // The input length as the output size: plaintext is never longer than its ciphertext for the
        // mechanisms in use, it avoids a null-length probe (which makes AEAD tokens such as SoftHSM run
        // the whole tag check and answer with an opaque error), and it is what modules that size the
        // output from the input ask for. That buffer comes from ScratchBuffer (pooled up to its cap, and
        // zeroed whole on return, on every path, since it holds plaintext), so the plaintext, copied out
        // at its length, is the one array allocated.
        int length = encryptedData.Length;
        byte[] scratch = ScratchBuffer.Rent(length);
        try
        {
            RunSinglePart(mechanism, keyHandle, encryptedData, scratch.AsSpan(0, length),
                new SinglePartOptions(Encrypt: false, GrowIfNeeded: true, checkInput, context), out int written, out byte[]? grown);
            return grown ?? scratch.AsSpan(0, written).ToArray();
        }
        finally
        {
            ScratchBuffer.Return(scratch);
        }
    }

    /// <summary>
    /// Decrypts single-part data
    /// </summary>
    /// <param name="mechanism">Decryption mechanism</param>
    /// <param name="keyHandle">Handle of the decryption key</param>
    /// <param name="encryptedData">Data to be decrypted</param>
    /// <returns>Decrypted data</returns>
    public byte[] Decrypt(Mechanism mechanism, ObjectHandle keyHandle, byte[] encryptedData)
    {
        ArgumentNullException.ThrowIfNull(encryptedData);
        return Decrypt(mechanism, keyHandle, encryptedData.AsSpan());
    }

    /// <summary>
    /// Decrypts multi-part data
    /// </summary>
    /// <param name="mechanism">Decryption mechanism</param>
    /// <param name="keyHandle">Handle of the decryption key</param>
    /// <param name="inputStream">Input stream from which encrypted data should be read</param>
    /// <param name="outputStream">Output stream where decrypted data should be written</param>
    public void Decrypt(Mechanism mechanism, ObjectHandle keyHandle, Stream inputStream, Stream outputStream)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);

        Enforce(mechanism, CryptoOperation.Decrypt);
        // The key is judged once, by the overload this delegates to.

        Log.SessionTrace(_logger, (ulong)_sessionId, "Decrypt2");

        ArgumentNullException.ThrowIfNull(inputStream);

        ArgumentNullException.ThrowIfNull(outputStream);

        Decrypt(mechanism, keyHandle, inputStream, outputStream, 4096);
    }

    /// <summary>
    /// Decrypts multi-part data
    /// </summary>
    /// <param name="mechanism">Decryption mechanism</param>
    /// <param name="keyHandle">Handle of the decryption key</param>
    /// <param name="inputStream">Input stream from which encrypted data should be read</param>
    /// <param name="outputStream">Output stream where decrypted data should be written</param>
    /// <param name="bufferLength">Size of read buffer in bytes</param>
    public void Decrypt(Mechanism mechanism, ObjectHandle keyHandle, Stream inputStream, Stream outputStream, int bufferLength)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);

        Enforce(mechanism, CryptoOperation.Decrypt);
        EnforceKeyStrength(keyHandle, KeyStrengthSource.ExistingKey, CryptoOperation.Decrypt);

        Log.SessionTrace(_logger, (ulong)_sessionId, "Decrypt3");

        ArgumentNullException.ThrowIfNull(inputStream);

        ArgumentNullException.ThrowIfNull(outputStream);

        if (bufferLength < 1)
            throw new ArgumentException(ValueMustBePositive, nameof(bufferLength));

        using var scope = new SessionParameterScope(this);
        CK_MECHANISM ckMechanism = mechanism.Marshal(scope, out Pkcs11ParameterBlock? mechParams);

        using var operation = BeginOperation("Decrypt");
        CKR rv = _pkcs11Library.C_DecryptInit(_sessionId, in ckMechanism, (NativeCULong)(keyHandle.ObjectId));
        operation.Begin(CKF.CKF_DECRYPT, rv, OpDecryptInit);

        bool nothingHeldBack = PumpStreamThrough(inputStream, outputStream, bufferLength,
            (ReadOnlySpan<byte> input, Span<byte> output, out NativeCULong outputLen)
                => _pkcs11Library.C_DecryptUpdate(_sessionId, input, output, lengthOnly: false, out outputLen),
            OpDecryptUpdate) && !FinalCarriesATag(mechanism.Type);

        byte[] lastPart = CallFinal(
            (Span<byte> buffer, bool lengthOnly, out NativeCULong length) => _pkcs11Library.C_DecryptFinal(_sessionId, buffer, lengthOnly, out length),
            OpDecryptFinal, bufferLength, nothingHeldBack);
        try
        {
            operation.Completed();

            mechanism.AbsorbOutput(mechParams);

            outputStream.Write(lastPart, 0, lastPart.Length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(lastPart);
        }
    }

    /// <inheritdoc cref="TryDecrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte}, Span{byte}, InputCheck?, ContextLogin?, out int)"/>
    /// <param name="mechanism">The decryption mechanism to use.</param>
    /// <param name="keyHandle">Handle of the key to decrypt with.</param>
    /// <param name="encryptedData">Ciphertext to decrypt.</param>
    /// <param name="destination">Where the plaintext goes.</param>
    /// <param name="written">The plaintext's length, whether or not it fit.</param>
    internal bool TryDecrypt(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> encryptedData, Span<byte> destination, out int written)
        => TryDecrypt(mechanism, keyHandle, encryptedData, destination, checkInput: null, context: null, out written);

    /// <summary>
    /// Decrypts <paramref name="encryptedData"/> into <paramref name="destination"/>. Returns
    /// <see langword="false"/> only when the plaintext is longer than <paramref name="destination"/>;
    /// <paramref name="written"/> is then its length, the operation has still been completed, and
    /// <paramref name="destination"/> is cleared.
    /// </summary>
    /// <remarks>
    /// A module that wants an output buffer larger than the plaintext (SoftHSM 2.7's AEAD decrypt asks
    /// for the ciphertext's length) does not make this fail: the plaintext goes through a zeroized
    /// <see cref="ScratchBuffer"/> instead, and after the first time the quirk is known for the slot and
    /// mechanism, so later decrypts go there directly in one call.
    /// </remarks>
    /// <param name="mechanism">The decryption mechanism to use.</param>
    /// <param name="keyHandle">Handle of the key to decrypt with.</param>
    /// <param name="encryptedData">Ciphertext to decrypt.</param>
    /// <param name="destination">Where the plaintext goes.</param>
    /// <param name="checkInput">Refuses a ciphertext the key cannot have produced; see <see cref="InputCheck"/>.</param>
    /// <param name="context">
    /// The context login for a key with <c>CKA_ALWAYS_AUTHENTICATE</c>, prepared before the lease, or
    /// <see langword="null"/>; as for <see cref="Decrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte}, InputCheck?, ContextLogin?)"/>.
    /// </param>
    /// <param name="written">The plaintext's length, whether or not it fit.</param>
    internal bool TryDecrypt(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> encryptedData, Span<byte> destination,
        InputCheck? checkInput, ContextLogin? context, out int written)
        => RunSinglePart(mechanism, keyHandle, encryptedData, destination,
            new SinglePartOptions(Encrypt: false, GrowIfNeeded: false, checkInput, context), out written, out _);

    /// <summary>How <see cref="RunSinglePart"/> runs: the direction, what to do with output that does not fit, and the checks and login around the call.</summary>
    /// <param name="Encrypt">Encrypt, or decrypt.</param>
    /// <param name="GrowIfNeeded">
    /// When the output does not fit, return it in a new array of exactly its length instead of returning
    /// <see langword="false"/>.
    /// </param>
    /// <param name="CheckInput">Refuses an input the key cannot have produced; see <see cref="InputCheck"/>.</param>
    /// <param name="Context">The context login sent after every <c>C_DecryptInit</c>, or <see langword="null"/>.</param>
    private readonly record struct SinglePartOptions(bool Encrypt, bool GrowIfNeeded, InputCheck? CheckInput = null, ContextLogin? Context = null);

    /// <summary>
    /// One initialized single-part operation's fixed inputs, which every call into the module for it
    /// repeats: the direction, the marshalled mechanism (alive in the caller's parameter scope), the key,
    /// the context login a restart sends again, and the input.
    /// </summary>
    private readonly ref struct SinglePart
    {
        private readonly ref readonly CK_MECHANISM _mechanism;

        internal SinglePart(bool encrypt, ref readonly CK_MECHANISM mechanism, CKM mechanismType, ObjectHandle key,
            ContextLogin? context, ReadOnlySpan<byte> input)
        {
            Encrypt = encrypt;
            _mechanism = ref mechanism;
            MechanismType = mechanismType;
            Key = key;
            Context = context;
            Input = input;
        }

        /// <summary>Encrypt, or decrypt.</summary>
        internal bool Encrypt { get; }

        /// <summary>The marshalled mechanism.</summary>
        internal ref readonly CK_MECHANISM Mechanism => ref _mechanism;

        /// <summary>The mechanism's type, which keys the slot's decrypt quirk.</summary>
        internal CKM MechanismType { get; }

        /// <summary>The key.</summary>
        internal ObjectHandle Key { get; }

        /// <summary>The context login, sent again after a restart's init.</summary>
        internal ContextLogin? Context { get; }

        /// <summary>The data to transform.</summary>
        internal ReadOnlySpan<byte> Input { get; }

        /// <summary>The transforming function's name, for errors.</summary>
        internal string Function => Encrypt ? OpEncrypt : OpDecrypt;

        /// <summary>The init function's name, for errors.</summary>
        internal string InitFunction => Encrypt ? OpEncryptInit : OpDecryptInit;
    }

    /// <summary>
    /// One single-part <c>C_Encrypt</c> or <c>C_Decrypt</c>, from the policy check to the result, writing
    /// into <paramref name="destination"/>.
    /// </summary>
    /// <param name="mechanism">The mechanism.</param>
    /// <param name="keyHandle">The key.</param>
    /// <param name="input">The data to transform.</param>
    /// <param name="destination">Where the output goes when it fits.</param>
    /// <param name="options">The direction, the growth rule, the input check and the context login.</param>
    /// <param name="written">The output's length, whether or not it fit.</param>
    /// <param name="grown">The output, when it did not fit and <see cref="SinglePartOptions.GrowIfNeeded"/> was set.</param>
    /// <returns><see langword="false"/> when the output did not fit and was not kept.</returns>
    private bool RunSinglePart(Mechanism mechanism, ObjectHandle keyHandle, ReadOnlySpan<byte> input, Span<byte> destination,
        in SinglePartOptions options, out int written, out byte[]? grown)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);

        bool encrypt = options.Encrypt;
        CryptoOperation cryptoOperation = encrypt ? CryptoOperation.Encrypt : CryptoOperation.Decrypt;
        Enforce(mechanism, cryptoOperation);
        EnforceKeyStrength(keyHandle, KeyStrengthSource.ExistingKey, cryptoOperation);
        options.CheckInput?.Invoke(input);

        Log.SessionTrace(_logger, (ulong)_sessionId, encrypt ? "Encrypt1" : "Decrypt1");

        CheckContextLogin(options.Context);

        using var scope = new SessionParameterScope(this);
        CK_MECHANISM ckMechanism = mechanism.Marshal(scope, out Pkcs11ParameterBlock? mechParams);
        var call = new SinglePart(encrypt, in ckMechanism, mechanism.Type, keyHandle, options.Context, input);

        using var operation = BeginOperation(encrypt ? "Encrypt" : "Decrypt");
        operation.Begin(encrypt ? CKF.CKF_ENCRYPT : CKF.CKF_DECRYPT, InitSinglePart(call), call.InitFunction);

        bool kept;
        try
        {
            AuthenticateContext(options.Context);
            kept = TransformSinglePart(call, destination, options.GrowIfNeeded, out written, out grown);
        }
        catch
        {
            // A token can write into the output before it fails: part of the plaintext, or plaintext
            // whose tag or integrity check then failed. None of it outlives the call.
            CryptographicOperations.ZeroMemory(destination);
            throw;
        }
        operation.Completed();

        // A ChaCha20-Poly1305 call the module completed shows the unit it reads ulNonceLen in: the two cannot be
        // confused, since no nonce length in bytes (8, 12) is one in bits (64, 96). Learned here rather than by the
        // adapter that probes for it, which reaches the library only through its public surface.
        if (mechanism.Type == CKM.CKM_CHACHA20_POLY1305 && mechanism.Parameters is CkmSalsa20ChaCha20Poly1305Params chaCha)
            _behavior.LearnChaCha20Poly1305NonceLengthInBits(chaCha.NonceLengthInBits);

        // Inside the scope's lifetime: the parameter block the token may have written into (an AEAD
        // IV, say) is still allocated. After `scope` is disposed the bytes are zeroized and freed.
        mechanism.AbsorbOutput(mechParams);

        return kept;
    }

    /// <summary>
    /// The transforming call of <see cref="RunSinglePart"/>, on an initialized operation. Whatever
    /// happens, the operation is finished when this returns or throws, and
    /// <paramref name="destination"/> holds output only if this returns <see langword="true"/> without
    /// <paramref name="grown"/>.
    /// </summary>
    private bool TransformSinglePart(SinglePart call, Span<byte> destination, bool growIfNeeded, out int written, out byte[]? grown)
    {
        ModuleBehaviorState behavior = _behavior;
        if (!call.Encrypt && destination.Length < call.Input.Length
            && behavior.DecryptWantsInputSizedOutput((ulong)_slotId, call.MechanismType))
        {
            byte[] scratch = FinishSinglePartInScratch(call, call.Input.Length, out written);
            return DeliverFromScratch(scratch, written, destination, growIfNeeded, out grown);
        }

        CKR rv = CallSinglePart(call, destination, lengthOnly: false, out NativeCULong length);
        if (rv == CKR.CKR_OK)
        {
            grown = null;
            written = ReportedLength.Written(length, destination.Length, call.Function);
            return true;
        }

        CryptographicOperations.ZeroMemory(destination);
        if (rv != CKR.CKR_BUFFER_TOO_SMALL)
            throw Failure(rv, call.Function);

        // PKCS#11 v3.2 §5.2: the module reports the length it needs and leaves the operation active. A
        // length no longer than the destination was not reported (opencryptoki leaves the caller's in
        // place), so it is asked for; NSS answers that query with CKR_OPERATION_NOT_INITIALIZED, having
        // ended the operation, which is then started again.
        if ((ulong)length <= (ulong)destination.Length)
        {
            rv = CallSinglePart(call, default, lengthOnly: true, out length);
            if (rv == CKR.CKR_OPERATION_NOT_INITIALIZED)
                length = RestartSinglePart(call);
            else
                ThrowIfError(rv, call.Function);
        }

        // The reported length can exceed the result (a module that sizes the output from the input), so
        // the operation is finished in a buffer of that size and the result itself decides.
        byte[] sized = FinishSinglePartInScratch(call, ReportedLength.ForAllocation(length, call.Function), out written);
        if (!call.Encrypt && written <= destination.Length)
            behavior.LearnDecryptWantsInputSizedOutput((ulong)_slotId, call.MechanismType);
        return DeliverFromScratch(sized, written, destination, growIfNeeded, out grown);
    }

    /// <summary>
    /// Finishes an active single-part operation into a <see cref="ScratchBuffer"/> of
    /// <paramref name="size"/> bytes, the size the module asked for, or of the size the array-returning
    /// <see cref="Encrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte})"/> and
    /// <see cref="Decrypt(Mechanism, ObjectHandle, ReadOnlySpan{byte})"/> start with when that is larger.
    /// The caller returns the buffer.
    /// </summary>
    /// <remarks>
    /// The reported size is not trusted below that floor: NSS softoken answers a length query with the
    /// input length plus two cipher blocks, and its AES-GCM context has a block size of 0, so the length
    /// it reports has no room for the tag. Nor does it report one on <c>CKR_BUFFER_TOO_SMALL</c>.
    /// A <c>CKR_BUFFER_TOO_SMALL</c> here is followed once, at the size the module then reports. A module
    /// that ends the operation on <c>CKR_BUFFER_TOO_SMALL</c>, against PKCS#11 v3.2 §5.2 (NSS softoken's
    /// classic <c>C_Encrypt</c> and <c>C_Decrypt</c> do), answers the next call with
    /// <c>CKR_OPERATION_NOT_INITIALIZED</c>: the operation is then started again (<see cref="RestartSinglePart"/>),
    /// its length queried, and run once.
    /// </remarks>
    private byte[] FinishSinglePartInScratch(SinglePart call, int size, out int written)
    {
        int floor = call.Encrypt ? (int)Math.Min((long)call.Input.Length + 16, Array.MaxLength) : call.Input.Length;
        size = Math.Max(size, floor);
        byte[] scratch = ScratchBuffer.Rent(size);
        try
        {
            CKR rv = CallSinglePart(call, scratch.AsSpan(0, size), lengthOnly: false, out NativeCULong length);
            if (rv == CKR.CKR_BUFFER_TOO_SMALL && (ulong)length > (ulong)size)
            {
                size = ReportedLength.ForAllocation(length, call.Function);
                ScratchBuffer.Return(scratch);
                scratch = ScratchBuffer.Rent(size);
                rv = CallSinglePart(call, scratch.AsSpan(0, size), lengthOnly: false, out length);
            }

            if (rv == CKR.CKR_OPERATION_NOT_INITIALIZED)
            {
                int needed = Math.Max(ReportedLength.ForAllocation(RestartSinglePart(call), call.Function), floor);
                if (needed > scratch.Length)
                {
                    ScratchBuffer.Return(scratch);
                    scratch = ScratchBuffer.Rent(needed);
                }
                size = needed;
                rv = CallSinglePart(call, scratch.AsSpan(0, size), lengthOnly: false, out length);
            }

            ThrowIfError(rv, call.Function);
            written = ReportedLength.Written(length, size, call.Function);
            return scratch;
        }
        catch
        {
            ScratchBuffer.Return(scratch);
            throw;
        }
    }

    /// <summary>
    /// Starts the single-part operation again, after a module ended it on <c>CKR_BUFFER_TOO_SMALL</c>,
    /// and returns the output length it reports. A key with <c>CKA_ALWAYS_AUTHENTICATE</c> is
    /// authenticated again after the new init, as after the first (<see cref="AuthenticateContext"/>).
    /// </summary>
    private NativeCULong RestartSinglePart(SinglePart call)
    {
        ThrowIfError(InitSinglePart(call), call.InitFunction);
        AuthenticateContext(call.Context);

        CKR rv = CallSinglePart(call, default, lengthOnly: true, out NativeCULong length);
        ThrowIfError(rv, call.Function);
        return length;
    }

    /// <summary>
    /// Moves a finished result out of <paramref name="scratch"/>, which is returned here: into
    /// <paramref name="destination"/> when it fits, into a new array when it does not and
    /// <paramref name="growIfNeeded"/> is set, and nowhere otherwise. <paramref name="destination"/> is
    /// cleared whenever it does not receive the result, so a <see langword="false"/> leaves it the same
    /// on every path.
    /// </summary>
    private static bool DeliverFromScratch(byte[] scratch, int written, Span<byte> destination, bool growIfNeeded, out byte[]? grown)
    {
        try
        {
            grown = null;
            if (written <= destination.Length)
            {
                scratch.AsSpan(0, written).CopyTo(destination);
                return true;
            }
            CryptographicOperations.ZeroMemory(destination);
            if (growIfNeeded)
            {
                grown = scratch.AsSpan(0, written).ToArray();
                return true;
            }
            return false;
        }
        finally
        {
            ScratchBuffer.Return(scratch);
        }
    }

    /// <summary><c>C_EncryptInit</c> or <c>C_DecryptInit</c> for <paramref name="call"/>.</summary>
    private CKR InitSinglePart(SinglePart call)
        => call.Encrypt
            ? _pkcs11Library.C_EncryptInit(_sessionId, in call.Mechanism, (NativeCULong)call.Key.ObjectId)
            : _pkcs11Library.C_DecryptInit(_sessionId, in call.Mechanism, (NativeCULong)call.Key.ObjectId);

    /// <summary><c>C_Encrypt</c> or <c>C_Decrypt</c> of <paramref name="call"/>'s input into <paramref name="output"/>.</summary>
    private CKR CallSinglePart(SinglePart call, Span<byte> output, bool lengthOnly, out NativeCULong length)
        => call.Encrypt
            ? _pkcs11Library.C_Encrypt(_sessionId, call.Input, output, lengthOnly, out length)
            : _pkcs11Library.C_Decrypt(_sessionId, call.Input, output, lengthOnly, out length);

    /// <summary>
    /// One-shot AEAD decrypt via the PKCS#11 v3.0 message-based API
    /// (C_MessageDecryptInit + C_DecryptMessage + C_MessageDecryptFinal). The tag is
    /// supplied through <paramref name="messageParams"/> (constructed via the matching
    /// <c>ForDecrypt</c> factory) and verified by the token.
    /// </summary>
    /// <param name="mechanism">AEAD mechanism. Without a parameter of its own, <c>C_MessageDecryptInit</c> receives <paramref name="messageParams"/> as its parameter.</param>
    /// <param name="keyHandle">Symmetric key handle.</param>
    /// <param name="messageParams">Per-message parameters carrying the nonce and tag.</param>
    /// <param name="associatedData">Optional AAD that was bound at encrypt time.</param>
    /// <param name="ciphertext">Ciphertext bytes (without the tag).</param>
    /// <returns>Plaintext.</returns>
    /// <param name="context">
    /// The context login for a key with <c>CKA_ALWAYS_AUTHENTICATE</c>, prepared before the lease
    /// (<see cref="ContextLogin.Prepare"/>), or <see langword="null"/>: sent after <c>C_MessageDecryptInit</c> (see
    /// <see cref="AuthenticateContext"/>).
    /// </param>
    /// <exception cref="Pkcs11NotSupportedException">The bound interface lacks the message API (<see cref="LowLevelPkcs11Library.ApiSet"/>), so nothing was sent.</exception>
    /// <exception cref="Pkcs11Exception"><see cref="CKR.CKR_AEAD_DECRYPT_FAILED"/> on tag-verification failure.</exception>
    public byte[] MessageDecrypt(
        Mechanism mechanism,
        ObjectHandle keyHandle,
        MechanismParameters messageParams,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext,
        ContextLogin? context = null)
    {
        using var _ = AcquireExclusive();

        ArgumentNullException.ThrowIfNull(mechanism);
        ArgumentNullException.ThrowIfNull(messageParams);

        EnforceMessage(mechanism, messageParams, CryptoOperation.Decrypt);
        EnforceKeyStrength(keyHandle, KeyStrengthSource.ExistingKey, CryptoOperation.Decrypt);

        Log.SessionTrace(_logger, (ulong)_sessionId, "MessageDecrypt");
        _pkcs11Library.ThrowIfNotSupported(Pkcs11ApiSet.MessageEncryption, OpMessageDecryptInit, OpDecryptMessage);

        CheckContextLogin(context);

        // One scope for the whole operation: it owns the mechanism's parameter block and the
        // per-message block below, and outlives every native call that reads or writes them.
        using var scope = new SessionParameterScope(this);
        // The per-message parameter stands in for a mechanism without its own (see MessageInitMechanism); it is
        // marshalled again for the message, and what the Init leaves in this copy is not read back.
        Mechanism init = MessageInitMechanism(mechanism, messageParams);
        CK_MECHANISM ckMechanism = init.Marshal(scope, out Pkcs11ParameterBlock? mechParams);
        CKR rv = _pkcs11Library.C_MessageDecryptInit(_sessionId, in ckMechanism, (NativeCULong)keyHandle.ObjectId);
        ThrowIfError(rv, OpMessageDecryptInit);

        if (ReferenceEquals(init, mechanism))
            mechanism.AbsorbOutput(mechParams);

        try
        {
            // Inside the try, so a failed context login still ends the message operation below.
            AuthenticateContext(context);

            Pkcs11ParameterBlock messageBlock = messageParams.BuildMarshalable(scope);

            var state = (Core: this, Message: messageBlock);
            byte[] pt = CallWithLengthProbe(in state, associatedData, ciphertext,
                static (in s, ad, ct, buf, lengthOnly, out len)
                    => s.Core._pkcs11Library.C_DecryptMessage(s.Core._sessionId, s.Message.Pointer, (NativeCULong)s.Message.Length, ad, ct, buf, lengthOnly, out len),
                OpDecryptMessage,
                KeepsTagInTheParameter(mechanism.Type) ? ciphertext.Length : null);

            messageParams.AbsorbOutput(messageBlock);

            return pt;
        }
        finally
        {
            // No OperationScope here (C_MessageDecryptFinal ends the operation): a refused context login is this
            // operation's only, never one a later cancel on this session finds.
            _contextFailure = ContextFailure.None;
            CKR finalRv = _pkcs11Library.C_MessageDecryptFinal(_sessionId);
            if (finalRv != CKR.CKR_OK)
                Log.MessageDecryptFinalFailed(_logger, finalRv);
        }
    }
}
