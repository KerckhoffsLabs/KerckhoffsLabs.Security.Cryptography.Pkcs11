using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;

using static KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal.Pkcs11Operations;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;

internal sealed partial class Pkcs11SessionCore
{
    // ---- Marshalling helpers (shared by the wrapper methods) ----

    private const string ValueMustBePositive = "Value has to be positive number";

    /// <summary>
    /// Marshals a managed attribute list into a <c>CK_ATTRIBUTE[]</c> template, returning <see langword="null"/>
    /// (and length 0) when <paramref name="attributes"/> is <see langword="null"/> — the PKCS#11 convention of a
    /// null template meaning "no attributes".
    /// </summary>
    /// <remarks>
    /// <b>Callers must <c>GC.KeepAlive</c> the source collection until after the native call.</b> The
    /// returned array holds raw copies of each attribute's <c>pValue</c> pointer and no reference to
    /// the <see cref="ObjectAttribute"/> that owns the buffer, so once this returns, nothing else
    /// keeps those attributes reachable — and <see cref="ObjectAttribute"/> has a finalizer that
    /// zeroizes and frees. Left unrooted, a caller passing a temporary template can have its buffers
    /// wiped mid-call.
    /// </remarks>
    private static CK_ATTRIBUTE[]? BuildTemplate(List<ObjectAttribute>? attributes)
    {
        if (attributes is null)
            return null;

        CK_ATTRIBUTE[] template = new CK_ATTRIBUTE[attributes.Count];
        for (int i = 0; i < attributes.Count; i++)
            template[i] = attributes[i].CkAttribute;
        return template;
    }

    /// <summary>
    /// Builds a key-creation template from the caller's <paramref name="attributes"/> followed by the
    /// appended <paramref name="secureDefaults"/>. Returns <see langword="null"/> (length 0) only when both are
    /// empty, matching the "null template = no attributes" convention.
    /// </summary>
    private static CK_ATTRIBUTE[]? BuildTemplateWithDefaults(List<ObjectAttribute>? attributes, ReadOnlyDisposableList<ObjectAttribute> secureDefaults)
    {
        int attrCount = attributes?.Count ?? 0;
        int total = attrCount + secureDefaults.Count;
        if (total == 0)
            return null;

        CK_ATTRIBUTE[] template = new CK_ATTRIBUTE[total];
        int idx = 0;
        for (int i = 0; i < attrCount; i++)
            template[idx++] = attributes![i].CkAttribute;
        foreach (ObjectAttribute d in secureDefaults)
            template[idx++] = d.CkAttribute;
        return template;
    }

    /// <summary>
    /// Interprets a verify return value: <see langword="true"/> on <see cref="CKR.CKR_OK"/>, <see langword="false"/> on
    /// <see cref="CKR.CKR_SIGNATURE_INVALID"/> or <see cref="CKR.CKR_SIGNATURE_LEN_RANGE"/> (a signature that is
    /// invalid on its length alone, as SoftHSM2 and Kryoptic report a truncated one), and throws
    /// <see cref="Pkcs11Exception"/> for any other code (tagged with <paramref name="operation"/>).
    /// </summary>
    /// <remarks>
    /// PKCS#11 returns <see cref="CKR.CKR_SIGNATURE_LEN_RANGE"/> for a signature that is invalid solely on the
    /// basis of its length: it does not verify, as the BCL's own verifiers report for a malformed signature,
    /// rather than an operational failure.
    /// </remarks>
    private bool IsVerified(CKR rv, string operation)
    {
        if (rv == CKR.CKR_OK) return true;
        if (rv is CKR.CKR_SIGNATURE_INVALID or CKR.CKR_SIGNATURE_LEN_RANGE) return false;
        throw Failure(rv, operation);
    }

    /// <summary>
    /// <see cref="IsVerified(CKR, string)"/>, except that a MAC whose length the mechanism fixes is
    /// <see langword="false"/> at any other <paramref name="signatureLength"/>, whatever the module answered.
    /// </summary>
    /// <remarks>
    /// The module's answer is no use for such a MAC. NSS since 3.126 compares only the first
    /// <c>min(macLen, sigLen)</c> bytes of a non-general HMAC and leaves the length to the caller, so it
    /// answers <see cref="CKR.CKR_OK"/> for a truncated or empty MAC; NSS 3.51 answers a short one with
    /// CKR_DEVICE_ERROR. A key or mechanism error has already surfaced from the init call, which is
    /// checked before this.
    /// </remarks>
    private bool IsVerified(CKR rv, string operation, CKM mechanism, int signatureLength)
        => (KnownOutputLength.Of(mechanism) is not { } macLength || signatureLength == macLength)
           && IsVerified(rv, operation);

    /// <summary>One step of a Cryptoki two-call length probe: invoke with <paramref name="lengthOnly"/> to
    /// learn the size, then again with the allocated buffer. Capacity comes from the buffer itself, so
    /// the two can never disagree.</summary>
    private delegate CKR LengthProbedCall(Span<byte> buffer, bool lengthOnly, out NativeCULong length);

    /// <summary>
    /// One call into the module for <see cref="CallWithLengthProbe"/>: what the call needs besides its
    /// inputs and buffer (the core, the mechanism, the key) comes in <paramref name="state"/>, so the
    /// call can be a static lambda and a probe allocates no closure or delegate. The inputs are passed
    /// in rather than captured, because a lambda cannot capture a span, and copying one into an array
    /// to capture would leave a plaintext copy on the heap.
    /// </summary>
    /// <param name="state">The call's state, as the caller passed it to the probe.</param>
    /// <param name="first">The operation's first input (or its only one, or none).</param>
    /// <param name="second">Its second input, such as a message's payload after its associated data.</param>
    /// <param name="buffer">The output buffer; empty with <paramref name="lengthOnly"/>.</param>
    /// <param name="lengthOnly">Whether the call only asks for the output length.</param>
    /// <param name="length">The length the module reports.</param>
    private delegate CKR ProbedCall<TState>(in TState state, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second,
        Span<byte> buffer, bool lengthOnly, out NativeCULong length);

    /// <summary>Starts a probed operation again (see <see cref="CallWithLengthProbe"/>'s <c>restart</c>).</summary>
    /// <param name="state">The call's state, as the caller passed it to the probe.</param>
    private delegate CKR ProbeRestart<TState>(in TState state);

    /// <summary>
    /// Runs the PKCS#11 two-call pattern: query the output length, allocate, fill,
    /// and return exactly what the module reports writing.
    /// </summary>
    /// <remarks>
    /// Every length the module reports is checked through <see cref="ReportedLength"/>: one it cannot
    /// have written (larger than the buffer) or cannot mean (<c>CK_UNAVAILABLE_INFORMATION</c>) is
    /// refused, never padded or truncated. A <c>CKR_BUFFER_TOO_SMALL</c> on the fill call leaves the
    /// operation active (PKCS#11 v3.2 §5.2), so it is retried once with the size the module then asks
    /// for. A trimmed buffer, or one the module refused or failed to fill, is zeroized, since for a
    /// decryption it holds plaintext.
    /// <para>
    /// The probe is an instance method so that every failure goes through the instance
    /// <see cref="ThrowIfError"/>, which records a lost session.
    /// </para>
    /// </remarks>
    /// <typeparam name="TState">What <paramref name="call"/> and <paramref name="restart"/> need, so both can be static lambdas.</typeparam>
    /// <param name="state">Passed to every call and to the restart.</param>
    /// <param name="first">The operation's first input, passed to every call.</param>
    /// <param name="second">Its second input, passed to every call.</param>
    /// <param name="call">One call into the module.</param>
    /// <param name="operation">The function, for errors.</param>
    /// <param name="guess">
    /// The output length when the mechanism fixes it (<see cref="KnownOutputLength"/>). The output is then
    /// sized up front and filled in one call; a wrong guess is trimmed, or corrected through
    /// <c>CKR_BUFFER_TOO_SMALL</c>.
    /// </param>
    /// <param name="restart">
    /// Starts the operation again, for a module that ends it on <c>CKR_BUFFER_TOO_SMALL</c> against PKCS#11
    /// v3.2 §5.2 (NSS does): the retry then fails with <c>CKR_OPERATION_NOT_INITIALIZED</c>, and the output
    /// is found with a length query on the restarted operation instead.
    /// </param>
    private byte[] CallWithLengthProbe<TState>(in TState state, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second,
        ProbedCall<TState> call, string operation, int? guess = null, ProbeRestart<TState>? restart = null)
    {
        if (guess is int guessed)
        {
            byte[] guessBuffer = new byte[guessed];
            CKR filled = call(in state, first, second, guessBuffer, lengthOnly: false, out NativeCULong written);
            if (filled != CKR.CKR_BUFFER_TOO_SMALL)
                return Filled(guessBuffer, filled, written, operation);
            CryptographicOperations.ZeroMemory(guessBuffer);

            // PKCS#11 v3.2 §5.2 has the module report the length it needs, but some leave the length
            // as it was (opencryptoki's ec_sign does). Only a length past the guess was reported; with
            // any other, the operation is still active and the module is asked below.
            if ((ulong)written > (ulong)guessed)
            {
                byte[] sized = new byte[ReportedLength.ForAllocation(written, operation)];
                filled = call(in state, first, second, sized, lengthOnly: false, out written);
                if (filled != CKR.CKR_OPERATION_NOT_INITIALIZED || restart is null)
                    return Filled(sized, filled, written, operation);
                CryptographicOperations.ZeroMemory(sized);
                ThrowIfError(restart(in state), operation);
            }
        }

        CKR rv = call(in state, first, second, default, lengthOnly: true, out NativeCULong reported);
        ThrowIfError(rv, operation);

        byte[] buffer = new byte[ReportedLength.ForAllocation(reported, operation)];
        rv = call(in state, first, second, buffer, lengthOnly: false, out reported);
        if (rv == CKR.CKR_BUFFER_TOO_SMALL)
        {
            CryptographicOperations.ZeroMemory(buffer);
            buffer = new byte[ReportedLength.ForAllocation(reported, operation)];
            rv = call(in state, first, second, buffer, lengthOnly: false, out reported);
        }

        return Filled(buffer, rv, reported, operation);
    }

    /// <summary>A single-part output: its length in the caller's buffer, or the array it was returned in.</summary>
    private readonly record struct OutputResult(int Written, byte[]? Array);

    /// <summary>
    /// How a single-part operation's output is produced: the call into the module, the restart for a module that ends
    /// the operation on <c>CKR_BUFFER_TOO_SMALL</c>, the function's name for errors, and the length the mechanism
    /// fixes, if it does.
    /// </summary>
    private readonly record struct OutputCall<TState>(ProbedCall<TState> Call, ProbeRestart<TState> Restart, string Operation, int? Guess);

    /// <summary>
    /// Finishes a single-part operation's output: into <paramref name="destination"/> through <see cref="TryCallInto"/>
    /// when <paramref name="intoDestination"/>, otherwise into an array through <see cref="CallWithLengthProbe"/>,
    /// sized from the guess when the mechanism fixes the length.
    /// </summary>
    /// <returns><see langword="false"/> only when the output does not fit <paramref name="destination"/>.</returns>
    private bool FinishOutput<TState>(in TState state, ReadOnlySpan<byte> input, in OutputCall<TState> how,
        Span<byte> destination, bool intoDestination, out OutputResult result)
    {
        if (intoDestination)
        {
            bool fits = TryCallInto(in state, input, how.Call, how.Operation, destination, out int written, how.Restart);
            result = new OutputResult(written, null);
            return fits;
        }

        byte[] output = CallWithLengthProbe(in state, input, [], how.Call, how.Operation, how.Guess, how.Restart);
        result = new OutputResult(output.Length, output);
        return true;
    }

    /// <summary>
    /// <see cref="CallWithLengthProbe"/>'s counterpart for a caller's buffer: one call straight into
    /// <paramref name="destination"/>, and no length query when the output fits.
    /// </summary>
    /// <remarks>
    /// A <c>CKR_BUFFER_TOO_SMALL</c> leaves the operation active (PKCS#11 v3.2 §5.2), so it is finished in a buffer
    /// of the size the module asks for, which is then zeroized: the session is free for the next operation, and the
    /// output's real length decides. It is copied into <paramref name="destination"/> when it fits after all (a
    /// module may ask for more room than it uses); otherwise this returns <see langword="false"/> with
    /// <paramref name="written"/> set to the length needed. That length comes from a length-only call, not from the
    /// <c>CKR_BUFFER_TOO_SMALL</c> answer: §5.2 has the module set it there, but opencryptoki leaves it as it was, and
    /// NSS's RSA <c>C_Sign</c> sets it from a variable it never wrote, so it holds whatever was on the stack (a value
    /// past <see cref="Array.MaxLength"/>, or a gigabyte to allocate for a signature that does not fit). The extra
    /// call is made only when the output does not fit. A module that ended the operation on
    /// <c>CKR_BUFFER_TOO_SMALL</c> (NSS) is started again through <paramref name="restart"/>, as in
    /// <see cref="CallWithLengthProbe"/>.
    /// <para>
    /// <paramref name="destination"/> is cleared whenever it does not receive the output, so after
    /// <see langword="false"/> or an exception it holds nothing a module wrote.
    /// </para>
    /// </remarks>
    /// <returns><see langword="false"/> when the output is longer than <paramref name="destination"/>.</returns>
    private bool TryCallInto<TState>(in TState state, ReadOnlySpan<byte> input, ProbedCall<TState> call, string operation,
        Span<byte> destination, out int written, ProbeRestart<TState>? restart = null)
    {
        CKR rv = call(in state, input, [], destination, lengthOnly: false, out NativeCULong length);
        try
        {
            if (rv == CKR.CKR_OK)
            {
                written = ReportedLength.Written(length, destination.Length, operation);
                return true;
            }

            if (rv != CKR.CKR_BUFFER_TOO_SMALL)
                ThrowIfError(rv, operation);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(destination);
            throw;
        }

        CryptographicOperations.ZeroMemory(destination);
        length = QueryLength(in state, input, call, operation, restart);

        byte[] output = new byte[ReportedLength.ForAllocation(length, operation)];
        try
        {
            rv = call(in state, input, [], output, lengthOnly: false, out length);
            if (rv == CKR.CKR_OPERATION_NOT_INITIALIZED && restart is not null)
            {
                CryptographicOperations.ZeroMemory(output);
                ThrowIfError(restart(in state), operation);
                output = new byte[ReportedLength.ForAllocation(QueryLength(in state, input, call, operation, restart: null), operation)];
                rv = call(in state, input, [], output, lengthOnly: false, out length);
            }
            else if (rv == CKR.CKR_BUFFER_TOO_SMALL)
            {
                CryptographicOperations.ZeroMemory(output);
                output = new byte[ReportedLength.ForAllocation(length, operation)];
                rv = call(in state, input, [], output, lengthOnly: false, out length);
            }

            ThrowIfError(rv, operation);
            written = ReportedLength.Written(length, output.Length, operation);
            if (written > destination.Length)
                return false;

            output.AsSpan(0, written).CopyTo(destination);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>
    /// The output length of an active operation, from a length-only call; for a module that ended the operation
    /// (<c>CKR_OPERATION_NOT_INITIALIZED</c>), after starting it again through <paramref name="restart"/>.
    /// </summary>
    private NativeCULong QueryLength<TState>(in TState state, ReadOnlySpan<byte> input, ProbedCall<TState> call, string operation,
        ProbeRestart<TState>? restart)
    {
        CKR rv = call(in state, input, [], default, lengthOnly: true, out NativeCULong length);
        if (rv == CKR.CKR_OPERATION_NOT_INITIALIZED && restart is not null)
        {
            ThrowIfError(restart(in state), operation);
            rv = call(in state, input, [], default, lengthOnly: true, out length);
        }

        ThrowIfError(rv, operation);
        return length;
    }

    /// <summary><c>C_DigestFinal</c> as a <see cref="ProbedCall{TState}"/> on the session itself.</summary>
    private static readonly ProbedCall<Pkcs11SessionCore> DigestFinalCall =
        static (in core, _, _, buffer, lengthOnly, out length) => core._pkcs11Library.C_DigestFinal(core._sessionId, buffer, lengthOnly, out length);

    /// <summary>
    /// What a fill call wrote into <paramref name="buffer"/> (see <see cref="ReportedLength.Trim"/>), or
    /// the failure it returned. On a failure <paramref name="buffer"/> is zeroized first: a module can
    /// write into it before it fails, and for a decryption that is plaintext, perhaps plaintext whose
    /// tag check then failed.
    /// </summary>
    private byte[] Filled(byte[] buffer, CKR rv, NativeCULong written, string operation)
    {
        try
        {
            ThrowIfError(rv, operation);
            return ReportedLength.Trim(buffer, written, operation);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw;
        }
    }

    /// <summary>
    /// Whether a message-based AEAD keeps its tag in the per-message parameter, so its output is exactly as
    /// long as its input and can be sized without a length query. Some tokens run the whole AEAD on a query,
    /// tag check included, so skipping it also saves that work.
    /// </summary>
    private static bool KeepsTagInTheParameter(CKM mechanism)
        => mechanism is CKM.CKM_AES_GCM or CKM.CKM_AES_CCM or CKM.CKM_CHACHA20_POLY1305;

    /// <summary>
    /// Whether a multi-part transform with this mechanism writes a tag in its final, whatever its updates
    /// gave back.
    /// </summary>
    private static bool FinalCarriesATag(CKM mechanism)
        => mechanism is CKM.CKM_AES_GCM or CKM.CKM_AES_CCM or CKM.CKM_CHACHA20_POLY1305 or CKM.CKM_SALSA20_POLY1305;

    /// <summary>
    /// One <c>C_*Update</c> call of a multi-part transform. Every such entry point in Cryptoki has
    /// this shape — input, output, bytes written — which is what lets the five streaming loops share
    /// <see cref="PumpStreamThrough"/>.
    /// </summary>
    private delegate CKR StreamingUpdate(ReadOnlySpan<byte> input, Span<byte> output, out NativeCULong outputLen);

    /// <summary>
    /// How many times <see cref="PumpStreamThrough"/> regrows its output for one block before giving up: enough
    /// to double a one-byte buffer past any block or tag a mechanism adds.
    /// </summary>
    private const int MaxUnreportedGrowth = 8;

    /// <summary>
    /// Drives a multi-part transform over a stream: read a block, transform it, write the result,
    /// until the input is exhausted.
    /// </summary>
    /// <remarks>
    /// The output buffer is sized speculatively from <paramref name="bufferLength"/> and grown on
    /// demand, because a mechanism can expand its input (block padding, or an AEAD emitting a tag)
    /// and a token may report the true size only once it has seen the block. <c>CKR_BUFFER_TOO_SMALL</c>
    /// is a length report rather than a failure here: PKCS#11 v3.2 §5.2 requires the operation to stay
    /// active so the same block can be resubmitted, which is why the retry passes the same input
    /// again. A grown buffer is kept for the following blocks rather than re-grown each time.
    /// </remarks>
    /// <returns>Whether the updates gave back every byte they were given, so the transform holds nothing
    /// back for its final.</returns>
    private bool PumpStreamThrough(
        Stream inputStream,
        Stream outputStream,
        int bufferLength,
        StreamingUpdate update,
        string operation)
    {
        byte[] input = new byte[bufferLength];
        byte[] output = new byte[bufferLength];
        long consumed = 0, produced = 0;
        try
        {
            int bytesRead;
            while ((bytesRead = inputStream.Read(input, 0, input.Length)) > 0)
            {
                CKR rv = update(input.AsSpan(0, bytesRead), output, out NativeCULong outputLen);
                if (rv is not CKR.CKR_OK and not CKR.CKR_BUFFER_TOO_SMALL)
                    ThrowIfError(rv, operation);

                // A length no longer than the buffer was not reported (opencryptoki leaves the caller's in
                // place), and an update has no length query of its own here, so the buffer is doubled instead,
                // a bounded number of times.
                for (int grown = 0; rv == CKR.CKR_BUFFER_TOO_SMALL && grown < MaxUnreportedGrowth; grown++)
                {
                    int length = (ulong)outputLen > (ulong)output.Length
                        ? ReportedLength.ForAllocation(outputLen, operation)
                        : checked(output.Length * 2);
                    CryptographicOperations.ZeroMemory(output);
                    output = new byte[length];

                    rv = update(input.AsSpan(0, bytesRead), output, out outputLen);
                }
                ThrowIfError(rv, operation);

                int written = ReportedLength.Written(outputLen, output.Length, operation);
                outputStream.Write(output, 0, written);
                consumed += bytesRead;
                produced += written;
            }
            return produced == consumed;
        }
        finally
        {
            // One side of the transform is plaintext; neither buffer outlives the call with it.
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>
    /// The least output buffer <see cref="CallFinal"/> hands a multi-part final: the largest block a
    /// PKCS#11 block cipher holds back for it (AES's).
    /// </summary>
    private const int FinalPartMargin = 16;

    /// <summary>
    /// Runs the <c>C_*Final</c> of a multi-part transform and returns exactly what it wrote.
    /// </summary>
    /// <remarks>
    /// The output buffer is at least as large as the length the module reports, as each update's
    /// (<paramref name="bufferLength"/>) and as <see cref="FinalPartMargin"/>. PKCS#11 v3.2 §5.2 lets a
    /// length query over-report but not under-report, yet some modules do: Kryoptic's
    /// <c>CKM_AES_CBC_PAD</c> answers 0 while its last block is still held back, and a final into a
    /// buffer of that size fails and ends the operation. A <c>CKR_BUFFER_TOO_SMALL</c> grows the buffer,
    /// as <see cref="PumpStreamThrough"/> does. A failed, refused or trimmed buffer is zeroized, since
    /// for a decryption it holds plaintext.
    /// <para>
    /// The length query must not end the operation (§5.2), but NSS softoken's does whenever the final has
    /// nothing to write: it answers 0 and the final itself then returns <c>CKR_OPERATION_NOT_INITIALIZED</c>.
    /// When <paramref name="nothingHeldBack"/> says the final can have nothing to write (every input byte
    /// has already come out of the updates, and the mechanism writes no tag in its final), that answer
    /// completes the transform with no last part. Otherwise it is an error: a module that held back a
    /// block or a tag and lost it must not look like a shorter output.
    /// </para>
    /// </remarks>
    private byte[] CallFinal(LengthProbedCall final, string operation, int bufferLength, bool nothingHeldBack)
    {
        CKR rv = final(default, lengthOnly: true, out NativeCULong reported);
        ThrowIfError(rv, operation);

        byte[] buffer = new byte[Math.Max(ReportedLength.ForAllocation(reported, operation), Math.Max(bufferLength, FinalPartMargin))];
        rv = final(buffer, lengthOnly: false, out NativeCULong written);
        if (rv == CKR.CKR_OPERATION_NOT_INITIALIZED && nothingHeldBack && (ulong)reported == 0)
            return [];
        for (int grown = 0; rv == CKR.CKR_BUFFER_TOO_SMALL && grown < MaxUnreportedGrowth; grown++)
        {
            int length = (ulong)written > (ulong)buffer.Length
                ? ReportedLength.ForAllocation(written, operation)
                : checked(buffer.Length * 2);
            CryptographicOperations.ZeroMemory(buffer);
            buffer = new byte[length];

            rv = final(buffer, lengthOnly: false, out written);
        }

        return Filled(buffer, rv, written, operation);
    }

    /// <summary>Initializes the non-digest half of a combined operation (<c>C_EncryptInit</c> / <c>C_DecryptInit</c>).</summary>
    private delegate CKR TransformInit(in CK_MECHANISM mechanism, NativeCULong keyHandle);

    /// <summary>
    /// The non-digest half of a combined digest-and-transform operation: the three native calls that
    /// differ between <see cref="DigestEncrypt(Mechanism, Mechanism, ObjectHandle, Stream, Stream, int)"/>
    /// and <see cref="DecryptDigest(Mechanism, Mechanism, ObjectHandle, Stream, Stream, int)"/>, plus
    /// the <c>CKF_*</c> bit naming that half when an unwind has to cancel it. <c>DigestsTheFinalPart</c> is set
    /// when the digest is over the transform's output (a decryption): the part the final returns never went
    /// through a <c>C_*Update</c>, so the digest is fed it with <c>C_DigestUpdate</c>.
    /// </summary>
    private sealed record CombinedTransform(
        TransformInit Init, string InitOperation,
        StreamingUpdate Update, string UpdateOperation,
        LengthProbedCall Final, string FinalOperation,
        ulong CancelFlag, bool DigestsTheFinalPart);

    /// <summary>
    /// Runs a digest interleaved with a transform over a stream — <c>C_DigestEncryptUpdate</c> and
    /// <c>C_DecryptDigestUpdate</c> are the same algorithm with the roles of the two buffers swapped,
    /// so both directions are driven from here rather than written twice.
    /// </summary>
    /// <remarks>
    /// The digest and the transform are two independent active operations on the session, not one, so
    /// each is finalized separately and the unwind cancels whichever is still live. The transform's
    /// init can fail after the digest's succeeded, which is why the cancel is computed from what
    /// actually completed rather than from where the exception came from.
    /// </remarks>
    /// <returns>The digest over the input, as read by <c>C_DigestFinal</c>.</returns>
    private byte[] DigestAndTransformStream(
        Mechanism digestingMechanism,
        Mechanism transformMechanism,
        ObjectHandle keyHandle,
        Stream inputStream,
        Stream outputStream,
        int bufferLength,
        CombinedTransform transform,
        string operationName)
    {
        // Both mechanisms marshal into the same scope: the two operations run interleaved, so both
        // parameter blocks have to stay alive until the last native call returns.
        using var scope = new SessionParameterScope(this);
        CK_MECHANISM ckDigestingMechanism = digestingMechanism.Marshal(scope, out Pkcs11ParameterBlock? digestParams);

        using var operation = BeginOperation(operationName);
        CKR rv = _pkcs11Library.C_DigestInit(_sessionId, in ckDigestingMechanism);
        operation.Begin(CKF.CKF_DIGEST, rv, OpDigestInit);

        CK_MECHANISM ckTransformMechanism = transformMechanism.Marshal(scope, out Pkcs11ParameterBlock? transformParams);

        rv = transform.Init(in ckTransformMechanism, (NativeCULong)(keyHandle.ObjectId));
        operation.Begin(transform.CancelFlag, rv, transform.InitOperation);

        bool nothingHeldBack = PumpStreamThrough(inputStream, outputStream, bufferLength, transform.Update, transform.UpdateOperation)
            && !FinalCarriesATag(transformMechanism.Type);

        // Whatever the transform held back — a partial block, or an AEAD tag.
        byte[] lastPart = CallFinal(transform.Final, transform.FinalOperation, bufferLength, nothingHeldBack);
        try
        {
            operation.End(transform.CancelFlag);

            if (lastPart.Length > 0)
            {
                outputStream.Write(lastPart, 0, lastPart.Length);

                // PKCS#11 v3.2 §5.13: C_DecryptDigestUpdate digests only the plaintext it returns. What a
                // mechanism held back (the last CBC-PAD block) comes out of C_DecryptFinal, and the
                // application digests it with C_DigestUpdate before C_DigestFinal.
                if (transform.DigestsTheFinalPart)
                    ThrowIfError(_pkcs11Library.C_DigestUpdate(_sessionId, lastPart), OpDigestUpdate);
            }
        }
        finally
        {
            // For a decryption it is plaintext.
            CryptographicOperations.ZeroMemory(lastPart);
        }

        byte[] digest = CallWithLengthProbe(this, [], [], DigestFinalCall, OpDigestFinal,
            KnownOutputLength.Of(digestingMechanism.Type));
        operation.Completed();

        digestingMechanism.AbsorbOutput(digestParams);
        transformMechanism.AbsorbOutput(transformParams);

        return digest;
    }
}
