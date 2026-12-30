namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

/// <summary>
/// The AEAD wrappers' single-part token encrypt, writing the ciphertext and tag into the caller's spans
/// rather than into an array that is then copied.
/// </summary>
internal static class AeadEncryption
{
    // The algorithm argument names the algorithm in errors, e.g. "AES-GCM".

    /// <summary>
    /// Single-part <c>C_Encrypt</c>, whose output is the ciphertext followed by the tag, split into
    /// <paramref name="ciphertext"/> and <paramref name="tag"/> through one <see cref="AeadBuffer"/>.
    /// </summary>
    public static void EncryptConcatenated(Pkcs11Key key, Mechanism mechanism, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag, string algorithm)
    {
        int length = plaintext.Length + tag.Length;
        byte[] output = AeadBuffer.Rent(length);
        try
        {
            if (!key.TryEncrypt(mechanism, plaintext, output.AsSpan(0, length), out int written))
                throw ModuleOutput.TooLong("C_Encrypt", $"{algorithm} ciphertext and tag", length);
            if (written != length)
            {
                throw ModuleOutput.WrongLength("C_Encrypt", $"{algorithm} ciphertext and tag",
                    written, length);
            }
            output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
            output.AsSpan(plaintext.Length, tag.Length).CopyTo(tag);
        }
        finally
        {
            AeadBuffer.Return(output);
        }
    }
}
