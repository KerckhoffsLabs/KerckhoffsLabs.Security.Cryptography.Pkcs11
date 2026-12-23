using System.Security.Cryptography;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

#pragma warning disable SYSLIB5006 // SlhDsa is [Experimental] in .NET 10

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Keys;

/// <summary>
/// Import of ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) keys through <c>C_CreateObject</c>, checked
/// against the BCL's <see cref="MLKem"/>, <see cref="MLDsa"/> and <see cref="SlhDsa"/>: a private key made from its
/// <c>CKA_SEED</c> is the key the BCL expands from that seed; a seed of the wrong length, or one that contradicts the
/// <c>CKA_VALUE</c> given with it, is refused; a value of the wrong length or under another parameter set's
/// <c>CKA_PARAMETER_SET</c> is refused; and an ML-KEM encapsulation key that fails the FIPS 203 §7.2 modulus check
/// never yields a shared secret.
/// </summary>
/// <remarks>
/// Each case first imports a valid key of the same kind, so a token that imports none skips rather than counting a
/// refusal. <c>acceptedBecause</c> records a backend that makes a key it should refuse: the case checks what it can
/// of that key, then skips with the reason, and fails once the backend refuses it, so the declaration goes.
/// <c>notTakenBecause</c> records a backend that refuses the valid import, as in <see cref="AcvpKnownAnswerTestCases"/>.
/// </remarks>
internal static class PqcImportTestCases
{
    // Codes PKCS#11 v3.2 §5.7 and §4.1.1 give C_CreateObject for a template it cannot make a key from.
    private static readonly CKR[] Refusals =
    [
        CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_TEMPLATE_INCONSISTENT, CKR.CKR_KEY_SIZE_RANGE, CKR.CKR_DOMAIN_PARAMS_INVALID,
    ];

    private static readonly byte[] Message = "PKCS#11 post-quantum import"u8.ToArray();

    public static TheoryData<string> MlKemParameterSets => ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    public static TheoryData<string> SeededParameterSets =>
        ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    public static TheoryData<string, string> SeedImports =>
        [.. SeededParameterSets.SelectMany(p => new[] { (p.Data, "seed only"), (p.Data, "seed and its CKA_VALUE") })];

    public static TheoryData<string, string> BadSeeds =>
    [
        .. SeededParameterSets.SelectMany(p => new[]
        {
            (p.Data, "a seed 1 byte short"), (p.Data, "a seed 1 byte long"), (p.Data, "a seed that contradicts CKA_VALUE"),
        }),
    ];

    public static TheoryData<string, string> MalformedValues =>
    [
        .. new[] { "ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s" }.SelectMany(p => new[]
        {
            (p, "a public key 1 byte short"), (p, "a public key 1 byte long"),
            (p, "a private key 1 byte short"), (p, "a private key 1 byte long"),
            (p, "a public key under another parameter set"), (p, "a private key under another parameter set"),
        }),
    ];

    // === The ML-KEM encapsulation-key modulus check ================================

    // ML-KEM.Encaps (FIPS 203 §7.2) first checks that the encapsulation key's 12-bit coefficients are all below
    // q = 3329: ByteEncode12(ByteDecode12(ek)) must give ek back. A key whose first coefficient is q fails it. The token
    // refuses it at C_CreateObject (§5.7: ATTRIBUTE_VALUE_INVALID or a more specific code), or C_EncapsulateKey refuses
    // it; it never gives a shared secret. The BCL's own refusal of the key checks the vector.
    internal static void Assert_MlKem_EncapsulationKeyOutOfRange_IsRefused(IPkcs11Backend backend, string parameterSet, CKR[]? alsoAccepted = null)
    {
        (CkpMlKem ckp, MLKemAlgorithm algorithm) = MlKem(parameterSet);
        RequireBcl(MLKem.IsSupported, "ML-KEM");
        backend.RequireMlKemParameterSet(algorithm.EncapsulationKeySizeInBytes);

        using MLKem reference = MLKem.GenerateKey(algorithm);
        byte[] valid = reference.ExportEncapsulationKey();
        byte[] outOfRange = (byte[])valid.Clone();
        outOfRange[0] = 0x01;                                        // coefficient 0 = 0xD01 = 3329 = q
        outOfRange[1] = (byte)((outOfRange[1] & 0xF0) | 0x0D);
        Assert.ThrowsAny<CryptographicException>(() => MLKem.ImportEncapsulationKey(algorithm, outOfRange).Dispose());

        WithSession(backend, session =>
        {
            string label = $"kl-mlkem-modulus-{Guid.NewGuid():N}";
            ObjectHandle control = ImportOrSkip(() => ImportPublicKey(session, CKK.CKK_ML_KEM, (ulong)ckp, valid, CKA.CKA_ENCAPSULATE),
                $"an {parameterSet} encapsulation key");
            try { Encapsulate(session, control, algorithm).Dispose(); }
            catch (Pkcs11Exception ex) { Assert.Skip($"The token does not encapsulate to an imported {parameterSet} key ({ex.ReturnValue})."); }
            finally { session.DestroyObject(control); }

            ObjectHandle? created = null;
            CKR? refusedAtImport = null;
            try { created = ImportPublicKey(session, CKK.CKK_ML_KEM, (ulong)ckp, outOfRange, CKA.CKA_ENCAPSULATE, label); }
            catch (Pkcs11Exception ex) { refusedAtImport = ex.ReturnValue; }

            if (created is not { } key)
            {
                CKR[] accepted = [.. Refusals, CKR.CKR_PUBLIC_KEY_INVALID, .. alsoAccepted ?? []];
                Assert.True(accepted.Contains(refusedAtImport!.Value),
                    $"{parameterSet}: C_CreateObject returned {refusedAtImport}, expected one of {string.Join(", ", accepted)}.");
                Assert.Empty(session.FindAllObjects([new ObjectAttribute(CKA.CKA_LABEL, label)]));
                return;
            }

            try
            {
                Pkcs11Exception? refusedAtUse = Record.Exception(() => Encapsulate(session, key, algorithm).Dispose()) as Pkcs11Exception;
                Assert.True(refusedAtUse is not null,
                    $"{parameterSet}: the token took an encapsulation key with a coefficient equal to q and encapsulated to it.");
                // The token is free to take the key and refuse it at C_EncapsulateKey (FIPS 203 §7.2 places the check there).
            }
            finally { session.DestroyObject(key); }
        });
    }

    // === Private keys from CKA_SEED =================================================

    // PKCS#11 v3.2 §6.67.4 and §6.68.4: an ML-DSA or ML-KEM private key may be made from its seed (ξ, 32 bytes; d‖z,
    // 64 bytes), with or without the CKA_VALUE it expands to. The key is the one the BCL expands from that seed: an
    // ML-KEM key decapsulates what the BCL encapsulated to the seed's encapsulation key, an ML-DSA key signs what the
    // seed's public key verifies.
    internal static void Assert_PqcPrivateKey_FromSeed_IsTheSeedsKey(IPkcs11Backend backend, string parameterSet, string row, string? notTakenBecause = null)
    {
        bool withValue = row == "seed and its CKA_VALUE";
        bool kem = parameterSet.StartsWith("ML-KEM", StringComparison.Ordinal);
        RequireSeeded(backend, parameterSet);

        WithSession(backend, session =>
        {
            if (kem)
            {
                (CkpMlKem ckp, MLKemAlgorithm algorithm) = MlKem(parameterSet);
                byte[] seed = RandomNumberGenerator.GetBytes(algorithm.PrivateSeedSizeInBytes);
                using MLKem reference = MLKem.ImportPrivateSeed(algorithm, seed);
                byte[]? value = withValue ? reference.ExportDecapsulationKey() : null;
                ObjectHandle priv = Taken(() => ImportPrivateKey(session, CKK.CKK_ML_KEM, (ulong)ckp, value, seed, CKA.CKA_DECAPSULATE),
                    $"an {parameterSet} key from its seed ({row})", notTakenBecause);
                try
                {
                    reference.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
                    Assert.Equal(sharedSecret, DecapsulateToBytes(session, priv, ciphertext));
                }
                finally { session.DestroyObject(priv); }
            }
            else
            {
                (CkpMlDsa ckp, MLDsaAlgorithm algorithm) = MlDsa(parameterSet);
                byte[] seed = RandomNumberGenerator.GetBytes(algorithm.PrivateSeedSizeInBytes);
                using MLDsa reference = MLDsa.ImportMLDsaPrivateSeed(algorithm, seed);
                byte[]? value = withValue ? reference.ExportMLDsaPrivateKey() : null;
                ObjectHandle priv = Taken(() => ImportPrivateKey(session, CKK.CKK_ML_DSA, (ulong)ckp, value, seed, CKA.CKA_SIGN),
                    $"an {parameterSet} key from its seed ({row})", notTakenBecause);
                try
                {
                    byte[] signature = session.Sign(MlDsaMechanism, priv, Message);
                    Assert.True(reference.VerifyData(Message, signature), $"{parameterSet}: the seed's public key does not verify the token's signature.");
                }
                finally { session.DestroyObject(priv); }
            }
            if (notTakenBecause is not null)
                Assert.Fail($"The backend now makes an {parameterSet} key from its seed; drop its notTakenBecause (\"{notTakenBecause}\").");
        });
    }

    // A seed that is not ξ's 32 bytes (ML-DSA) or d‖z's 64 bytes (ML-KEM) is refused, and so is a seed given with a
    // CKA_VALUE that is another key's: a token that kept both would hold two keys under one handle, and which one an
    // operation, a copy or a wrap used would depend on the attribute it read. Expected codes as for any template
    // C_CreateObject cannot make a key from (§5.7); nothing is left behind. A key made anyway fails the case unless
    // acceptedBecause declares it; then it must still be one key: the seed's, or the CKA_VALUE's, or none the token will
    // use. seedNeedsValue gives every template a CKA_VALUE, another key's for the bad-length seeds, for a token that
    // makes no key from a seed alone. alsoAccepted adds the codes a backend refuses the row with beyond those.
    internal static void Assert_PqcPrivateKey_BadSeed_IsRefused(
        IPkcs11Backend backend, string parameterSet, string row, string? acceptedBecause = null, bool seedNeedsValue = false, CKR[]? alsoAccepted = null)
    {
        bool kem = parameterSet.StartsWith("ML-KEM", StringComparison.Ordinal);
        RequireSeeded(backend, parameterSet);

        WithSession(backend, session =>
        {
            string label = $"kl-pqc-seed-{Guid.NewGuid():N}";
            byte[] seed, otherSeed, otherValue;
            byte[]? value;
            CKK keyType;
            ulong ckp;
            CKA usage;
            if (kem)
            {
                (CkpMlKem set, MLKemAlgorithm algorithm) = MlKem(parameterSet);
                (keyType, ckp, usage) = (CKK.CKK_ML_KEM, (ulong)set, CKA.CKA_DECAPSULATE);
                otherSeed = RandomNumberGenerator.GetBytes(algorithm.PrivateSeedSizeInBytes);
                using MLKem other = MLKem.ImportPrivateSeed(algorithm, otherSeed);
                otherValue = other.ExportDecapsulationKey();
                (seed, value) = BadSeed(row, algorithm.PrivateSeedSizeInBytes, otherValue, seedNeedsValue);
            }
            else
            {
                (CkpMlDsa set, MLDsaAlgorithm algorithm) = MlDsa(parameterSet);
                (keyType, ckp, usage) = (CKK.CKK_ML_DSA, (ulong)set, CKA.CKA_SIGN);
                otherSeed = RandomNumberGenerator.GetBytes(algorithm.PrivateSeedSizeInBytes);
                using MLDsa other = MLDsa.ImportMLDsaPrivateSeed(algorithm, otherSeed);
                otherValue = other.ExportMLDsaPrivateKey();
                (seed, value) = BadSeed(row, algorithm.PrivateSeedSizeInBytes, otherValue, seedNeedsValue);
            }

            ImportOrSkipAndDestroy(session, () => ImportPrivateKey(session, keyType, ckp, seedNeedsValue ? otherValue : null, otherSeed, usage),
                $"an {parameterSet} key from its seed");

            ObjectHandle? created = null;
            CKR? refused = null;
            try { created = ImportPrivateKey(session, keyType, ckp, value, seed, usage, label); }
            catch (Pkcs11Exception ex) { refused = ex.ReturnValue; }

            if (created is { } key)
            {
                try
                {
                    Assert.True(acceptedBecause is not null, $"{parameterSet}, {row}: C_CreateObject made the key.");
                    if (row == "a seed that contradicts CKA_VALUE")
                        AssertIsOneKey(session, key, parameterSet, seed, otherSeed);
                    Assert.Skip(acceptedBecause!);
                }
                finally { session.DestroyObject(key); }
            }

            if (acceptedBecause is not null)
                Assert.Fail($"{parameterSet}, {row}: the backend now refuses it ({refused}); drop its acceptedBecause (\"{acceptedBecause}\").");
            CKR[] accepted = [.. Refusals, .. alsoAccepted ?? []];
            Assert.True(accepted.Contains(refused!.Value),
                $"{parameterSet}, {row}: C_CreateObject returned {refused}, expected one of {string.Join(", ", accepted)}.");
            Assert.Empty(session.FindAllObjects([new ObjectAttribute(CKA.CKA_LABEL, label)]));
        });
    }

    private static (byte[] Seed, byte[]? Value) BadSeed(string row, int seedLength, byte[] otherValue, bool seedNeedsValue) => row switch
    {
        "a seed 1 byte short" => (RandomNumberGenerator.GetBytes(seedLength - 1), seedNeedsValue ? otherValue : null),
        "a seed 1 byte long" => (RandomNumberGenerator.GetBytes(seedLength + 1), seedNeedsValue ? otherValue : null),
        "a seed that contradicts CKA_VALUE" => (RandomNumberGenerator.GetBytes(seedLength), otherValue),
        _ => throw new ArgumentOutOfRangeException(nameof(row), row, null),
    };

    // A declared acceptance of a seed with another key's CKA_VALUE: the key must act as one of the two throughout, or
    // be refused at use. It is used twice; both answers must come from the same key.
    private static void AssertIsOneKey(Pkcs11SessionCore session, ObjectHandle key, string parameterSet, byte[] seed, byte[] valueSeed)
    {
        bool?[] matches = new bool?[2];
        for (int i = 0; i < 2; i++)
        {
            bool? seedKey = OperatesAs(session, key, parameterSet, seed);
            bool? valueKey = OperatesAs(session, key, parameterSet, valueSeed);
            if (seedKey is null && valueKey is null)
                return;
            Assert.True(seedKey == true ^ valueKey == true,
                $"{parameterSet}: the key with a contradicting seed acts as {(seedKey == true ? "both keys" : "neither key")}.");
            matches[i] = seedKey;
        }
        Assert.True(matches[0] == matches[1], $"{parameterSet}: the key with a contradicting seed acts as one key, then the other.");
    }

    // Whether the key acts as the seed's, or null when the token refuses to use it.
    private static bool? OperatesAs(Pkcs11SessionCore session, ObjectHandle key, string parameterSet, byte[] seed)
    {
        try
        {
            if (parameterSet.StartsWith("ML-KEM", StringComparison.Ordinal))
            {
                using MLKem reference = MLKem.ImportPrivateSeed(MlKem(parameterSet).Algorithm, seed);
                reference.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
                return sharedSecret.AsSpan().SequenceEqual(DecapsulateToBytes(session, key, ciphertext));
            }
            using MLDsa dsa = MLDsa.ImportMLDsaPrivateSeed(MlDsa(parameterSet).Algorithm, seed);
            return dsa.VerifyData(Message, session.Sign(MlDsaMechanism, key, Message));
        }
        catch (Pkcs11Exception) { return null; }
    }

    // === Values of the wrong length or under the wrong parameter set ===============

    // An ML-KEM, ML-DSA or SLH-DSA key's CKA_VALUE has the length its CKA_PARAMETER_SET fixes (FIPS 203 §8, FIPS 204
    // §4, FIPS 205 §11). C_CreateObject of a public or private key whose value is one byte short or long, or that is
    // labelled with another parameter set whose keys have other lengths, is refused (§5.7) and leaves nothing behind.
    internal static void Assert_PqcKey_MalformedValue_IsRefused(IPkcs11Backend backend, string parameterSet, string row, string? acceptedBecause = null, CKR[]? alsoAccepted = null)
    {
        bool isPublic = row.StartsWith("a public", StringComparison.Ordinal);
        (CKK keyType, ulong ckp, ulong otherCkp, byte[] pub, byte[] priv, CKA pubUsage, CKA privUsage) = Reference(backend, parameterSet);
        byte[] valid = isPublic ? pub : priv;
        (ulong set, byte[] value) = row switch
        {
            _ when row.EndsWith("1 byte short", StringComparison.Ordinal) => (ckp, valid[..^1]),
            _ when row.EndsWith("1 byte long", StringComparison.Ordinal) => (ckp, [.. valid, 0x00]),
            _ => (otherCkp, valid),
        };

        WithSession(backend, session =>
        {
            string label = $"kl-pqc-value-{Guid.NewGuid():N}";
            Func<ulong, byte[], string?, ObjectHandle> import = isPublic
                ? (s, v, l) => ImportPublicKey(session, keyType, s, v, pubUsage, l)
                : (s, v, l) => ImportPrivateKey(session, keyType, s, v, null, privUsage, l);

            ImportOrSkipAndDestroy(session, () => import(ckp, valid, null), $"a valid {parameterSet} {(isPublic ? "public" : "private")} key");

            ObjectHandle? created = null;
            CKR? refused = null;
            try { created = import(set, value, label); }
            catch (Pkcs11Exception ex) { refused = ex.ReturnValue; }
            if (created is { } handle)
                session.DestroyObject(handle);

            if (acceptedBecause is not null)
            {
                if (created is not null)
                    Assert.Skip(acceptedBecause);
                Assert.Fail($"{parameterSet}, {row}: the backend now refuses it ({refused}); drop its acceptedBecause (\"{acceptedBecause}\").");
            }
            Assert.True(refused is not null, $"{parameterSet}, {row}: C_CreateObject made the key.");
            CKR[] accepted = [.. Refusals, .. alsoAccepted ?? []];
            Assert.True(accepted.Contains(refused!.Value),
                $"{parameterSet}, {row}: C_CreateObject returned {refused}, expected one of {string.Join(", ", accepted)}.");
            Assert.Empty(session.FindAllObjects([new ObjectAttribute(CKA.CKA_LABEL, label)]));
        });
    }

    // A fresh BCL key pair of the parameter set, its key type, and a parameter set of the same family whose keys have
    // other lengths.
    private static (CKK, ulong, ulong, byte[], byte[], CKA, CKA) Reference(IPkcs11Backend backend, string parameterSet)
    {
        if (parameterSet.StartsWith("ML-KEM", StringComparison.Ordinal))
        {
            (CkpMlKem ckp, MLKemAlgorithm algorithm) = MlKem(parameterSet);
            RequireBcl(MLKem.IsSupported, "ML-KEM");
            backend.RequireMlKemParameterSet(algorithm.EncapsulationKeySizeInBytes);
            using MLKem key = MLKem.GenerateKey(algorithm);
            return (CKK.CKK_ML_KEM, (ulong)ckp, (ulong)CkpMlKem.CKP_ML_KEM_512, key.ExportEncapsulationKey(), key.ExportDecapsulationKey(),
                CKA.CKA_ENCAPSULATE, CKA.CKA_DECAPSULATE);
        }
        if (parameterSet.StartsWith("ML-DSA", StringComparison.Ordinal))
        {
            (CkpMlDsa ckp, MLDsaAlgorithm algorithm) = MlDsa(parameterSet);
            RequireBcl(MLDsa.IsSupported, "ML-DSA");
            backend.RequireMechanism(CKM.CKM_ML_DSA);
            using MLDsa key = MLDsa.GenerateKey(algorithm);
            return (CKK.CKK_ML_DSA, (ulong)ckp, (ulong)CkpMlDsa.CKP_ML_DSA_44, key.ExportMLDsaPublicKey(), key.ExportMLDsaPrivateKey(),
                CKA.CKA_VERIFY, CKA.CKA_SIGN);
        }
        Assert.Equal("SLH-DSA-SHA2-128s", parameterSet);
        RequireBcl(SlhDsa.IsSupported, "SLH-DSA");
        backend.RequireMechanism(CKM.CKM_SLH_DSA);
        using SlhDsa slh = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        return (CKK.CKK_SLH_DSA, (ulong)CkpSlhDsa.CKP_SLH_DSA_SHA2_128S, (ulong)CkpSlhDsa.CKP_SLH_DSA_SHA2_192S,
            slh.ExportSlhDsaPublicKey(), slh.ExportSlhDsaPrivateKey(), CKA.CKA_VERIFY, CKA.CKA_SIGN);
    }

    // === Helpers ====================================================================

    private static readonly Mechanism MlDsaMechanism = new(CKM.CKM_ML_DSA, new CkmPqcSignParams(context: []));

    private static (CkpMlKem Ckp, MLKemAlgorithm Algorithm) MlKem(string parameterSet) => parameterSet switch
    {
        "ML-KEM-512" => (CkpMlKem.CKP_ML_KEM_512, MLKemAlgorithm.MLKem512),
        "ML-KEM-768" => (CkpMlKem.CKP_ML_KEM_768, MLKemAlgorithm.MLKem768),
        "ML-KEM-1024" => (CkpMlKem.CKP_ML_KEM_1024, MLKemAlgorithm.MLKem1024),
        _ => throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, null),
    };

    private static (CkpMlDsa Ckp, MLDsaAlgorithm Algorithm) MlDsa(string parameterSet) => parameterSet switch
    {
        "ML-DSA-44" => (CkpMlDsa.CKP_ML_DSA_44, MLDsaAlgorithm.MLDsa44),
        "ML-DSA-65" => (CkpMlDsa.CKP_ML_DSA_65, MLDsaAlgorithm.MLDsa65),
        "ML-DSA-87" => (CkpMlDsa.CKP_ML_DSA_87, MLDsaAlgorithm.MLDsa87),
        _ => throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, null),
    };

    private static void RequireBcl(bool supported, string algorithm)
    {
        if (!supported)
            Assert.Skip($"The BCL has no {algorithm} on this platform (OpenSSL 3.5 or later is needed).");
    }

    private static void RequireSeeded(IPkcs11Backend backend, string parameterSet)
    {
        if (parameterSet.StartsWith("ML-KEM", StringComparison.Ordinal))
        {
            RequireBcl(MLKem.IsSupported, "ML-KEM");
            backend.RequireMlKemParameterSet(MlKem(parameterSet).Algorithm.EncapsulationKeySizeInBytes);
        }
        else
        {
            RequireBcl(MLDsa.IsSupported, "ML-DSA");
            backend.RequireMechanism(CKM.CKM_ML_DSA);
        }
    }

    private static ObjectHandle ImportPublicKey(Pkcs11SessionCore session, CKK keyType, ulong parameterSet, byte[] value, CKA usage, string? label = null)
    {
        List<ObjectAttribute> template =
        [
            new(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY), new(CKA.CKA_KEY_TYPE, keyType), new(CKA.CKA_TOKEN, false),
            new(CKA.CKA_PARAMETER_SET, parameterSet), new(usage, true), new(CKA.CKA_VALUE, value),
        ];
        if (label is not null)
            template.Add(new ObjectAttribute(CKA.CKA_LABEL, label));
        try { return session.CreateObject(template); }
        finally { DisposeAll(template); }
    }

    // A private key from its CKA_VALUE, its CKA_SEED, or both. Not sensitive, as the ACVP cases import theirs.
    private static ObjectHandle ImportPrivateKey(Pkcs11SessionCore session, CKK keyType, ulong parameterSet, byte[]? value, byte[]? seed, CKA usage, string? label = null)
    {
        List<ObjectAttribute> template =
        [
            new(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY), new(CKA.CKA_KEY_TYPE, keyType), new(CKA.CKA_TOKEN, false),
            new(CKA.CKA_PARAMETER_SET, parameterSet), new(usage, true),
        ];
        if (value is not null)
            template.Add(new ObjectAttribute(CKA.CKA_VALUE, value));
        if (seed is not null)
            template.Add(new ObjectAttribute(CKA.CKA_SEED, seed));
        if (label is not null)
            template.Add(new ObjectAttribute(CKA.CKA_LABEL, label));
        try { return session.CreateObject(template); }
        finally { DisposeAll(template); }
    }

    private static void DisposeAll(List<ObjectAttribute> template)
    {
        foreach (ObjectAttribute attribute in template)
            attribute.Dispose();
    }

    private static ObjectHandle ImportOrSkip(Func<ObjectHandle> import, string what)
    {
        try { return import(); }
        catch (Pkcs11Exception ex)
        {
            Assert.Skip($"The token does not import {what} ({ex.ReturnValue}).");
            throw;
        }
    }

    private static void ImportOrSkipAndDestroy(Pkcs11SessionCore session, Func<ObjectHandle> import, string what) =>
        session.DestroyObject(ImportOrSkip(import, what));

    private static T Taken<T>(Func<T> create, string what, string? notTakenBecause)
    {
        try { return create(); }
        catch (Pkcs11Exception ex) when (notTakenBecause is not null)
        {
            Assert.Skip($"{notTakenBecause} ({ex.ReturnValue})");
            throw;
        }
        catch (Pkcs11Exception ex)
        {
            Assert.Fail($"The backend refused {what} ({ex.ReturnValue}); if it does not take it, declare that in its test wrapper.");
            throw;
        }
    }

    private static EncapsulatedSecret Encapsulate(Pkcs11SessionCore session, ObjectHandle publicKey, MLKemAlgorithm algorithm)
    {
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        var (_, secret) = session.EncapsulateKey(new Mechanism(CKM.CKM_ML_KEM), publicKey, [cls, type, token, length], algorithm.CiphertextSizeInBytes);
        return new EncapsulatedSecret(session, secret);
    }

    private sealed class EncapsulatedSecret(Pkcs11SessionCore session, ObjectHandle handle) : IDisposable
    {
        public void Dispose() => session.DestroyObject(handle);
    }

    // Decapsulates into a readable 32-byte generic secret and returns its value. SoftHSM takes no CKA_VALUE_LEN there.
    private static byte[] DecapsulateToBytes(Pkcs11SessionCore session, ObjectHandle priv, byte[] ciphertext)
    {
        ObjectHandle secret;
        try { secret = Decapsulate(session, priv, ciphertext, valueLen: true); }
        catch (Pkcs11Exception ex) when (ex.ReturnValue == CKR.CKR_ATTRIBUTE_READ_ONLY)
        {
            secret = Decapsulate(session, priv, ciphertext, valueLen: false);
        }
        try
        {
            using var attrs = session.GetAttributeValue(secret, [CKA.CKA_VALUE]);
            return attrs[0].GetValueAsByteArray();
        }
        finally { session.DestroyObject(secret); }
    }

    private static ObjectHandle Decapsulate(Pkcs11SessionCore session, ObjectHandle priv, byte[] ciphertext, bool valueLen)
    {
        using var cls = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var type = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var token = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var sensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var extractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var length = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        List<ObjectAttribute> template = valueLen ? [cls, type, token, sensitive, extractable, length] : [cls, type, token, sensitive, extractable];
        return session.DecapsulateKey(new Mechanism(CKM.CKM_ML_KEM), priv, ciphertext, template);
    }

    private static void WithSession(IPkcs11Backend backend, Action<Pkcs11SessionCore> body) => AcvpKnownAnswerTestCases.WithSession(backend, body);
}
