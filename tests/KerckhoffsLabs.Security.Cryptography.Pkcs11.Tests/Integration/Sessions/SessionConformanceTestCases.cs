using System.Security.Cryptography;
using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Exceptions;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Objects;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fixtures;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Sessions;

/// <summary>
/// What a real module reports about its slot, token, mechanisms and sessions, and how it runs the login
/// state machine, checked on every backend: the information the library parses and acts on (a token found by
/// label, a mechanism list gated on, a session's state), and the return codes it maps for sessions and logins.
/// </summary>
/// <remarks>
/// Nothing here changes the fixture's token beyond its own objects: a wrong PIN is tried once and followed by
/// the right one at once, so no token counts towards a lockout; no PIN is changed (a C_SetPIN to a PIN of a
/// length the token refuses is undone if the token takes it); the SO logs in with the right PIN only, and is
/// logged out again whatever fails.
/// </remarks>
internal static class SessionConformanceTestCases
{
    private static Pkcs11Slot Slot(IPkcs11Backend backend)
        => backend.Library.GetSlotList().First(s => (NativeCULong)s.SlotId.Value == backend.SlotId);

    private static void AssertRv(CKR expected, CKR actual, string call) =>
        Assert.True(actual == expected, $"{call} was expected to return {expected} but returned {actual}.");

    private static void AssertNoNul(string value, string field) =>
        Assert.False(value.Contains('\0', StringComparison.Ordinal), $"{field} \"{value.Replace("\0", "\\0", StringComparison.Ordinal)}\" holds NUL padding; PKCS#11 pads with spaces.");

    // Opens a session through the raw dispatch, so the test sees the module's own answers to the session and
    // login calls rather than the library's handling of them.
    private static NativeCULong OpenRawSession(LowLevelPkcs11Library lowLevel, NativeCULong slot, bool readWrite = true)
    {
        ulong flags = CKF.CKF_SERIAL_SESSION | (readWrite ? CKF.CKF_RW_SESSION : 0UL);
        AssertRv(CKR.CKR_OK, lowLevel.C_OpenSession(slot, (NativeCULong)flags, out NativeCULong session), "C_OpenSession");
        return session;
    }

    private static CK_SESSION_INFO SessionInfo(LowLevelPkcs11Library lowLevel, NativeCULong session)
    {
        AssertRv(CKR.CKR_OK, lowLevel.C_GetSessionInfo(session, out CK_SESSION_INFO info), "C_GetSessionInfo");
        return info;
    }

    // Ends any login the token holds, from a session of its own, so a case starts from the public state.
    private static void LogOutTheToken(LowLevelPkcs11Library lowLevel, NativeCULong slot)
    {
        NativeCULong session = OpenRawSession(lowLevel, slot);
        try
        {
            CKR rv = lowLevel.C_Logout(session);
            Assert.True(rv is CKR.CKR_OK or CKR.CKR_USER_NOT_LOGGED_IN, $"C_Logout returned {rv}.");
        }
        finally { lowLevel.C_CloseSession(session); }
    }

    // === Slot, token and library information ===================================

    // The fixture's slot holds an initialised token whose label is the one the fixture gave it, exactly: the
    // library finds tokens by label. Every fixed-length string is padded with spaces (§3.2), not NULs, the
    // flags are consistent, and a token that says it has a random number generator answers C_GenerateRandom.
    internal static void Assert_SlotAndTokenInfo_AreConsistent(IPkcs11Backend backend, bool requireUserPinInitialized = true)
    {
        Pkcs11Slot slot = Slot(backend);
        SlotInfo slotInfo = slot.GetSlotInfo();
        Assert.True(slotInfo.SlotFlags.TokenPresent, "The fixture's slot reports no token present.");
        AssertNoNul(slotInfo.SlotDescription, "The slot description");
        AssertNoNul(slotInfo.ManufacturerId, "The slot's manufacturer");

        TokenInfo token = slot.GetTokenInfo();
        AssertNoNul(token.Label, "The token label");
        AssertNoNul(token.ManufacturerId, "The token's manufacturer");
        AssertNoNul(token.Model, "The token model");
        AssertNoNul(token.SerialNumber, "The token serial number");
        Assert.Equal(backend.TokenLabel, token.Label);
        Assert.True(token.TokenFlags.TokenInitialized, "The fixture's token is not CKF_TOKEN_INITIALIZED.");
        if (backend.RequiresUserLogin && requireUserPinInitialized)
            Assert.True(token.TokenFlags.UserPinInitialized, "The fixture's token is not CKF_USER_PIN_INITIALIZED.");
        Assert.False(token.TokenFlags.UserPinLocked && token.TokenFlags.UserPinFinalTry, "The token reports the user PIN both locked and on its final try.");
        if (token.MaxPinLen != CK.CK_UNAVAILABLE_INFORMATION && token.MaxPinLen != 0)
            Assert.True(token.MinPinLen <= token.MaxPinLen, $"The token's ulMinPinLen {token.MinPinLen} exceeds its ulMaxPinLen {token.MaxPinLen}.");

        LibraryInfo library = backend.Library.GetInfo();
        AssertNoNul(library.ManufacturerId, "The library's manufacturer");
        AssertNoNul(library.LibraryDescription, "The library description");

        using var session = backend.OpenSession();
        if (token.TokenFlags.Rng)
            Assert.Equal(32, session.GenerateRandom(32).Length);
        else
        {
            // No CKF_RNG: C_GenerateRandom has no generator to answer from (§5.17), so it refuses rather than
            // return bytes the token never said it could make.
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => session.GenerateRandom(32));
            Assert.True(ex.ReturnValue is CKR.CKR_RANDOM_NO_RNG or CKR.CKR_FUNCTION_NOT_SUPPORTED,
                $"The token clears CKF_RNG, and C_GenerateRandom returned {ex.ReturnValue}.");
        }
    }

    // C_GetMechanismList lists each mechanism once, each one either defined by a PKCS#11 version (the CKM enum
    // holds every CKM_ value of the v2.40 to v3.2 headers, HeaderConstantParityTests keeps it to them) or in the
    // vendor range from CKM_VENDOR_DEFINED (§3.6): a module that numbers its own mechanism in the standard range
    // takes a value a later version may give another mechanism. C_GetMechanismInfo answers for every one of them
    // with a key size range that is a range, and a mechanism type no module defines is CKR_MECHANISM_INVALID.
    internal static void Assert_MechanismList_IsConsistent(IPkcs11Backend backend)
    {
        Pkcs11Slot slot = Slot(backend);
        IReadOnlyList<CKM> mechanisms = slot.GetMechanismList();
        Assert.NotEmpty(mechanisms);
        Assert.Equal(mechanisms.Count, mechanisms.Distinct().Count());
        string[] invented = [.. mechanisms.Where(m => !Enum.IsDefined(m) && (ulong)m < (ulong)CKM.CKM_VENDOR_DEFINED).Order().Select(m => $"0x{(ulong)m:X}")];
        Assert.True(invented.Length == 0, $"The token lists mechanism types in the standard range that no PKCS#11 version defines: {string.Join(", ", invented)}.");

        foreach (CKM mechanism in mechanisms)
        {
            MechanismInfo info = slot.GetMechanismInfo(mechanism);
            Assert.Equal(mechanism, info.Mechanism);
            if (info.MaxKeySize != 0)
                Assert.True(info.MinKeySize <= info.MaxKeySize, $"{mechanism}: ulMinKeySize {info.MinKeySize} exceeds ulMaxKeySize {info.MaxKeySize}.");
        }

        // Inside the standard range and defined by no PKCS#11 version.
        const CKM Undefined = (CKM)0x7FFF_FF00UL;
        var ex = Assert.ThrowsAny<Pkcs11Exception>(() => slot.GetMechanismInfo(Undefined));
        Assert.Equal(CKR.CKR_MECHANISM_INVALID, ex.ReturnValue);
    }

    // C_GetMechanismList lists every mechanism the backend's ExpectedMechanisms names: the ones the module listed at its
    // pinned version, in every configuration CI runs it in. The cases that need a mechanism gate on the list
    // (RequireMechanism, Supports), so a mechanism the module stops listing would turn them into skips; this fails
    // instead, naming each one. A mechanism it lists beyond them passes: a bump that adds one may add it here.
    internal static void Assert_MechanismList_HasTheExpectedMechanisms(IPkcs11Backend backend, IReadOnlyCollection<CKM> expected)
    {
        IReadOnlyList<CKM> listed = Slot(backend).GetMechanismList();
        string[] missing = [.. expected.Except(listed).Order().Select(m => m.ToString())];
        Assert.True(missing.Length == 0, $"The token no longer lists {string.Join(", ", missing)}.");
    }

    // C_GetMechanismList into a list one entry short answers CKR_BUFFER_TOO_SMALL and sets *pulCount to the
    // number of mechanisms (§5.5.5: "In either case, the value *pulCount is set to hold the number of
    // mechanisms"), and the retry at that count returns the whole list.
    internal static void Assert_MechanismList_OneShort_IsBufferTooSmall(IPkcs11Backend backend)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        AssertRv(CKR.CKR_OK, lowLevel.C_GetMechanismList(backend.SlotId, [], out NativeCULong count), "C_GetMechanismList (count)");
        if ((ulong)count < 2)
            Assert.Skip($"The token lists {count} mechanisms; a list one short of that would be empty, which asks for the count.");

        var shortList = new CKM[(int)(ulong)count - 1];
        AssertRv(CKR.CKR_BUFFER_TOO_SMALL, lowLevel.C_GetMechanismList(backend.SlotId, shortList, out NativeCULong reported), "C_GetMechanismList into a list one short");
        Assert.Equal((ulong)count, (ulong)reported);

        var list = new CKM[(int)(ulong)reported];
        AssertRv(CKR.CKR_OK, lowLevel.C_GetMechanismList(backend.SlotId, list, out NativeCULong returned), "C_GetMechanismList at the reported count");
        Assert.Equal((ulong)count, (ulong)returned);
        Assert.Equal(backend.SupportedMechanisms.Order(), list.Order());
    }

    // === What the token advertises holds ======================================

    // Every RSA mechanism of §6.1 the token lists gives its key size range in modulus bits (§6.1.4-§6.1.10: "the
    // supported range of RSA modulus sizes, in bits"), so a token that makes a 2048-bit key reports a range
    // containing 2048 for each, where it reports one at all (a [0, 0] range reports nothing).
    internal static void Assert_RsaMechanisms_AdvertiseThe2048BitKeysTheyTake(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        using (var session = TestKeys.OpenLoggedInSession(backend))
        {
            try
            {
                var (pub, priv) = TestKeys.GenerateRsa2048SigningKeyPair(session);
                session.DestroyObject(priv);
                session.DestroyObject(pub);
            }
            finally { TestKeys.LogoutIfRequired(backend, session); }
        }

        Pkcs11Slot slot = Slot(backend);
        var outside = new List<string>();
        foreach (CKM mechanism in backend.SupportedMechanisms.Where(IsRsaModulusMechanism).Order())
        {
            MechanismInfo info = slot.GetMechanismInfo(mechanism);
            if (info.MaxKeySize != 0 && (info.MinKeySize > 2048 || info.MaxKeySize < 2048))
                outside.Add($"{mechanism} [{info.MinKeySize}, {info.MaxKeySize}]");
        }
        Assert.True(outside.Count == 0, $"The token makes a 2048-bit RSA key but advertises ranges without 2048 for: {string.Join(", ", outside)}.");
    }

    // Every AES mechanism the token lists gives its key size range in bytes (PKCS#11 v3.2, for every AES mechanism:
    // "the supported range of AES key sizes, in bytes"), so a token that makes an AES-256 key reports a range holding
    // 32 for each, where it reports one at all; a range in bits, [128, 256], does not. A caller that picks a key
    // length from MechanismInfo takes what the module says. CKM_AES_XTS is left out, its key being two AES keys, and the
    // AES-XCBC-MACs, which take AES-128 only (RFC 3566).
    internal static void Assert_AesMechanisms_AdvertiseTheirKeySizesInBytes(IPkcs11Backend backend)
    {
        backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        using (var session = TestKeys.OpenLoggedInSession(backend))
        {
            try
            {
                session.DestroyObject(TestKeys.GenerateAes256WrappingKey(session));
            }
            finally { TestKeys.LogoutIfRequired(backend, session); }
        }

        Pkcs11Slot slot = Slot(backend);
        var outside = new List<string>();
        foreach (CKM mechanism in backend.SupportedMechanisms.Where(AesKeyMechanisms.Contains).Order())
        {
            MechanismInfo info = slot.GetMechanismInfo(mechanism);
            if (info.MaxKeySize != 0 && (info.MinKeySize > 32 || info.MaxKeySize < 32))
                outside.Add($"{mechanism} [{info.MinKeySize}, {info.MaxKeySize}]");
        }
        Assert.True(outside.Count == 0, $"The token makes an AES-256 key but advertises ranges without 32 bytes for: {string.Join(", ", outside)}.");
    }

    // The AES mechanisms that take one AES key, whose CK_MECHANISM_INFO sizes are bytes.
    private static readonly HashSet<CKM> AesKeyMechanisms =
    [
        CKM.CKM_AES_KEY_GEN, CKM.CKM_AES_ECB, CKM.CKM_AES_CBC, CKM.CKM_AES_CBC_PAD, CKM.CKM_AES_CTR, CKM.CKM_AES_CTS,
        CKM.CKM_AES_GCM, CKM.CKM_AES_CCM, CKM.CKM_AES_GMAC, CKM.CKM_AES_MAC, CKM.CKM_AES_MAC_GENERAL, CKM.CKM_AES_CMAC,
        CKM.CKM_AES_CMAC_GENERAL, CKM.CKM_AES_OFB, CKM.CKM_AES_CFB1,
        CKM.CKM_AES_CFB8, CKM.CKM_AES_CFB64, CKM.CKM_AES_CFB128, CKM.CKM_AES_KEY_WRAP, CKM.CKM_AES_KEY_WRAP_PAD,
        CKM.CKM_AES_KEY_WRAP_KWP, CKM.CKM_AES_KEY_WRAP_PKCS7,
    ];

    // The §6.1 mechanisms whose CK_MECHANISM_INFO sizes are RSA modulus bits.
    private static bool IsRsaModulusMechanism(CKM mechanism)
    {
        string name = mechanism.ToString();
        return name is "CKM_RSA_PKCS_KEY_PAIR_GEN" or "CKM_RSA_X9_31_KEY_PAIR_GEN" or "CKM_RSA_PKCS" or "CKM_RSA_X_509"
                or "CKM_RSA_9796" or "CKM_RSA_PKCS_OAEP" or "CKM_RSA_PKCS_PSS" or "CKM_RSA_X9_31"
            || (name.StartsWith("CKM_SHA", StringComparison.Ordinal)
                && (name.EndsWith("_RSA_PKCS", StringComparison.Ordinal) || name.EndsWith("_RSA_PKCS_PSS", StringComparison.Ordinal)));
    }

    public static TheoryData<CKM> AdvertisedKeyWraps =>
        [CKM.CKM_AES_KEY_WRAP, CKM.CKM_AES_KEY_WRAP_PAD, CKM.CKM_AES_KEY_WRAP_KWP, CKM.CKM_AES_KEY_WRAP_PKCS7, CKM.CKM_RSA_PKCS_OAEP];

    // A mechanism the token lists with CKF_WRAP wraps an extractable AES-256 key, and one it lists with CKF_UNWRAP
    // as well unwraps the result to a key that decrypts what the original encrypts (§5.5.6: the flags say what the mechanism
    // can be used for). The AES key wraps and RSA-OAEP (SHA-256, MGF1-SHA-256) only: the modes that wrap by
    // encrypting (AES-ECB, AES-CBC-PAD, AES-GCM), RSA PKCS#1 v1.5 and raw RSA, and the other key types, are
    // WrapUnwrapKeyTestCases' and the mechanism cases' to cover. The comparison runs one block through AES-ECB,
    // or AES-CBC under one random IV, whichever the token has; the policy is relaxed for it and for the wraps,
    // which is the token's behaviour under test, not the library's.
    internal static void Assert_AdvertisedWrapMechanism_WrapsAnAesKey(IPkcs11Backend backend, CKM mechanism)
    {
        backend.RequireMechanismFlags(mechanism, f => f.Wrap, "CKF_WRAP");
        if (mechanism == CKM.CKM_RSA_PKCS_OAEP)
            backend.RequireMechanism(CKM.CKM_RSA_PKCS_KEY_PAIR_GEN);
        else
            backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
        bool unwraps = Slot(backend).GetMechanismInfo(mechanism).MechanismFlags.Unwrap;

        using var session = TestKeys.OpenLoggedInSession(backend);
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure);
        var created = new List<ObjectHandle>();
        try
        {
            ObjectHandle wrapping, unwrapping;
            Mechanism wrap;
            if (mechanism == CKM.CKM_RSA_PKCS_OAEP)
            {
                (wrapping, unwrapping) = TestKeys.GenerateRsa2048KeyPair(session);
                created.AddRange([wrapping, unwrapping]);
                wrap = new Mechanism(mechanism, new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256));
            }
            else
            {
                wrapping = unwrapping = TestKeys.GenerateAes256WrappingKey(session);
                created.Add(wrapping);
                wrap = new Mechanism(mechanism);
            }
            ObjectHandle target = TestKeys.ImportExtractableAesKey(session, RandomNumberGenerator.GetBytes(32));
            created.Add(target);

            byte[] wrapped = session.WrapKey(wrap, wrapping, target);
            Assert.NotEmpty(wrapped);
            if (!unwraps)
                return;

            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrKeyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrDecrypt = new ObjectAttribute(CKA.CKA_DECRYPT, true);
            ObjectHandle unwrapped = session.UnwrapKey(wrap, unwrapping, wrapped, [attrClass, attrKeyType, attrToken, attrDecrypt]);
            created.Add(unwrapped);

#pragma warning disable KLPKCS11009 // one block, only to tell the two keys apart, under the relaxed policy
            Mechanism? block = backend.Supports(CKM.CKM_AES_ECB) ? new Mechanism(CKM.CKM_AES_ECB)
                : backend.Supports(CKM.CKM_AES_CBC) ? new Mechanism(CKM.CKM_AES_CBC, RandomNumberGenerator.GetBytes(16))
                : null;
#pragma warning restore KLPKCS11009
            if (block is not null)
            {
                byte[] data = RandomNumberGenerator.GetBytes(16);
                Assert.Equal(data, session.Decrypt(block, unwrapped, session.Encrypt(block, target, data)));
            }
        }
        finally
        {
            foreach (ObjectHandle handle in created)
                session.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // A token with a clock (CKF_CLOCK_ON_TOKEN) reports the time in utcTime as YYYYMMDDhhmmss followed by two
    // reserved '0' characters (§3.2, CK_TOKEN_INFO), a valid date and time.
    internal static void Assert_ClockOnToken_ReportsAWellFormedUtcTime(IPkcs11Backend backend)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        AssertRv(CKR.CKR_OK, lowLevel.C_GetTokenInfo(backend.SlotId, out CK_TOKEN_INFO info), "C_GetTokenInfo");
        if (((ulong)info.Flags & CKF.CKF_CLOCK_ON_TOKEN) == 0)
            Assert.Skip("The token has no clock (CKF_CLOCK_ON_TOKEN clear).");

        string utcTime = System.Text.Encoding.ASCII.GetString(info.UtcTime);
        Assert.True(utcTime.Length == 16 && utcTime.All(char.IsAsciiDigit) && utcTime.EndsWith("00", StringComparison.Ordinal),
            $"utcTime \"{utcTime.Replace("\0", "\\0", StringComparison.Ordinal)}\" is not YYYYMMDDhhmmss00.");
        Assert.True(DateTime.TryParseExact(utcTime[..14], "yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out _),
            $"utcTime \"{utcTime}\" is no valid date and time.");
    }

    // === Session information and states ========================================

    // A session's state follows the token's login (§5.6): read/write or read-only, public or user. A login is
    // token-wide, so it changes the state of every session of the token, and so does the logout.
    internal static void Assert_SessionStates_FollowTheTokensLogin(IPkcs11Backend backend)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        NativeCULong rw = OpenRawSession(lowLevel, backend.SlotId);
        NativeCULong ro = OpenRawSession(lowLevel, backend.SlotId, readWrite: false);
        try
        {
            CK_SESSION_INFO info = SessionInfo(lowLevel, rw);
            Assert.Equal(backend.SlotId, info.SlotId);
            Assert.True(((ulong)info.Flags & CKF.CKF_SERIAL_SESSION) != 0, "A session without CKF_SERIAL_SESSION.");
            Assert.True(((ulong)info.Flags & CKF.CKF_RW_SESSION) != 0, "A read/write session without CKF_RW_SESSION.");
            Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)info.State);
            info = SessionInfo(lowLevel, ro);
            Assert.True(((ulong)info.Flags & CKF.CKF_RW_SESSION) == 0, "A read-only session with CKF_RW_SESSION.");
            Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, (CKS)(ulong)info.State);

            if (!backend.RequiresUserLogin)
                return;

            AssertRv(CKR.CKR_OK, lowLevel.C_Login(rw, CKU.CKU_USER, backend.UserPin.Span), "C_Login");
            Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, (CKS)(ulong)SessionInfo(lowLevel, rw).State);
            Assert.Equal(CKS.CKS_RO_USER_FUNCTIONS, (CKS)(ulong)SessionInfo(lowLevel, ro).State);

            AssertRv(CKR.CKR_OK, lowLevel.C_Logout(ro), "C_Logout from the other session");
            Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, rw).State);
            Assert.Equal(CKS.CKS_RO_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, ro).State);
        }
        finally
        {
            lowLevel.C_CloseSession(ro);
            lowLevel.C_CloseSession(rw);
        }
    }

    // === The login state machine ===============================================

    // A second login of the user, from the same session or from another session of the token, is
    // CKR_USER_ALREADY_LOGGED_IN; a logout of a token nobody is logged in to is CKR_USER_NOT_LOGGED_IN. The
    // library maps both to its authentication exceptions and tolerates the second on Dispose.
    internal static void Assert_LoginStateMachine_AnswersAsSpecified(IPkcs11Backend backend, CKR logoutWithNobodyLoggedIn = CKR.CKR_USER_NOT_LOGGED_IN)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        NativeCULong first = OpenRawSession(lowLevel, backend.SlotId);
        NativeCULong second = OpenRawSession(lowLevel, backend.SlotId);
        try
        {
            AssertRv(logoutWithNobodyLoggedIn, lowLevel.C_Logout(first), "C_Logout with nobody logged in");

            AssertRv(CKR.CKR_OK, lowLevel.C_Login(first, CKU.CKU_USER, backend.UserPin.Span), "C_Login");
            AssertRv(CKR.CKR_USER_ALREADY_LOGGED_IN, lowLevel.C_Login(first, CKU.CKU_USER, backend.UserPin.Span), "a second C_Login in the same session");
            AssertRv(CKR.CKR_USER_ALREADY_LOGGED_IN, lowLevel.C_Login(second, CKU.CKU_USER, backend.UserPin.Span), "a C_Login from another session");

            AssertRv(CKR.CKR_OK, lowLevel.C_Logout(first), "C_Logout");
            AssertRv(CKR.CKR_OK, lowLevel.C_Login(second, CKU.CKU_USER, backend.UserPin.Span), "C_Login after the logout");
            AssertRv(CKR.CKR_OK, lowLevel.C_Logout(second), "C_Logout");
        }
        finally
        {
            lowLevel.C_CloseSession(second);
            lowLevel.C_CloseSession(first);
        }
    }

    // The SO and the user exclude each other: with the SO logged in, C_Login(CKU_USER) from any session answers
    // CKR_USER_ANOTHER_ALREADY_LOGGED_IN, and with the user logged in so does C_Login(CKU_SO) (§5.1.6), and the
    // sessions stay in the state of whoever is logged in. The SO logs in from read/write sessions only (§5.6.8:
    // a read-only one would be CKR_SESSION_READ_ONLY_EXISTS), and nobody is logged in afterwards, whatever fails.
    internal static void Assert_SoAndUser_ExcludeEachOther(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        NativeCULong first = OpenRawSession(lowLevel, backend.SlotId);
        NativeCULong second = OpenRawSession(lowLevel, backend.SlotId);
        try
        {
            AssertRv(CKR.CKR_OK, lowLevel.C_Login(first, CKU.CKU_SO, backend.SoPin.Span), "C_Login as the SO");
            Assert.Equal(CKS.CKS_RW_SO_FUNCTIONS, (CKS)(ulong)SessionInfo(lowLevel, second).State);
            AssertRv(CKR.CKR_USER_ANOTHER_ALREADY_LOGGED_IN, lowLevel.C_Login(first, CKU.CKU_USER, backend.UserPin.Span), "C_Login as the user in the SO's session");
            AssertRv(CKR.CKR_USER_ANOTHER_ALREADY_LOGGED_IN, lowLevel.C_Login(second, CKU.CKU_USER, backend.UserPin.Span), "C_Login as the user from another session");
            Assert.Equal(CKS.CKS_RW_SO_FUNCTIONS, (CKS)(ulong)SessionInfo(lowLevel, first).State);
            AssertRv(CKR.CKR_OK, lowLevel.C_Logout(second), "C_Logout of the SO");

            AssertRv(CKR.CKR_OK, lowLevel.C_Login(first, CKU.CKU_USER, backend.UserPin.Span), "C_Login as the user");
            AssertRv(CKR.CKR_USER_ANOTHER_ALREADY_LOGGED_IN, lowLevel.C_Login(second, CKU.CKU_SO, backend.SoPin.Span), "C_Login as the SO with the user logged in");
            Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, (CKS)(ulong)SessionInfo(lowLevel, second).State);
        }
        finally
        {
            lowLevel.C_Logout(first);
            lowLevel.C_CloseSession(second);
            lowLevel.C_CloseSession(first);
        }
    }

    // The SO makes no private object: "Only public objects can be created unless the normal user is logged in"
    // (§5.7.1), so with the SO logged in C_CreateObject with CKA_PRIVATE = TRUE answers CKR_USER_NOT_LOGGED_IN
    // (§5.1.6) and makes nothing. Nobody is logged in afterwards, whatever fails.
    // Whether the SO may see the user's private objects is left out: [PKCS11-UG] gives the "R/W SO Functions"
    // state the public objects only, but the specification itself says no more than that a private object needs
    // "the user" authenticated (§4.4), and Kryoptic, BouncyHsm and Craton HSM all show the SO them. FreeHSM hides
    // them since v2.7.0, which Assert_So_ReachesNoneOfTheUsersPrivateObjects checks.
    internal static void Assert_So_CreatesNoPrivateObject(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        // While CKF_SO_PIN_TO_BE_CHANGED is set (an SO PIN still at its default, as a CI token may be provisioned),
        // the SO's login succeeds "but only the C_SetPIN function can be called", and every other call answers
        // CKR_PIN_EXPIRED (§3.2, the notes on CK_TOKEN_INFO's flags), so there is nothing to test.
        if (Slot(backend).GetTokenInfo().TokenFlags.SoPinToBeChanged)
            Assert.Skip("The token's SO PIN is to be changed (CKF_SO_PIN_TO_BE_CHANGED), so an SO session answers CKR_PIN_EXPIRED.");
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        string label = $"kl-so-{Guid.NewGuid():N}";
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrSession = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);

        using var so = Slot(backend).OpenSessionCore();
        var sid = (NativeCULong)so.SessionId;
        AssertRv(CKR.CKR_OK, lowLevel.C_Login(sid, CKU.CKU_SO, backend.SoPin.Span), "C_Login as the SO");
        try
        {
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => so.CreateObject([attrClass, attrSession, attrPrivate, attrLabel]));
            Assert.True(ex.ReturnValue == CKR.CKR_USER_NOT_LOGGED_IN, $"C_CreateObject of a private object as the SO returned {ex.ReturnValue}.");
        }
        finally { lowLevel.C_Logout(sid); }

        using var user = TestKeys.OpenLoggedInSession(backend);
        try { Assert.Empty(user.FindAllObjects([attrClass, attrLabel])); }
        finally { user.SendLogout(); }
    }

    /// <summary>Who makes the object, and by which call: "<c>SO|public; generate|derive|unwrap|copy</c>".</summary>
    public static TheoryData<string> PrivateObjectCalls =>
        [.. from who in (string[])["SO", "public"] from call in (string[])["generate", "derive", "unwrap", "copy"] select $"{who}; {call}"];

    // "Only public objects can be created unless the normal user is logged in" (§5.7.1) holds for every call that
    // makes an object, not C_CreateObject alone: with the SO logged in, or nobody, C_GenerateKey, C_DeriveKey,
    // C_UnwrapKey and C_CopyObject make no object with CKA_PRIVATE = TRUE. PKCS#11 names CKR_USER_NOT_LOGGED_IN
    // (§5.1.6); any refusal passes, and the code is in the message when the call succeeds instead. The same call
    // making a public object then succeeds in that session, so the refusal is the rule at work and not the call
    // failing for another reason; where it does not, the case skips. Every input is a public session object made in that session. After pkcs11-check's
    // public-session and SO private-creation cases (https://github.com/mingulov/pkcs11-check,
    // test_public_session_private_creation.py, 0.3.0).
    internal static void Assert_WithoutTheUser_NoCallMakesAPrivateObject(IPkcs11Backend backend, string whoAndCall)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        string[] parts = whoAndCall.Split("; ");
        bool asSo = parts[0] == "SO";
        string call = parts[1];
        switch (call)
        {
            case "generate": backend.RequireMechanism(CKM.CKM_AES_KEY_GEN); break;
            case "derive": backend.RequireMechanism(CKM.CKM_HKDF_DERIVE); break;
            case "unwrap":
                backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
                if (!AesKeyWraps.Any(backend.Supports))
                    Assert.Skip($"Backend advertises none of {string.Join(", ", AesKeyWraps)}.");
                break;
        }
        if (asSo && Slot(backend).GetTokenInfo().TokenFlags.SoPinToBeChanged)
            Assert.Skip("The token's SO PIN is to be changed (CKF_SO_PIN_TO_BE_CHANGED), so an SO session answers CKR_PIN_EXPIRED.");
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, $"kl-private-{Guid.NewGuid():N}");
        using var attrSession = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
        using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);
        using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrGeneric = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrLen32 = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        using var attrValue32 = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
        using var attrUnwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);

        using var session = Slot(backend).OpenSessionCore();
        var sid = (NativeCULong)session.SessionId;
        if (asSo)
            AssertRv(CKR.CKR_OK, lowLevel.C_Login(sid, CKU.CKU_SO, backend.SoPin.Span), "C_Login as the SO");
        try
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // the inputs are readable session keys
            // The call, making a private object, then a public one. Its inputs are public session objects; a module
            // that makes no object at all without the user (FreeHSM) leaves nothing to compare, and the case skips.
            Func<ObjectAttribute, ObjectHandle> make;
            try
            {
                switch (call)
                {
                    case "generate":
                        {
                            var generate = new Mechanism(CKM.CKM_AES_KEY_GEN);
                            make = privacy => session.GenerateKey(generate, [attrSecret, attrAes, attrLen32, attrSession, privacy, attrEncrypt, attrLabel]);
                            break;
                        }
                    case "derive":
                        {
                            ObjectHandle baseKey = session.CreateObject([attrSecret, attrGeneric, attrSession, attrPublic, attrDerive, attrLabel, attrValue32]);
                            var derive = new Mechanism(CKM.CKM_HKDF_DERIVE, CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, "kl"u8));
                            make = privacy => session.DeriveKey(derive, baseKey, [attrSecret, attrGeneric, attrLen32, attrSession, privacy, attrSign, attrLabel]);
                            break;
                        }
                    case "unwrap":
                        {
                            ObjectHandle kek = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrSecret, attrAes, attrLen32, attrSession, attrPublic, attrWrap, attrUnwrap, attrLabel]);
                            ObjectHandle target = session.CreateObject([attrSecret, attrAes, attrSession, attrPublic, attrExtractable, attrEncrypt, attrLabel, attrValue32]);
                            var wrap = new Mechanism(AesKeyWraps.First(backend.Supports));
                            byte[] wrapped = session.WrapKey(wrap, kek, target);
                            make = privacy => session.UnwrapKey(wrap, kek, wrapped, [attrSecret, attrAes, attrSession, privacy, attrEncrypt, attrLabel]);
                            break;
                        }
                    default: // copy
                        {
                            ObjectHandle original = session.CreateObject([attrData, attrSession, attrPublic, attrLabel]);
                            make = privacy => session.CopyObject(original, [privacy, attrLabel]);
                            break;
                        }
                }
            }
            catch (Pkcs11Exception setup)
            {
                Assert.Skip($"The module makes no public input for {call} in this session ({setup.ReturnValue}).");
                return;
            }

            Exception? ex = Record.Exception(() => make(attrPrivate));
            Assert.True(ex is Pkcs11Exception,
                $"With {(asSo ? "the SO logged in" : "nobody logged in")}, {call} made a private object" +
                (ex is null ? " (CKR_OK)." : $": it threw {ex.GetType().Name} instead of a refusal."));
            try
            {
                make(attrPublic);
            }
            catch (Pkcs11Exception control)
            {
                Assert.Skip($"The module refuses {call} of a public object too ({control.ReturnValue}), so the refusal shows nothing.");
            }
        }
        finally
        {
            if (asSo)
                lowLevel.C_Logout(sid);
        }
    }

    // The login belongs to the application, not to a session (PKCS#11 v3.2 §5.6): while the user is logged in, a
    // second Login of the same user is refused before the module (CKR_USER_ALREADY_LOGGED_IN), with no PIN sent, since
    // PKCS#11 cannot check a PIN against a login already made. The login held is shared explicitly instead, without a
    // PIN. Releasing a share leaves the first login's session logged in; the last holder's release logs the token out.
    // Getting started's "load and log in once" section rests on this.
    internal static void Assert_SecondLogin_WhileLoggedIn_IsRefused_AndShareKeepsTheLogin(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);
        Pkcs11Slot slot = Slot(backend);

        using (var pin = new SecurePin(backend.UserPin.Span))
        using (Pkcs11Login first = slot.Login(TokenUser.User, pin))
        using (Pkcs11Session session = first.OpenSession())
        {
            // Refused before the module, whatever the PIN: no PIN is sent, so no retry is counted.
            using (var wrong = new SecurePin("0000000000"u8))
            {
                var refused = Assert.Throws<Pkcs11AuthenticationException>(() => slot.Login(TokenUser.User, wrong));
                Assert.Equal(CKR.CKR_USER_ALREADY_LOGGED_IN, refused.ReturnValue);
            }

            // Taken without a PIN instead: a share of the same login, from the hold or from the slot.
            using (Pkcs11Login second = first.Share())
                Assert.True(second.IsActive);
            Assert.True(slot.TryShareLogin(out Pkcs11Login? third));
            third.Dispose();

            Assert.True(first.IsActive);
            Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State);
        }

        using Pkcs11Session after = slot.OpenSession(SessionAccess.ReadWrite);
        Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, after.GetSessionInfo().State);
    }

    // ShareOrLogin logs in once: the PIN source is asked for the first login only, a second call shares it, and the
    // token is logged out when both holds are gone.
    internal static void Assert_ShareOrLogin_LogsInOnce_AndSharesAfter(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);
        Pkcs11Slot slot = Slot(backend);
        int asked = 0;
        SecurePin Pin()
        {
            asked++;
            return new SecurePin(backend.UserPin.Span);
        }

        using (Pkcs11Login first = slot.ShareOrLogin(LoginCredential.FromPinSource(Pin)))
        using (Pkcs11Login second = slot.ShareOrLogin(LoginCredential.FromPinSource(Pin)))
        using (Pkcs11Session session = second.OpenSession())
        {
            Assert.Equal(1, asked);
            Assert.True(first.IsActive);
            Assert.True(second.IsActive);
            Assert.Equal(CKS.CKS_RW_USER_FUNCTIONS, session.GetSessionInfo().State);
        }

        using Pkcs11Session after = slot.OpenSession(SessionAccess.ReadWrite);
        Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, after.GetSessionInfo().State);
    }

    // The token's own URI finds its slot again. Modules whose tokens share every URI field (two empty tokens of the
    // same make, say) are refused as ambiguous rather than picked from; the backend's slot is then among the matches.
    // A token reporting a field no URI value can carry (bytes that are not UTF-8, a serial number that is not printable
    // ASCII) has no URI: GetTokenUri refuses it as documented, which is the token's data, not a failure of the backend.
    internal static void Assert_TokenUri_FindsItsSlotAgain(IPkcs11Backend backend)
    {
        Pkcs11Slot slot = Slot(backend);
        Pkcs11Uri uri;
        try
        {
            uri = slot.GetTokenUri();
        }
        catch (Pkcs11TokenException unnamable)
        {
            Assert.Equal(CKR.CKR_TOKEN_NOT_RECOGNIZED, unnamable.ReturnValue);
            Assert.Equal(Pkcs11Operations.OpGetTokenInfo, unnamable.Method);
            Assert.Contains("no PKCS#11 URI value", unnamable.Message, StringComparison.Ordinal);
            return;
        }
        Assert.Equal(uri, Pkcs11Uri.Parse(uri.ToString()));
        try
        {
            Pkcs11Slot found = backend.Library.GetSlotByUri(uri.ToString());
            Assert.Equal(slot.SlotId, found.SlotId);
        }
        catch (Pkcs11AmbiguousTokenException ambiguous)
        {
            Assert.Contains(slot.SlotId, ambiguous.SlotIds);
        }
    }

    // CKF_USER_PIN_COUNT_LOW means "an incorrect user login PIN has been entered at least once since the last
    // successful authentication" (CK_TOKEN_INFO's flags): after a wrong PIN and then the right one, it is clear again,
    // and the token is at neither its final try nor locked. Whether a module sets the flag after the wrong PIN is not
    // required, so it is not checked. One wrong attempt, followed at once by a success, as in the case below. After
    // pkcs11-check's user_success_resets_counter (https://github.com/mingulov/pkcs11-check, test_pin.py, 0.3.0).
    internal static void Assert_WrongPin_ThenTheRightOne_ResetsTheRetryCounter(IPkcs11Backend backend)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        byte[] wrong = [.. backend.UserPin.Span];
        wrong[^1] ^= 0x01;
        NativeCULong session = OpenRawSession(lowLevel, backend.SlotId);
        try
        {
            AssertRv(CKR.CKR_PIN_INCORRECT, lowLevel.C_Login(session, CKU.CKU_USER, wrong), "C_Login with a wrong PIN");
            Assert.False(Slot(backend).GetTokenInfo().TokenFlags.UserPinLocked, "One wrong PIN locked the user PIN.");
            AssertRv(CKR.CKR_OK, lowLevel.C_Login(session, CKU.CKU_USER, backend.UserPin.Span), "C_Login with the right PIN");
            AssertRv(CKR.CKR_OK, lowLevel.C_Logout(session), "C_Logout");
        }
        finally { lowLevel.C_CloseSession(session); }

        TokenFlags flags = Slot(backend).GetTokenInfo().TokenFlags;
        Assert.False(flags.UserPinCountLow, "CKF_USER_PIN_COUNT_LOW is still set after a successful login.");
        Assert.False(flags.UserPinFinalTry, "CKF_USER_PIN_FINAL_TRY is set after a successful login.");
        Assert.False(flags.UserPinLocked, "CKF_USER_PIN_LOCKED is set after a successful login.");
    }

    // A wrong PIN is CKR_PIN_INCORRECT and logs nobody in; the right PIN right after it does. Tried once, and
    // followed at once by a successful login, so no token's retry counter is left lowered. The exception the
    // library raises for it does not carry the PIN.
    // With a session open on the token, C_InitToken answers CKR_SESSION_EXISTS (PKCS#11 v3.2 §5.6.3, "If an application
    // has a session open with the token, C_InitToken fails") and leaves the token as it was. The SO PIN given is
    // wrong, so a module that re-initialized the token anyway would still not: it answers CKR_PIN_INCORRECT, and the
    // case fails without destroying the shared token's objects and PINs. Wire it only for a module that refuses
    // before it checks the PIN, or the wrong PIN costs an SO attempt on every run.
    internal static void Assert_InitToken_WithASessionOpen_IsSessionExists(IPkcs11Backend backend)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        byte[] wrongSoPin = [.. backend.SoPin.Span];
        wrongSoPin[^1] ^= 0x01;
        byte[] label = System.Text.Encoding.UTF8.GetBytes(backend.TokenLabel.PadRight(32));
        NativeCULong session = OpenRawSession(lowLevel, backend.SlotId);
        try
        {
            AssertRv(CKR.CKR_SESSION_EXISTS, lowLevel.C_InitToken(backend.SlotId, wrongSoPin, label), "C_InitToken with a session open");
            Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, session).State);
        }
        finally { lowLevel.C_CloseSession(session); }
        using var opened = backend.OpenSession();
        Assert.Equal(16, opened.GenerateRandom(16).Length);
    }

    internal static void Assert_WrongPin_IsPinIncorrect_AndTheRightOneStillLogsIn(IPkcs11Backend backend)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        byte[] wrong = [.. backend.UserPin.Span];
        wrong[^1] ^= 0x01;
        NativeCULong session = OpenRawSession(lowLevel, backend.SlotId);
        try
        {
            AssertRv(CKR.CKR_PIN_INCORRECT, lowLevel.C_Login(session, CKU.CKU_USER, wrong), "C_Login with a wrong PIN");
            Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, session).State);
            AssertRv(CKR.CKR_OK, lowLevel.C_Login(session, CKU.CKU_USER, backend.UserPin.Span), "C_Login with the right PIN");
            AssertRv(CKR.CKR_OK, lowLevel.C_Logout(session), "C_Logout");
        }
        finally { lowLevel.C_CloseSession(session); }

        // The library remembers the PIN it saw refused for the life of the process (RefusedPins), whichever test sent it:
        // forgotten before, so this one reaches the token, and after, so no other test on the token inherits it.
        Pkcs11Slot slot = Slot(backend);
        slot.ForgetRefusedPins();
        try
        {
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() =>
            {
                using var pin = new SecurePin(wrong);
                using Pkcs11Login login = slot.Login(TokenUser.User, pin);
            });
            Assert.Equal(CKR.CKR_PIN_INCORRECT, ex.ReturnValue);
            Assert.DoesNotContain(System.Text.Encoding.UTF8.GetString(wrong), ex.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            slot.ForgetRefusedPins();
        }
        using var opened = backend.OpenSession();
        Assert.Equal(16, opened.GenerateRandom(16).Length);
    }

    // A PIN shorter than ulMinPinLen or longer than ulMaxPinLen (§3.2, CK_TOKEN_INFO) logs nobody in, and C_SetPIN
    // will not set one: CKR_PIN_LEN_RANGE, "The specified PIN is too long or too short" (§5.1.6, §5.5.9), after
    // which the old PIN still logs in. C_Login may answer CKR_PIN_LEN_RANGE or CKR_PIN_INCORRECT: §5.1.6 says the
    // first "only applies to functions which attempt to set a PIN", yet C_Login of a PIN no token could hold is
    // refused for its length all the same, and §5.6.8 lists neither as wrong. No wrong PIN of a valid length is
    // ever presented, and every refusal is followed at once by a login with the right PIN, so no token is left a
    // try short; a token that counts the refusal and then refuses the right PIN fails here, and the rest of its
    // collection with it. A length of 0 is never tried (a NULL PIN means the protected authentication path,
    // §5.6.8), nor one above 1024 bytes. A C_SetPIN that does take the PIN is undone.
    internal static void Assert_PinOutsideTheLengthRange_IsRefused(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        TokenInfo token = Slot(backend).GetTokenInfo();
        bool hasMin = token.MinPinLen != CK.CK_UNAVAILABLE_INFORMATION;
        bool hasMax = token.MaxPinLen != 0 && token.MaxPinLen != CK.CK_UNAVAILABLE_INFORMATION; // 0: CK_EFFECTIVELY_INFINITE
        ulong own = (ulong)backend.UserPin.Length;
        Assert.True((!hasMin || own >= token.MinPinLen) && (!hasMax || own <= token.MaxPinLen),
            $"The token's PIN length range [{token.MinPinLen}, {token.MaxPinLen}] leaves out the {own}-byte user PIN it was given.");
        var outside = new List<byte[]>();
        if (hasMin && token.MinPinLen >= 2)
            outside.Add([.. Enumerable.Repeat((byte)'7', (int)token.MinPinLen - 1)]);
        if (hasMax && token.MaxPinLen < 1024)
            outside.Add([.. Enumerable.Repeat((byte)'7', (int)token.MaxPinLen + 1)]);
        if (outside.Count == 0)
            Assert.Skip($"The token's PIN length range [{token.MinPinLen}, {token.MaxPinLen}] leaves no length to try.");

        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);
        NativeCULong session = OpenRawSession(lowLevel, backend.SlotId);
        try
        {
            foreach (byte[] pin in outside)
            {
                string what = $"a {pin.Length}-byte PIN (range [{token.MinPinLen}, {token.MaxPinLen}])";
                CKR rv = lowLevel.C_Login(session, CKU.CKU_USER, pin);
                Assert.True(rv is CKR.CKR_PIN_LEN_RANGE or CKR.CKR_PIN_INCORRECT, $"C_Login with {what} returned {rv}.");
                Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, session).State);
                AssertRv(CKR.CKR_OK, lowLevel.C_Login(session, CKU.CKU_USER, backend.UserPin.Span), $"C_Login with the right PIN after {what}");

                rv = lowLevel.C_SetPIN(session, backend.UserPin.Span, pin);
                if (rv == CKR.CKR_OK)
                    AssertRv(CKR.CKR_OK, lowLevel.C_SetPIN(session, pin, backend.UserPin.Span), "C_SetPIN back to the right PIN");
                AssertRv(CKR.CKR_PIN_LEN_RANGE, rv, $"C_SetPIN to {what}");
                AssertRv(CKR.CKR_OK, lowLevel.C_Logout(session), "C_Logout");
                AssertRv(CKR.CKR_OK, lowLevel.C_Login(session, CKU.CKU_USER, backend.UserPin.Span), $"C_Login with the old PIN after C_SetPIN to {what}");
                AssertRv(CKR.CKR_OK, lowLevel.C_Logout(session), "C_Logout");
            }
        }
        finally
        {
            lowLevel.C_Logout(session);
            lowLevel.C_CloseSession(session);
        }
    }

    // === Access without a login ================================================

    // With nobody logged in, a session sees the token's public objects and none of its private ones (§4.4),
    // and the search itself succeeds. The objects are token objects created for the case and destroyed after it.
    internal static void Assert_PrivateObjects_AreHiddenWithoutALogin(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin || !backend.SupportsTokenObjects)
            Assert.Skip("The backend has no login, or no token objects.");

        string label = $"kl-visibility-{Guid.NewGuid():N}";
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        byte[] publicValue = RandomNumberGenerator.GetBytes(8);
        using (var session = TestKeys.OpenLoggedInSession(backend))
        {
            CreateTokenDataObject(session, label, isPrivate: false, publicValue);
            CreateTokenDataObject(session, label, isPrivate: true);
            TestKeys.LogoutIfRequired(backend, session);
        }

        try
        {
            using var anonymous = Slot(backend).OpenSessionCore();
            // Told apart by value: a module may number its token objects anew in every session.
            ObjectHandle found = Assert.Single(anonymous.FindAllObjects([attrClass, attrLabel]));
            using var read = anonymous.GetAttributeValue(found, [CKA.CKA_VALUE]);
            Assert.Equal(publicValue, read[0].GetValueAsByteArray());
        }
        finally
        {
            // Found again by label: a module may hand out new handles for its private objects after a login.
            using var session = TestKeys.OpenLoggedInSession(backend);
            foreach (ObjectHandle handle in session.FindAllObjects([attrClass, attrLabel]))
                session.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, session);
        }
    }

    // "A R/W Public Session has read/write access to all public objects" (PKCS#11 v3.2 §5.6): with nobody logged
    // in, it makes, uses, copies, finds and destroys public session objects, here a data object and an AES key
    // asked CKA_PRIVATE = FALSE, which encrypts as the runtime does with the same key. Session objects only: a token
    // that keeps its token objects in a store opened by the login may ask for one before it writes a token object.
    // pkcs11-provider imports the keys an application hands it as such objects; FreeHSM refused every object before
    // a login until 2.9.0 (afchine1337/freehsm#45).
    internal static void Assert_PublicSessionObjects_WithoutALogin_AreMadeAndUsed(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        backend.RequireMechanism(CKM.CKM_AES_CBC_PAD);
        byte[] value = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(40);
        byte[] expected;
        using (var aes = Aes.Create())
        {
            aes.Key = value;
            expected = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
        }

        string label = $"kl-public-session-{Guid.NewGuid():N}";
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var dataClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var dataValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(8));
        using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var keyValue = new ObjectAttribute(CKA.CKA_VALUE, value);
        using var keyEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);

        using var session = Slot(backend).OpenSessionCore();
        using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // the subject is the session's access, not the policy
        var made = new List<ObjectHandle>();
        try
        {
            made.Add(session.CreateObject([dataClass, attrToken, attrPrivate, attrLabel, dataValue]));
            ObjectHandle key = session.CreateObject([keyClass, keyType, attrToken, attrPrivate, attrLabel, keyValue, keyEncrypt]);
            made.Add(key);
            foreach (ObjectHandle handle in made)
            {
                using var read = session.GetAttributeValue(handle, [CKA.CKA_PRIVATE]);
                Assert.False(read[0].GetValueAsBool(), "An object asked CKA_PRIVATE = FALSE before a login reads back private.");
            }

#pragma warning disable KLPKCS11009 // CBC is the case's tool, under the AllowInsecure lease above
            var cbcPad = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);
#pragma warning restore KLPKCS11009
            Assert.Equal(expected, session.Encrypt(cbcPad, key, plaintext));
            ObjectHandle copy = session.CopyObject(key, [attrLabel]); // SoftHSM 2.5 refuses an empty template
            made.Add(copy);
            Assert.Equal(expected, session.Encrypt(cbcPad, copy, plaintext));
            Assert.Equal(3, session.FindAllObjects([attrLabel]).Count);
        }
        finally
        {
            foreach (ObjectHandle handle in made)
                session.DestroyObject(handle);
        }
        Assert.Empty(session.FindAllObjects([attrLabel]));
    }

    // "A R/W Public Session has read/write access to all public objects" (PKCS#11 v3.2 §5.6), token objects among
    // them: with nobody logged in, it makes a public token data object and a public AES token key that is not
    // sensitive, which another session not logged in finds and reads, and which are still the same objects once
    // the user logs in: found by label, the data object's value and the key's encryption as made. The user destroys
    // them. FreeHSM made public token objects without a login from 2.10.0 (afchine1337/freehsm#45, the second part):
    // it keeps them in the token file's public section until the next login takes them into its store.
    internal static void Assert_PublicTokenObjects_WithoutALogin_AreMadeAndKept(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin || !backend.SupportsTokenObjects)
            Assert.Skip("The backend has no login, or no token objects.");
        backend.RequireMechanism(CKM.CKM_AES_CBC_PAD);
        byte[] dataValue = RandomNumberGenerator.GetBytes(8);
        byte[] keyValue = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(40);
        byte[] expected;
        using (var aes = Aes.Create())
        {
            aes.Key = keyValue;
            expected = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
        }
#pragma warning disable KLPKCS11009 // CBC is the case's tool, under an AllowInsecure lease
        var cbcPad = new Mechanism(CKM.CKM_AES_CBC_PAD, iv);
#pragma warning restore KLPKCS11009

        string label = $"kl-public-token-{Guid.NewGuid():N}";
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, false);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var dataClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrDataValue = new ObjectAttribute(CKA.CKA_VALUE, dataValue);
        using var keyClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var keyType = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrKeyValue = new ObjectAttribute(CKA.CKA_VALUE, keyValue);
        using var attrSensitive = new ObjectAttribute(CKA.CKA_SENSITIVE, false);
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);

        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);
        try
        {
            using (var maker = Slot(backend).OpenSessionCore())
            {
                maker.CreateObject([dataClass, attrToken, attrPrivate, attrLabel, attrDataValue]);
                using var insecure = maker.UsePolicy(CryptoPolicy.AllowInsecure); // a key that is not sensitive
                maker.CreateObject([keyClass, keyType, attrToken, attrPrivate, attrLabel, attrKeyValue, attrSensitive, attrEncrypt]);
            }

            using (var anonymous = Slot(backend).OpenSessionCore())
                AssertTheObjects(anonymous, "Another session not logged in");

            using var user = TestKeys.OpenLoggedInSession(backend);
            try { AssertTheObjects(user, "After the user's login, a session"); }
            finally { TestKeys.LogoutIfRequired(backend, user); }
        }
        finally
        {
            using var user = TestKeys.OpenLoggedInSession(backend);
            foreach (ObjectHandle handle in user.FindAllObjects([attrLabel]))
                user.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, user);
        }

        void AssertTheObjects(Pkcs11SessionCore session, string who)
        {
            using var insecure = session.UsePolicy(CryptoPolicy.AllowInsecure); // CBC-PAD
            using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrKey = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            ObjectHandle data = Assert.Single(session.FindAllObjects([attrData, attrLabel]));
            ObjectHandle key = Assert.Single(session.FindAllObjects([attrKey, attrLabel]));
            using (var read = session.GetAttributeValue(data, [CKA.CKA_VALUE, CKA.CKA_TOKEN, CKA.CKA_PRIVATE]))
            {
                Assert.True(read[0].GetValueAsByteArray().AsSpan().SequenceEqual(dataValue), $"{who} reads another value from the data object.");
                Assert.True(read[1].GetValueAsBool(), $"{who} finds a data object that is not a token object.");
                Assert.False(read[2].GetValueAsBool(), $"{who} finds a private data object.");
            }
            Assert.True(session.Encrypt(cbcPad, key, plaintext).AsSpan().SequenceEqual(expected), $"{who} encrypts under the key to another ciphertext.");
        }
    }

    // The SO reaches none of the user's private objects: a search finds none, and every handle the SO cannot see
    // answers C_GetAttributeValue, C_WrapKey (under an RSA public key the SO imported with CKA_WRAP), C_DeriveKey
    // (HKDF, the handle as the base key), C_CopyObject and C_DestroyObject exactly as a handle that does not exist
    // does, so the answers neither use the object nor tell which handles exist. The user's objects are a private
    // data object and a private, extractable, derivable generic secret, the two kinds FreeHSM let the SO read through
    // these calls before v2.7.0 (GHSA-h2r5-32gc-wfx4). The sweep covers handles 1 to 256, or four times the
    // highest handle the user saw if that is more. Not a PKCS#11 requirement (see Assert_So_CreatesNoPrivateObject),
    // so only a backend that keeps the SO from private objects runs it.
    internal static void Assert_So_ReachesNoneOfTheUsersPrivateObjects(IPkcs11Backend backend)
    {
        if (!backend.RequiresUserLogin || !backend.SupportsTokenObjects)
            Assert.Skip("The backend has no login, or no token objects.");
        if (Slot(backend).GetTokenInfo().TokenFlags.SoPinToBeChanged)
            Assert.Skip("The token's SO PIN is to be changed (CKF_SO_PIN_TO_BE_CHANGED), so an SO session answers CKR_PIN_EXPIRED.");
        backend.RequireMechanisms(CKM.CKM_RSA_PKCS_OAEP, CKM.CKM_HKDF_DERIVE);
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        string label = $"kl-so-reach-{Guid.NewGuid():N}";
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        ulong sweep = 256;
        using (var user = TestKeys.OpenLoggedInSession(backend))
        {
            CreateTokenDataObject(user, label, isPrivate: true);
            using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
            using var attrGeneric = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
            using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
            using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
            using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
            using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
            user.CreateObject([attrSecret, attrGeneric, attrToken, attrPrivate, attrLabel, attrValue, attrExtractable, attrDerive]);
            sweep = Math.Max(sweep, 4 * user.FindAllObjects([]).Max(h => h.ObjectId));
            TestKeys.LogoutIfRequired(backend, user);
        }

        try
        {
            using var so = Slot(backend).OpenSessionCore();
            var sid = (NativeCULong)so.SessionId;
            AssertRv(CKR.CKR_OK, lowLevel.C_Login(sid, CKU.CKU_SO, backend.SoPin.Span), "C_Login as the SO");
            try
            {
                Assert.Empty(so.FindAllObjects([attrLabel]));

                using RSA rsa = RSA.Create(2048);
                RSAParameters rsaPublic = rsa.ExportParameters(includePrivateParameters: false);
                using var attrPublicKey = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_PUBLIC_KEY);
                using var attrRsa = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA);
                using var attrSession = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
                using var attrModulus = new ObjectAttribute(CKA.CKA_MODULUS, rsaPublic.Modulus!);
                using var attrExponent = new ObjectAttribute(CKA.CKA_PUBLIC_EXPONENT, rsaPublic.Exponent!);
                var wrappingKey = (NativeCULong)so.CreateObject([attrPublicKey, attrRsa, attrSession, attrWrap, attrModulus, attrExponent]).ObjectId;

                using var scope = new MechanismParameterScope();
                CK_MECHANISM oaep = new Mechanism(CKM.CKM_RSA_PKCS_OAEP, new CkmRsaPkcsOaepParams(CKM.CKM_SHA256, CKG.CKG_MGF1_SHA256)).Marshal(scope, out _);
                CK_MECHANISM hkdf = new Mechanism(CKM.CKM_HKDF_DERIVE,
                    CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, "kl"u8)).Marshal(scope, out _);
                byte[] wrapped = new byte[512];

                (CKR Read, CKR Wrap, CKR Derive, CKR Copy, CKR Destroy) Answers(NativeCULong handle)
                {
                    CK_ATTRIBUTE[] cls = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CLASS }];
                    return (lowLevel.C_GetAttributeValue(sid, handle, cls),
                            lowLevel.C_WrapKey(sid, in oaep, wrappingKey, handle, wrapped, lengthOnly: false, out _),
                            lowLevel.C_DeriveKey(sid, in hkdf, handle, [], out _),
                            lowLevel.C_CopyObject(sid, handle, [], out _),
                            lowLevel.C_DestroyObject(sid, handle));
                }

                var missing = Answers((NativeCULong)0x7FFF_FF00UL);
                Assert.True(missing.Read == CKR.CKR_OBJECT_HANDLE_INVALID, $"C_GetAttributeValue of a handle that does not exist returned {missing.Read}.");
                for (ulong h = 1; h <= sweep; h++)
                {
                    var handle = (NativeCULong)h;
                    CK_ATTRIBUTE[] cls = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CLASS }];
                    if (h == (ulong)wrappingKey || lowLevel.C_GetAttributeValue(sid, handle, cls) == CKR.CKR_OK)
                        continue; // an object the SO may see: public, the SO's own, or none of this case's
                    var answers = Answers(handle);
                    Assert.True(answers == missing,
                        $"Handle {h}, hidden from the SO, answered {answers}; a handle that does not exist answers {missing}.");
                }
            }
            finally { lowLevel.C_Logout(sid); }
        }
        finally
        {
            using var user = TestKeys.OpenLoggedInSession(backend);
            foreach (ObjectHandle handle in user.FindAllObjects([attrLabel]))
                user.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, user);
        }
    }

    // An input of Assert_PrivateObjectCreation_WithoutALogin_IsUserNotLoggedIn must outlive the C_Logout, so it is made
    // public. A token that makes it private anyway (FreeHSM stored every secret key as private before 2.8.0,
    // afchine1337/freehsm#37 K1) hides it once nobody is logged in, and the call would then be refused for its input
    // rather than for the object it makes.
    private static void SkipIfMadePrivate(Pkcs11SessionCore session, ObjectHandle input, string what)
    {
        using var read = session.GetAttributeValue(input, [CKA.CKA_PRIVATE]);
        if (read[0].GetValueAsBool())
            Assert.Skip($"The token made the {what} private though the template asked for a public one.");
    }

    // The AES key wraps, in order of preference; a 32-byte key needs no padding, so any of them does.
    private static readonly CKM[] AesKeyWraps = [CKM.CKM_AES_KEY_WRAP, CKM.CKM_AES_KEY_WRAP_KWP, CKM.CKM_AES_KEY_WRAP_PAD];

    public static TheoryData<string> PrivateObjectCreations =>
        ["CreateObject", "CopyObject", "GenerateKey", "GenerateKeyPair", "DeriveKey", "UnwrapKey", "EncapsulateKey", "DecapsulateKey"];

    // With nobody logged in, a call that would make a CKA_PRIVATE = TRUE object answers CKR_USER_NOT_LOGGED_IN
    // and makes nothing: "a private object cannot be created on a token unless the session attempting to create
    // it is logged in as the normal user" (§5.1.6, CKR_USER_NOT_LOGGED_IN; §4.4, CKA_PRIVATE). Every input the
    // call takes (a key to copy, a base key, an unwrapping key, a ciphertext) is a public session object made
    // while logged in, which the C_Logout leaves in place (§5.6.10 destroys only the private ones), so the
    // refusal can only be about the new object. CKA_PRIVATE is always given explicitly: its default is
    // token-specific (§4.4). Nothing carries the case's label after a new login.
    internal static void Assert_PrivateObjectCreation_WithoutALogin_IsUserNotLoggedIn(IPkcs11Backend backend, string call)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        switch (call)
        {
            case "GenerateKey": backend.RequireMechanism(CKM.CKM_AES_KEY_GEN); break;
            case "GenerateKeyPair": backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN); break;
            case "DeriveKey": backend.RequireMechanism(CKM.CKM_HKDF_DERIVE); break;
            case "UnwrapKey":
                backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
                if (!AesKeyWraps.Any(backend.Supports))
                    Assert.Skip($"Backend advertises none of {string.Join(", ", AesKeyWraps)}.");
                break;
            case "EncapsulateKey" or "DecapsulateKey":
                backend.RequireMechanisms(CKM.CKM_ML_KEM_KEY_PAIR_GEN, CKM.CKM_ML_KEM);
                backend.RequireMlKemParameterSet(1184); // ML-KEM-768
                break;
        }
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        string label = $"kl-private-{Guid.NewGuid():N}";
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrInput = new ObjectAttribute(CKA.CKA_LABEL, label + "-input");
        using var attrSession = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
        using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrGeneric = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrLen32 = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        using var attrValue8 = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(8));
        using var attrValue32 = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
        using var attrUnwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var attrEcParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);
        using var attrMlKem768 = new ObjectAttribute(CKA.CKA_PARAMETER_SET, (ulong)CkpMlKem.CKP_ML_KEM_768);
        using var attrEncapsulate = new ObjectAttribute(CKA.CKA_ENCAPSULATE, true);
        using var attrDecapsulate = new ObjectAttribute(CKA.CKA_DECAPSULATE, true);

        using var session = Slot(backend).OpenSessionCore();
        using var pin = new SecurePin(backend.UserPin.Span);
        session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
        bool loggedIn = true;
        try
        {
            // The inputs first, made while logged in; then the call, to run once nobody is.
            Action refused;
            switch (call)
            {
                case "CreateObject":
                    refused = () => session.CreateObject([attrData, attrSession, attrPrivate, attrLabel, attrValue8]);
                    break;
                case "CopyObject":
                    {
                        ObjectHandle source = session.CreateObject([attrData, attrSession, attrPublic, attrInput, attrValue8]);
                        refused = () => session.CopyObject(source, [attrPrivate, attrLabel]);
                        break;
                    }
                case "GenerateKey":
                    refused = () => session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN),
                        [attrSecret, attrAes, attrLen32, attrSession, attrPrivate, attrLabel, attrEncrypt]);
                    break;
                case "GenerateKeyPair":
                    // Only the private half asks to be private, so it is the only reason to refuse.
                    refused = () => session.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN),
                        [attrSession, attrPublic, attrEcParams, attrVerify, attrLabel],
                        [attrSession, attrPrivate, attrSign, attrLabel], out _, out _);
                    break;
                case "DeriveKey":
                    {
                        ObjectHandle baseKey = session.CreateObject([attrSecret, attrGeneric, attrSession, attrPublic, attrDerive, attrInput, attrValue32]);
                        SkipIfMadePrivate(session, baseKey, "HKDF base key");
                        var mechanism = new Mechanism(CKM.CKM_HKDF_DERIVE,
                            CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, "kl"u8));
                        refused = () => session.DeriveKey(mechanism, baseKey,
                            [attrSecret, attrGeneric, attrLen32, attrSession, attrPrivate, attrLabel, attrSign]);
                        break;
                    }
                case "UnwrapKey":
                    {
                        ObjectHandle kek = session.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN),
                            [attrSecret, attrAes, attrLen32, attrSession, attrPublic, attrWrap, attrUnwrap, attrInput]);
                        SkipIfMadePrivate(session, kek, "unwrapping key");
                        ObjectHandle target = session.CreateObject([attrSecret, attrAes, attrSession, attrPublic, attrExtractable, attrEncrypt, attrInput, attrValue32]);
                        var wrap = new Mechanism(AesKeyWraps.First(backend.Supports));
                        byte[] wrapped = session.WrapKey(wrap, kek, target);
                        refused = () => session.UnwrapKey(wrap, kek, wrapped,
                            [attrSecret, attrAes, attrSession, attrPrivate, attrLabel, attrEncrypt]);
                        break;
                    }
                default: // EncapsulateKey, DecapsulateKey
                    {
                        session.GenerateKeyPair(new Mechanism(CKM.CKM_ML_KEM_KEY_PAIR_GEN),
                            [attrSession, attrPublic, attrMlKem768, attrEncapsulate, attrInput],
                            [attrSession, attrPublic, attrDecapsulate, attrInput], out ObjectHandle publicKey, out ObjectHandle privateKey);
                        // ML-KEM's shared secret is 32 bytes (FIPS 203), and a token may want the generic secret's
                        // CKA_VALUE_LEN given (opencryptoki's ml_kem_get_key_type_key_len does).
                        List<ObjectAttribute> template = [attrSecret, attrGeneric, attrLen32, attrSession, attrPrivate, attrLabel];
                        if (call == "EncapsulateKey")
                        {
                            refused = () => session.EncapsulateKey(new Mechanism(CKM.CKM_ML_KEM), publicKey, template, expectedCiphertextLen: 1088);
                            break;
                        }
                        SkipIfMadePrivate(session, privateKey, "ML-KEM private key");
                        (byte[] ciphertext, _) = session.EncapsulateKey(new Mechanism(CKM.CKM_ML_KEM), publicKey,
                            [attrSecret, attrGeneric, attrLen32, attrSession, attrPublic, attrInput], expectedCiphertextLen: 1088);
                        refused = () => session.DecapsulateKey(new Mechanism(CKM.CKM_ML_KEM), privateKey, ciphertext, template);
                        break;
                    }
            }

            session.SendLogout();
            loggedIn = false;
            Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, (NativeCULong)session.SessionId).State);

            var ex = Assert.ThrowsAny<Pkcs11Exception>(refused);
            if (call == "CopyObject")
            {
                // §4.1.3: a token "might not actually support modification of" CKA_PRIVATE during a copy, and then
                // refuses the template instead, which creates nothing either.
                Assert.True(ex.ReturnValue is CKR.CKR_USER_NOT_LOGGED_IN or CKR.CKR_ATTRIBUTE_READ_ONLY or CKR.CKR_TEMPLATE_INCONSISTENT,
                    $"C_CopyObject to a private copy with nobody logged in returned {ex.ReturnValue}.");
            }
            else
            {
                Assert.True(ex.ReturnValue == CKR.CKR_USER_NOT_LOGGED_IN, $"{call} of a private object with nobody logged in returned {ex.ReturnValue}.");
            }

            session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
            loggedIn = true;
            Assert.Empty(session.FindAllObjects([attrLabel]));
        }
        finally
        {
            if (loggedIn)
                session.SendLogout();
        }
    }

    private static ObjectHandle CreateTokenDataObject(Pkcs11SessionCore session, string label, bool isPrivate, byte[]? value = null)
    {
        using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, isPrivate);
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, value ?? RandomNumberGenerator.GetBytes(8));
        return session.CreateObject([attrClass, attrToken, attrPrivate, attrLabel, attrValue]);
    }

    // A read-only session creates no token object (CKR_SESSION_READ_ONLY, §5.7) but may create a session one.
    internal static void Assert_ReadOnlySession_RefusesTokenObjects(IPkcs11Backend backend)
    {
        if (!backend.SupportsTokenObjects)
            Assert.Skip("The backend has no token objects.");

        using var session = Slot(backend).OpenSessionCore(readWrite: false);
        if (backend.RequiresUserLogin)
        {
            using var pin = new SecurePin(backend.UserPin.Span);
            session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
        }
        try
        {
            string label = $"kl-ro-{Guid.NewGuid():N}";
            var ex = Assert.ThrowsAny<Pkcs11Exception>(() => CreateTokenDataObject(session, label, isPrivate: false));
            Assert.Equal(CKR.CKR_SESSION_READ_ONLY, ex.ReturnValue);

            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            ObjectHandle sessionObject = session.CreateObject([attrClass, attrToken, attrLabel]);
            session.DestroyObject(sessionObject);
        }
        finally { TestKeys.LogoutIfRequired(backend, session); }
    }

    public static TheoryData<string> ReadOnlySessionWrites =>
        ["GenerateKey", "GenerateKeyPair", "DeriveKey", "UnwrapKey", "CopyObject", "SetAttributeValue", "DestroyObject"];

    // A read-only session neither makes nor changes a token object, by any call: "Only session objects can be
    // created during a read-only session" (§5.7.1, §5.7.2 for a copy), modified (§5.7.6) or destroyed (§5.7.3),
    // and C_GenerateKey, C_GenerateKeyPair (either half), C_DeriveKey and C_UnwrapKey answer the same
    // CKR_SESSION_READ_ONLY (§5.1.6, §5.18). The same call on session objects succeeds. The user is logged in
    // (from a read/write session, where the token object is made); the inputs are session objects made in the
    // read-only session itself, so the module's session-object scope does not matter.
    internal static void Assert_ReadOnlySession_RefusesTokenObjectWrites(IPkcs11Backend backend, string call)
    {
        if (!backend.SupportsTokenObjects)
            Assert.Skip("The backend has no token objects.");
        switch (call)
        {
            case "GenerateKey": backend.RequireMechanism(CKM.CKM_AES_KEY_GEN); break;
            case "GenerateKeyPair": backend.RequireMechanism(CKM.CKM_EC_KEY_PAIR_GEN); break;
            case "DeriveKey":
                if (!backend.Supports(CKM.CKM_HKDF_DERIVE))
                    backend.RequireMechanisms(CKM.CKM_EC_KEY_PAIR_GEN, CKM.CKM_ECDH1_DERIVE);
                break;
            case "UnwrapKey":
                backend.RequireMechanism(CKM.CKM_AES_KEY_GEN);
                if (!AesKeyWraps.Any(backend.Supports))
                    Assert.Skip($"Backend advertises none of {string.Join(", ", AesKeyWraps)}.");
                break;
        }

        string label = $"kl-rowrite-{Guid.NewGuid():N}";
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrRenamed = new ObjectAttribute(CKA.CKA_LABEL, label + "-renamed");
        using var attrOnToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
        using var attrSession = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
        using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrGeneric = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_GENERIC_SECRET);
        using var attrLen32 = new ObjectAttribute(CKA.CKA_VALUE_LEN, 32UL);
        using var attrValue32 = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrSign = new ObjectAttribute(CKA.CKA_SIGN, true);
        using var attrVerify = new ObjectAttribute(CKA.CKA_VERIFY, true);
        using var attrDerive = new ObjectAttribute(CKA.CKA_DERIVE, true);
        using var attrWrap = new ObjectAttribute(CKA.CKA_WRAP, true);
        using var attrUnwrap = new ObjectAttribute(CKA.CKA_UNWRAP, true);
        using var attrExtractable = new ObjectAttribute(CKA.CKA_EXTRACTABLE, true);
        using var attrEcParams = new ObjectAttribute(CKA.CKA_EC_PARAMS, TestKeys.EcP256Oid);

        using var rw = TestKeys.OpenLoggedInSession(backend);
        try
        {
            ObjectHandle tokenObject = CreateTokenDataObject(rw, label, isPrivate: false);
            using var ro = Slot(backend).OpenSessionCore(readWrite: false);
            using var insecure = ro.UsePolicy(CryptoPolicy.AllowInsecure); // ECDH with CKD_NULL below
            ObjectHandle sessionObject = ro.CreateObject([attrData, attrSession, attrLabel]);

            // Each pair: the call on a token object, then the same call on a session object.
            (Action Token, Action Session)[] calls;
            switch (call)
            {
                case "GenerateKey":
                    {
                        var generate = new Mechanism(CKM.CKM_AES_KEY_GEN);
                        calls = [(() => ro.GenerateKey(generate, [attrSecret, attrAes, attrLen32, attrOnToken, attrEncrypt, attrLabel]),
                                  () => ro.GenerateKey(generate, [attrSecret, attrAes, attrLen32, attrSession, attrEncrypt, attrLabel]))];
                        break;
                    }
                case "GenerateKeyPair":
                    {
                        var generate = new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN);
                        void Pair(ObjectAttribute publicToken, ObjectAttribute privateToken) =>
                            ro.GenerateKeyPair(generate, [publicToken, attrEcParams, attrVerify, attrLabel], [privateToken, attrSign, attrLabel], out _, out _);
                        calls = [(() => Pair(attrOnToken, attrSession), () => Pair(attrSession, attrSession)),
                                 (() => Pair(attrSession, attrOnToken), () => Pair(attrSession, attrSession))];
                        break;
                    }
                case "DeriveKey":
                    {
                        Mechanism derive;
                        ObjectHandle baseKey;
                        if (backend.Supports(CKM.CKM_HKDF_DERIVE))
                        {
                            baseKey = ro.CreateObject([attrSecret, attrGeneric, attrSession, attrDerive, attrLabel, attrValue32]);
                            derive = new Mechanism(CKM.CKM_HKDF_DERIVE, CkmHkdfParams.WithoutSalt(HkdfOperation.ExtractAndExpand, CKM.CKM_SHA256, "kl"u8));
                        }
                        else
                        {
                            ro.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), [attrSession, attrEcParams, attrLabel], [attrSession, attrDerive, attrLabel], out _, out baseKey);
                            ro.GenerateKeyPair(new Mechanism(CKM.CKM_EC_KEY_PAIR_GEN), [attrSession, attrEcParams, attrLabel], [attrSession, attrDerive, attrLabel], out ObjectHandle peer, out _);
                            using var point = ro.GetAttributeValue(peer, [CKA.CKA_EC_POINT]);
                            derive = new Mechanism(CKM.CKM_ECDH1_DERIVE, new CkmEcdh1DeriveParams(CKD.CKD_NULL, point[0].GetValueAsByteArray()));
                        }
                        calls = [(() => ro.DeriveKey(derive, baseKey, [attrSecret, attrGeneric, attrLen32, attrOnToken, attrSign, attrLabel]),
                                  () => ro.DeriveKey(derive, baseKey, [attrSecret, attrGeneric, attrLen32, attrSession, attrSign, attrLabel]))];
                        break;
                    }
                case "UnwrapKey":
                    {
                        ObjectHandle kek = ro.GenerateKey(new Mechanism(CKM.CKM_AES_KEY_GEN), [attrSecret, attrAes, attrLen32, attrSession, attrWrap, attrUnwrap, attrLabel]);
                        ObjectHandle target = ro.CreateObject([attrSecret, attrAes, attrSession, attrExtractable, attrEncrypt, attrLabel, attrValue32]);
                        var wrap = new Mechanism(AesKeyWraps.First(backend.Supports));
                        byte[] wrapped = ro.WrapKey(wrap, kek, target);
                        calls = [(() => ro.UnwrapKey(wrap, kek, wrapped, [attrSecret, attrAes, attrOnToken, attrEncrypt, attrLabel]),
                                  () => ro.UnwrapKey(wrap, kek, wrapped, [attrSecret, attrAes, attrSession, attrEncrypt, attrLabel]))];
                        break;
                    }
                case "CopyObject":
                    calls = [(() => ro.CopyObject(tokenObject, [attrLabel]), () => ro.CopyObject(sessionObject, [attrLabel])),
                             (() => ro.CopyObject(sessionObject, [attrOnToken, attrLabel]), () => ro.CopyObject(sessionObject, [attrLabel]))];
                    break;
                case "SetAttributeValue":
                    calls = [(() => ro.SetAttributeValue(tokenObject, [attrRenamed]), () => ro.SetAttributeValue(sessionObject, [attrRenamed]))];
                    break;
                default: // DestroyObject
                    calls = [(() => ro.DestroyObject(tokenObject), () => ro.DestroyObject(sessionObject))];
                    break;
            }

            for (int i = 0; i < calls.Length; i++)
            {
                Exception? ex = Record.Exception(calls[i].Token);
                Assert.True(ex is Pkcs11Exception { ReturnValue: CKR.CKR_SESSION_READ_ONLY },
                    $"{call} #{i + 1} of a token object in a read-only session gave {(ex as Pkcs11Exception)?.ReturnValue.ToString() ?? ex?.GetType().Name ?? "CKR_OK"}.");
                calls[i].Session();
            }

            // The token object is still the only one, under its own label. Told by CKA_TOKEN rather than by the
            // search template, and the read/write session sees no other session's session objects anyway.
            Assert.Equal([tokenObject.ObjectId], TokenObjectsLabelled(rw, attrLabel, attrRenamed).Select(h => h.ObjectId));
            using var read = rw.GetAttributeValue(tokenObject, [CKA.CKA_LABEL]);
            Assert.Equal(label, read[0].GetValueAsString());
        }
        finally
        {
            foreach (ObjectHandle handle in TokenObjectsLabelled(rw, attrLabel, attrRenamed))
                rw.DestroyObject(handle);
            TestKeys.LogoutIfRequired(backend, rw);
        }
    }

    private static List<ObjectHandle> TokenObjectsLabelled(Pkcs11SessionCore session, params ObjectAttribute[] labels)
    {
        var found = new List<ObjectHandle>();
        foreach (ObjectAttribute label in labels)
        {
            foreach (ObjectHandle handle in session.FindAllObjects([label]))
            {
                using var read = session.GetAttributeValue(handle, [CKA.CKA_TOKEN]);
                if (read[0].GetValueAsBool())
                    found.Add(handle);
            }
        }
        return found;
    }

    // === Logout ================================================================

    // C_Logout invalidates the application's handles to private objects and destroys its private session objects
    // (§5.6.10). With nobody logged in, the handle of a private token key is CKR_OBJECT_HANDLE_INVALID to
    // C_GetAttributeValue, and C_EncryptInit refuses it; a private session object is found by no search and its
    // handle stays CKR_OBJECT_HANDLE_INVALID after a new login. A public session object keeps its handle
    // throughout. The token key's old handle is not checked after the new login: a module may give the key the
    // same number again, and a search then finds it under that number.
    // C_EncryptInit may answer CKR_KEY_HANDLE_INVALID or CKR_USER_NOT_LOGGED_IN, the two §5.8.1 lists for it, or
    // CKR_OBJECT_HANDLE_INVALID: the handle is an object handle §5.6.10 made invalid, and the spec says no more
    // about which of the two handle codes a key handle gets then.
    // tokenKeyEncryptInit records a backend's own answer to C_EncryptInit (null: the ones above).
    // dataObjectsArePrivate pins a backend that sets CKA_PRIVATE by object class, TRUE for all but public keys and
    // certificates, whatever the template says (FreeHSM): the data object made with CKA_PRIVATE = FALSE reads TRUE, so
    // C_Logout destroys it with the private one. The case then checks that, and that no data object is left to a
    // search; it fails once the backend keeps the CKA_PRIVATE asked, and the pin can go.
    internal static void Assert_Logout_InvalidatesPrivateHandles(IPkcs11Backend backend, CKR? tokenKeyEncryptInit = null,
        bool dataObjectsArePrivate = false)
    {
        if (!backend.RequiresUserLogin)
            Assert.Skip("The backend has no login.");
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        LogOutTheToken(lowLevel, backend.SlotId);

        string label = $"kl-logout-{Guid.NewGuid():N}";
        using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
        using var attrSecret = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_SECRET_KEY);
        using var attrAes = new ObjectAttribute(CKA.CKA_KEY_TYPE, CKK.CKK_AES);
        using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(32));
        using var attrEncrypt = new ObjectAttribute(CKA.CKA_ENCRYPT, true);
        using var attrOnToken = new ObjectAttribute(CKA.CKA_TOKEN, true);
        using var attrSession = new ObjectAttribute(CKA.CKA_TOKEN, false);
        using var attrPrivate = new ObjectAttribute(CKA.CKA_PRIVATE, true);
        using var attrPublic = new ObjectAttribute(CKA.CKA_PRIVATE, false);
        using var attrData = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);

        using var session = Slot(backend).OpenSessionCore();
        var sid = (NativeCULong)session.SessionId;
        using var pin = new SecurePin(backend.UserPin.Span);
        session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
        bool loggedIn = true;
        try
        {
            ObjectHandle? tokenKey = backend.SupportsTokenObjects
                ? session.CreateObject([attrSecret, attrAes, attrOnToken, attrPrivate, attrEncrypt, attrLabel, attrValue])
                : null;
            ObjectHandle privateSessionObject = session.CreateObject([attrData, attrSession, attrPrivate, attrLabel]);
            ObjectHandle publicSessionObject = session.CreateObject([attrData, attrSession, attrPublic, attrLabel]);
            if (dataObjectsArePrivate)
            {
                using var read = session.GetAttributeValue(publicSessionObject, [CKA.CKA_PRIVATE]);
                Assert.True(read[0].GetValueAsBool(), "The data object reads the CKA_PRIVATE = FALSE it was made with: drop the pin.");
            }

            session.SendLogout();
            loggedIn = false;

            if (tokenKey is { } key)
            {
                AssertRv(CKR.CKR_OBJECT_HANDLE_INVALID, ClassOf(lowLevel, sid, key), "C_GetAttributeValue on a private token key after C_Logout");
                if (backend.Supports(CKM.CKM_AES_ECB))
                {
                    // ECB only because it takes no parameter; an operation it starts is ended at once.
                    var ecb = new CK_MECHANISM { Mechanism = (NativeCULong)(ulong)CKM.CKM_AES_ECB };
                    CKR rv = lowLevel.C_EncryptInit(sid, in ecb, (NativeCULong)key.ObjectId);
                    if (rv == CKR.CKR_OK)
                        lowLevel.C_EncryptFinal(sid, [], lengthOnly: false, out _);
                    if (tokenKeyEncryptInit is { } expected)
                        AssertRv(expected, rv, "C_EncryptInit with a private token key after C_Logout");
                    else
                        Assert.True(rv is CKR.CKR_KEY_HANDLE_INVALID or CKR.CKR_USER_NOT_LOGGED_IN or CKR.CKR_OBJECT_HANDLE_INVALID,
                            $"C_EncryptInit with a private token key after C_Logout returned {rv}.");
                }
            }
            AssertRv(CKR.CKR_OBJECT_HANDLE_INVALID, ClassOf(lowLevel, sid, privateSessionObject), "C_GetAttributeValue on a private session object after C_Logout");
            if (dataObjectsArePrivate)
            {
                AssertRv(CKR.CKR_OBJECT_HANDLE_INVALID, ClassOf(lowLevel, sid, publicSessionObject), "C_GetAttributeValue on a data session object, private by its class, after C_Logout");
                Assert.Empty(session.FindAllObjects([attrData, attrLabel]));
            }
            else
            {
                AssertRv(CKR.CKR_OK, ClassOf(lowLevel, sid, publicSessionObject), "C_GetAttributeValue on a public session object after C_Logout");
                Assert.Equal([publicSessionObject.ObjectId], session.FindAllObjects([attrLabel]).Select(h => h.ObjectId));
            }

            session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
            loggedIn = true;
            AssertRv(CKR.CKR_OBJECT_HANDLE_INVALID, ClassOf(lowLevel, sid, privateSessionObject), "C_GetAttributeValue on a destroyed private session object after a new login");
            Assert.DoesNotContain(session.FindAllObjects([attrData, attrLabel]), h => h.ObjectId != publicSessionObject.ObjectId);
        }
        finally
        {
            if (!loggedIn)
                session.SendLogin(CKU.CKU_USER, SecretBytes.Of(pin));
            // Found again by label: the token key's handle may have changed with the new login.
            foreach (ObjectHandle handle in session.FindAllObjects([attrLabel]))
                session.DestroyObject(handle);
            session.SendLogout();
        }
    }

    // C_GetAttributeValue of CKA_CLASS, its length only, for the module's own answer about the handle.
    private static CKR ClassOf(LowLevelPkcs11Library lowLevel, NativeCULong session, ObjectHandle handle)
    {
        CK_ATTRIBUTE[] template = [new CK_ATTRIBUTE { type = (NativeCULong)(ulong)CKA.CKA_CLASS }];
        return lowLevel.C_GetAttributeValue(session, (NativeCULong)handle.ObjectId, template);
    }

    // === Handles ===============================================================

    // A closed session's handle is CKR_SESSION_HANDLE_INVALID, as is one no module handed out, and a slot id
    // that names no slot is CKR_SLOT_ID_INVALID (§5.1.6). Nothing is opened between the close and the probe, so
    // a module that hands handles out again has nothing to give the old one to.
    // randomChecksTheSession records a backend whose C_GenerateRandom does not look at the session handle.
    internal static void Assert_StaleHandles_AreRefused(IPkcs11Backend backend, bool randomChecksTheSession = true)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        NativeCULong session = OpenRawSession(lowLevel, backend.SlotId);
        AssertRv(CKR.CKR_OK, lowLevel.C_CloseSession(session), "C_CloseSession");
        AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_GetSessionInfo(session, out _), "C_GetSessionInfo on a closed session");
        AssertRv(randomChecksTheSession ? CKR.CKR_SESSION_HANDLE_INVALID : CKR.CKR_OK, lowLevel.C_GenerateRandom(session, new byte[8]), "C_GenerateRandom on a closed session");
        AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_GetSessionInfo((NativeCULong)0x7EADBEEFUL, out _), "C_GetSessionInfo on a handle never handed out");
        AssertRv(CKR.CKR_SLOT_ID_INVALID, lowLevel.C_OpenSession((NativeCULong)0x7EADBEEFUL, (NativeCULong)CKF.CKF_SERIAL_SESSION, out _), "C_OpenSession on a slot that does not exist");
    }

    // A session object belongs to the application, not to the session that made it (§5.6.2): another session
    // sees it while the first is open, and nobody does once the first is closed.
    internal static void Assert_SessionObject_OutlivesNoSessionOfIts(IPkcs11Backend backend)
    {
        string label = $"kl-session-object-{Guid.NewGuid():N}";
        using var other = TestKeys.OpenLoggedInSession(backend);
        try
        {
            using var attrClass = new ObjectAttribute(CKA.CKA_CLASS, CKO.CKO_DATA);
            using var attrLabel = new ObjectAttribute(CKA.CKA_LABEL, label);
            using (var creator = Slot(backend).OpenSessionCore())
            {
                using var attrToken = new ObjectAttribute(CKA.CKA_TOKEN, false);
                using var attrValue = new ObjectAttribute(CKA.CKA_VALUE, RandomNumberGenerator.GetBytes(8));
                ObjectHandle created = creator.CreateObject([attrClass, attrToken, attrLabel, attrValue]);
                Assert.Equal([created.ObjectId], other.FindAllObjects([attrClass, attrLabel]).Select(h => h.ObjectId));
            }
            Assert.Empty(other.FindAllObjects([attrClass, attrLabel]));
        }
        finally { TestKeys.LogoutIfRequired(backend, other); }
    }

    // === Session limits and closing ============================================

    // A ulong from C_GetTokenInfo that is a number: neither CK_UNAVAILABLE_INFORMATION nor CK_EFFECTIVELY_INFINITE.
    private static bool IsFinite(ulong value) => value != CK.CK_UNAVAILABLE_INFORMATION && value != CK.CK_EFFECTIVELY_INFINITE;

    // Opens sessions on the slot until the module refuses one, at most limit + 1 tries; returns the sessions opened and
    // the refusal (CKR_OK if none came).
    private static (List<NativeCULong> Opened, CKR Refusal) OpenUntilRefused(LowLevelPkcs11Library lowLevel, NativeCULong slot, bool readWrite, ulong limit)
    {
        var opened = new List<NativeCULong>();
        ulong flags = CKF.CKF_SERIAL_SESSION | (readWrite ? CKF.CKF_RW_SESSION : 0UL);
        for (ulong i = 0; i <= limit; i++)
        {
            CKR rv = lowLevel.C_OpenSession(slot, (NativeCULong)flags, out NativeCULong session);
            if (rv != CKR.CKR_OK)
                return (opened, rv);
            opened.Add(session);
        }
        return (opened, CKR.CKR_OK);
    }

    /// <summary>
    /// A token that advertises a finite <c>ulMaxSessionCount</c> or <c>ulMaxRwSessionCount</c> (CK_TOKEN_INFO) enforces
    /// it: sessions open up to the limit, counting those the application already had, and the next is
    /// <c>CKR_SESSION_COUNT</c> (§5.6.1); at the read/write limit a read-only session still opens; and closing one
    /// session makes room for the next. <c>ulSessionCount</c> and <c>ulRwSessionCount</c>, where reported, count the
    /// sessions opened. The library's session lending and its <c>CKR_SESSION_COUNT</c> explanations rely on the limits
    /// meaning what they say. A limit above <paramref name="cap"/> is not tried.
    /// </summary>
    internal static void Assert_AdvertisedSessionLimits_AreEnforced(IPkcs11Backend backend, ulong cap = 2048)
    {
        Pkcs11Slot slot = Slot(backend);
        TokenInfo info = slot.GetTokenInfo();
        ulong max = info.MaxSessionCount;
        ulong maxRw = info.MaxRwSessionCount;
        bool sessionsTried = IsFinite(max) && max <= cap;
        bool rwTried = IsFinite(maxRw) && maxRw <= cap && (!IsFinite(max) || maxRw < max);
        if (!sessionsTried && !rwTried)
        {
            Assert.Skip($"The token advertises ulMaxSessionCount {max} and ulMaxRwSessionCount {maxRw}: no finite limit of at " +
                $"most {cap} to try.");
        }

        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        var opened = new List<NativeCULong>();
        try
        {
            if (rwTried)
            {
                ulong openRw = info.RwSessionCount;
                (List<NativeCULong> rw, CKR refusal) = OpenUntilRefused(lowLevel, backend.SlotId, readWrite: true, maxRw);
                opened.AddRange(rw);
                AssertRv(CKR.CKR_SESSION_COUNT, refusal, $"C_OpenSession (read/write) past ulMaxRwSessionCount {maxRw}, after {rw.Count}");
                if (IsFinite(openRw))
                {
                    Assert.True(openRw + (ulong)rw.Count == maxRw,
                        $"The token refused a read/write session with {openRw} + {rw.Count} open, and advertises ulMaxRwSessionCount {maxRw}.");
                }
                ulong reportedRw = slot.GetTokenInfo().RwSessionCount;
                if (IsFinite(reportedRw))
                    Assert.Equal(maxRw, reportedRw);

                if (!IsFinite(max) || (ulong)opened.Count + info.SessionCount < max)
                {
                    AssertRv(CKR.CKR_OK, lowLevel.C_OpenSession(backend.SlotId, (NativeCULong)CKF.CKF_SERIAL_SESSION, out NativeCULong readOnly),
                        "C_OpenSession (read-only) at the read/write limit");
                    opened.Add(readOnly);
                }

                AssertRv(CKR.CKR_OK, lowLevel.C_CloseSession(rw[^1]), "C_CloseSession");
                opened.Remove(rw[^1]);
                AssertRv(CKR.CKR_OK, lowLevel.C_OpenSession(backend.SlotId, (NativeCULong)(CKF.CKF_SERIAL_SESSION | CKF.CKF_RW_SESSION), out NativeCULong again),
                    "C_OpenSession (read/write) after one closed");
                opened.Add(again);
            }

            if (sessionsTried)
            {
                ulong open = slot.GetTokenInfo().SessionCount;
                (List<NativeCULong> more, CKR refusal) = OpenUntilRefused(lowLevel, backend.SlotId, readWrite: false, max);
                opened.AddRange(more);
                AssertRv(CKR.CKR_SESSION_COUNT, refusal, $"C_OpenSession past ulMaxSessionCount {max}, after {more.Count} more");
                if (IsFinite(open))
                {
                    Assert.True(open + (ulong)more.Count == max,
                        $"The token refused a session with {open} + {more.Count} open, and advertises ulMaxSessionCount {max}.");
                }
                ulong reported = slot.GetTokenInfo().SessionCount;
                if (IsFinite(reported))
                    Assert.Equal(max, reported);

                NativeCULong last = opened[^1];
                AssertRv(CKR.CKR_OK, lowLevel.C_CloseSession(last), "C_CloseSession");
                opened.Remove(last);
                AssertRv(CKR.CKR_OK, lowLevel.C_OpenSession(backend.SlotId, (NativeCULong)CKF.CKF_SERIAL_SESSION, out NativeCULong again),
                    "C_OpenSession after one closed");
                opened.Add(again);
            }
        }
        finally
        {
            foreach (NativeCULong session in opened)
                lowLevel.C_CloseSession(session);
        }
    }

    private static unsafe CKR CreateDataObject(LowLevelPkcs11Library lowLevel, NativeCULong session, byte[] label, out NativeCULong handle)
    {
        byte no = 0;
        NativeCULong dataClass = (NativeCULong)(ulong)CKO.CKO_DATA;
        fixed (byte* labelPtr = label)
        {
            CK_ATTRIBUTE[] template =
            [
                new() { type = (NativeCULong)(ulong)CKA.CKA_CLASS, value = (IntPtr)(&dataClass), valueLen = (NativeCULong)(ulong)sizeof(NativeCULong) },
                new() { type = (NativeCULong)(ulong)CKA.CKA_TOKEN, value = (IntPtr)(&no), valueLen = (NativeCULong)1UL },
                new() { type = (NativeCULong)(ulong)CKA.CKA_LABEL, value = (IntPtr)labelPtr, valueLen = (NativeCULong)(ulong)label.Length },
            ];
            return lowLevel.C_CreateObject(session, template, out handle);
        }
    }

    private static unsafe ulong CountLabelled(LowLevelPkcs11Library lowLevel, NativeCULong session, byte[] label)
    {
        fixed (byte* labelPtr = label)
        {
            CK_ATTRIBUTE[] template = [new() { type = (NativeCULong)(ulong)CKA.CKA_LABEL, value = (IntPtr)labelPtr, valueLen = (NativeCULong)(ulong)label.Length }];
            AssertRv(CKR.CKR_OK, lowLevel.C_FindObjectsInit(session, template), "C_FindObjectsInit");
            var found = new NativeCULong[4];
            CKR rv = lowLevel.C_FindObjects(session, found, out NativeCULong count);
            AssertRv(CKR.CKR_OK, lowLevel.C_FindObjectsFinal(session), "C_FindObjectsFinal");
            AssertRv(CKR.CKR_OK, rv, "C_FindObjects");
            return (ulong)count;
        }
    }

    /// <summary>
    /// <c>C_CloseSession</c> and <c>C_CloseAllSessions</c> on a real module, through the raw dispatch, with their return
    /// codes checked. Closing the session that logged in leaves the others in the user's state (a login is the
    /// application's, §5.6); <c>C_CloseAllSessions</c> then closes every session on the slot, so each handle is
    /// <c>CKR_SESSION_HANDLE_INVALID</c>, the token is logged out (§5.6.4: closing the last session logs the user out) and
    /// the session objects are gone (§5.6.2). On the scratch token where the fixture has one, initialized afresh; otherwise
    /// on the fixture's token, only while the application has no session open there, which the call would close too.
    /// </summary>
    internal static void Assert_CloseAllSessions_InvalidatesEveryHandleAndLogsOut(IPkcs11Backend backend)
    {
        NativeCULong slotId;
        ReadOnlyMemory<byte> userPin;
        if (backend.ScratchSlotId is { } scratch)
        {
            Integration.Auth.TokenAdministrationTestCases.ProvisionScratch(backend, $"kl-closeall-{Guid.NewGuid():N}"[..24],
                Integration.Auth.TokenAdministrationTestCases.ScratchUserPin);
            slotId = scratch;
            userPin = Integration.Auth.TokenAdministrationTestCases.ScratchUserPin.ToArray();
        }
        else
        {
            ulong open = Slot(backend).GetTokenInfo().SessionCount;
            if (open != 0)
            {
                string count = open == CK.CK_UNAVAILABLE_INFORMATION ? "does not report ulSessionCount" : $"reports ulSessionCount {open}";
                Assert.Skip($"The fixture's token {count}, and it has no scratch token: C_CloseAllSessions could close sessions " +
                    "the case did not open.");
            }
            slotId = backend.SlotId;
            userPin = backend.UserPin;
        }

        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        bool login = backend.RequiresUserLogin;
        byte[] label = System.Text.Encoding.ASCII.GetBytes($"kl-closeall-o-{Guid.NewGuid():N}");
        NativeCULong first = OpenRawSession(lowLevel, slotId);
        NativeCULong second = OpenRawSession(lowLevel, slotId);
        NativeCULong readOnly = OpenRawSession(lowLevel, slotId, readWrite: false);
        bool closedAll = false;
        try
        {
            if (login)
                AssertRv(CKR.CKR_OK, lowLevel.C_Login(first, CKU.CKU_USER, userPin.Span), "C_Login");
            AssertRv(CKR.CKR_OK, CreateDataObject(lowLevel, second, label, out _), "C_CreateObject (a session object)");

            AssertRv(CKR.CKR_OK, lowLevel.C_CloseSession(first), "C_CloseSession of the session that logged in");
            AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_GetSessionInfo(first, out _), "C_GetSessionInfo on the closed session");
            Assert.Equal(login ? CKS.CKS_RW_USER_FUNCTIONS : CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, second).State);
            Assert.Equal(login ? CKS.CKS_RO_USER_FUNCTIONS : CKS.CKS_RO_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, readOnly).State);
            Assert.Equal(1UL, CountLabelled(lowLevel, readOnly, label));

            AssertRv(CKR.CKR_OK, lowLevel.C_CloseAllSessions(slotId), "C_CloseAllSessions");
            closedAll = true;
            AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_GetSessionInfo(second, out _), "C_GetSessionInfo after C_CloseAllSessions");
            AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_GetSessionInfo(readOnly, out _), "C_GetSessionInfo (read-only) after C_CloseAllSessions");
            AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_CloseSession(second), "C_CloseSession after C_CloseAllSessions");

            NativeCULong after = OpenRawSession(lowLevel, slotId);
            try
            {
                Assert.Equal(CKS.CKS_RW_PUBLIC_SESSION, (CKS)(ulong)SessionInfo(lowLevel, after).State);
                Assert.Equal(0UL, CountLabelled(lowLevel, after, label));
            }
            finally { AssertRv(CKR.CKR_OK, lowLevel.C_CloseSession(after), "C_CloseSession"); }
        }
        finally
        {
            if (!closedAll)
            {
                lowLevel.C_CloseSession(second);
                lowLevel.C_CloseSession(readOnly);
                LogOutTheToken(lowLevel, slotId);
            }
        }
    }

    // === Validation flags ======================================================

    // A CK_SESSION_VALIDATION_FLAGS_TYPE no PKCS#11 version defines (v3.2 defines CKS_LAST_VALIDATION_OK, 1, alone).
    internal const ulong UndefinedValidationFlagsType = 0x7FFF_FF00UL;

    /// <summary>
    /// <c>C_GetSessionValidationFlags</c> (PKCS#11 v3.2 §5.6.10) on a module that has it: <c>CKS_LAST_VALIDATION_OK</c>
    /// is answered <c>CKR_OK</c> on a fresh session and after a SHA-256 digest in it; a type no version defines gives no
    /// flags (a refusal, or <c>CKR_OK</c> with none: the spec lists no return value for it, and a module that sets flags
    /// for a type it does not define says something it cannot mean); and a handle no module handed out is
    /// <c>CKR_SESSION_HANDLE_INVALID</c>. A module without the function (<c>CKR_FUNCTION_NOT_SUPPORTED</c>, or a v2.40 or
    /// v3.0 function list) skips.
    /// </summary>
    /// <param name="backend">The backend.</param>
    /// <param name="readsTheType">
    /// <see langword="false"/> on a module that answers any type with the flags of <c>CKS_LAST_VALIDATION_OK</c> (a gap
    /// the backend's quirk tests track): the undefined type is then not asserted.
    /// </param>
    internal static void Assert_SessionValidationFlags_AreAnswered(IPkcs11Backend backend, bool readsTheType = true)
    {
        LowLevelPkcs11Library lowLevel = backend.Library.LowLevelLibrary!;
        NativeCULong session = OpenRawSession(lowLevel, backend.SlotId, readWrite: false);
        try
        {
            var lastOk = (NativeCULong)(ulong)CksValidationFlagsType.CKS_LAST_VALIDATION_OK;
            CKR rv = lowLevel.C_GetSessionValidationFlags(session, lastOk, out _);
            if (rv == CKR.CKR_FUNCTION_NOT_SUPPORTED)
                Assert.Skip("The module has no C_GetSessionValidationFlags (CKR_FUNCTION_NOT_SUPPORTED).");
            AssertRv(CKR.CKR_OK, rv, "C_GetSessionValidationFlags(CKS_LAST_VALIDATION_OK) on a fresh session");

            if (backend.Supports(CKM.CKM_SHA256))
            {
                using (var scope = new MechanismParameterScope())
                {
                    CK_MECHANISM sha256 = new Mechanism(CKM.CKM_SHA256).Marshal(scope, out _);
                    AssertRv(CKR.CKR_OK, lowLevel.C_DigestInit(session, in sha256), "C_DigestInit");
                }
                AssertRv(CKR.CKR_OK, lowLevel.C_Digest(session, "validation"u8, new byte[32], lengthOnly: false, out _), "C_Digest");
                AssertRv(CKR.CKR_OK, lowLevel.C_GetSessionValidationFlags(session, lastOk, out _),
                    "C_GetSessionValidationFlags(CKS_LAST_VALIDATION_OK) after a digest");
            }

            if (readsTheType)
            {
                rv = lowLevel.C_GetSessionValidationFlags(session, (NativeCULong)UndefinedValidationFlagsType, out NativeCULong undefined);
                Assert.True(rv != CKR.CKR_OK || (ulong)undefined == 0,
                    $"C_GetSessionValidationFlags with a type no version defines answered CKR_OK with flags 0x{(ulong)undefined:X}.");
            }

            AssertRv(CKR.CKR_SESSION_HANDLE_INVALID, lowLevel.C_GetSessionValidationFlags((NativeCULong)0x7EADBEEFUL, lastOk, out _),
                "C_GetSessionValidationFlags on a handle never handed out");
        }
        finally { lowLevel.C_CloseSession(session); }
    }

    // === The library ===========================================================

    // A second Pkcs11Library over the same module works alongside the first: the module answers its
    // C_Initialize with CKR_CRYPTOKI_ALREADY_INITIALIZED, which the library takes, and disposing it does not
    // call C_Finalize under the first.
    internal static void Assert_SecondLibraryInstance_LeavesTheFirstWorking(IPkcs11Backend backend)
    {
        using (var second = Pkcs11Library.Load(backend.LibraryPath))
        {
            Assert.Contains(second.GetSlotList(), s => (NativeCULong)s.SlotId.Value == backend.SlotId);
            Assert.Equal(backend.Library.GetInfo().LibraryDescription, second.GetInfo().LibraryDescription);
        }

        using var session = backend.OpenSession();
        Assert.Equal(16, session.GenerateRandom(16).Length);
    }
}
