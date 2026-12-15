using KerckhoffsLabs.Runtime.InteropServices;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Internal;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Native.RawMechanismParams;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Fakes.Modules;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support.Policies;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Internal;

/// <summary>
/// PKCS#11 v3.0 passes a message-based AEAD's mechanism parameter to <c>C_MessageEncryptInit</c> and
/// <c>C_MessageDecryptInit</c> as well as to each message ("The mechanism parameter is passed to all three of these
/// functions", the AES-GCM message procedure). A mechanism given without a parameter of its own reaches the Init
/// with the per-message one; a mechanism with its own keeps it. FreeHSM refuses an Init without the parameter
/// (<c>CKR_MECHANISM_PARAM_INVALID</c>).
/// </summary>
[Collection(FakeModuleCollection.Name)]
public sealed class MessageInitParameterTests
{
    private static readonly byte[] Iv = [.. Enumerable.Range(0, 12).Select(i => (byte)(0xC0 + i))];
    private static readonly byte[] Payload = [.. Enumerable.Range(0, 24).Select(i => (byte)i)];

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MessageInit_OfAMechanismWithoutAParameter_ReceivesTheMessageParameter(bool encrypt)
    {
        using var module = new InitRecordingModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        if (encrypt)
            session.MessageEncrypt(new Mechanism(CKM.CKM_AES_GCM), new ObjectHandle(1), CkmGcmMessageParams.ForEncrypt(Iv, tagBytes: 16), [0xAD], Payload);
        else
            session.MessageDecrypt(new Mechanism(CKM.CKM_AES_GCM), new ObjectHandle(1), CkmGcmMessageParams.ForDecrypt(Iv, new byte[16]), [0xAD], Payload);

        string op = encrypt ? "Encrypt" : "Decrypt";
        Assert.Equal([$"C_Message{op}Init", $"C_{op}Message", $"C_Message{op}Final"], module.CallOrder);
        Assert.Equal((ulong)CKM.CKM_AES_GCM, module.InitMechanism);
        Assert.Equal((ulong)Pkcs11Marshal.SizeOf<CK_GCM_MESSAGE_PARAMS>(), module.InitParameterLength);
        Assert.Equal(Iv, module.InitIv);
        Assert.Equal(128UL, module.InitTagBits);
    }

    [Fact]
    public void MessageInit_OfAMechanismWithItsOwnParameter_ReceivesThatOne()
    {
        byte[] own = [.. Enumerable.Range(0, 12).Select(i => (byte)(0x30 + i))];
        using var module = new InitRecordingModule();
        using LowLevelPkcs11Library lowLevel = module.LoadLowLevel();
        using var session = new Pkcs11SessionCore(lowLevel, slotId: default, (ulong)module.OpenSessionCore(), policy: TestPolicies.RecommendedWithoutKeyInspection);

        session.MessageEncrypt(new Mechanism(CKM.CKM_AES_GCM, CkmGcmMessageParams.ForEncrypt(own, tagBytes: 12)), new ObjectHandle(1),
            CkmGcmMessageParams.ForEncrypt(Iv, tagBytes: 16), [0xAD], Payload);

        Assert.Equal(["C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"], module.CallOrder);
        Assert.Equal(own, module.InitIv);
        Assert.Equal(96UL, module.InitTagBits);
    }

    /// <summary>An identity AEAD that records the mechanism its message Init received.</summary>
    private sealed class InitRecordingModule : FakeModule
    {
        public ulong InitMechanism { get; private set; }
        public ulong InitParameterLength { get; private set; }
        public byte[] InitIv { get; private set; } = [];
        public ulong InitTagBits { get; private set; }
        public List<string> CallOrder { get; } = [];

        public NativeCULong OpenSessionCore() => NewSessionHandle();

        protected override CKR C_CloseSession(NativeCULong session) => CKR.CKR_OK;
        protected override CKR C_MessageEncryptInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => Record("C_MessageEncryptInit", mechanism);
        protected override CKR C_MessageEncryptFinal(NativeCULong session) => Call("C_MessageEncryptFinal");
        protected override CKR C_MessageDecryptInit(NativeCULong session, CK_MECHANISM mechanism, NativeCULong key) => Record("C_MessageDecryptInit", mechanism);
        protected override CKR C_MessageDecryptFinal(NativeCULong session) => Call("C_MessageDecryptFinal");

        protected override CKR C_EncryptMessage(NativeCULong session, IntPtr parameter, NativeCULong parameterLen, ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext, NativeBuffer<byte> ciphertext, ref NativeCULong ciphertextLen)
        {
            if (!ciphertext.IsNull)
                CallOrder.Add("C_EncryptMessage");
            return Identity(plaintext, ciphertext, ref ciphertextLen);
        }

        protected override CKR C_DecryptMessage(NativeCULong session, IntPtr parameter, NativeCULong parameterLen, ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext, NativeBuffer<byte> plaintext, ref NativeCULong plaintextLen)
        {
            if (!plaintext.IsNull)
                CallOrder.Add("C_DecryptMessage");
            return Identity(ciphertext, plaintext, ref plaintextLen);
        }

        private CKR Call(string name)
        {
            CallOrder.Add(name);
            return CKR.CKR_OK;
        }

        private CKR Record(string name, CK_MECHANISM mechanism)
        {
            CallOrder.Add(name);
            InitMechanism = (ulong)mechanism.Mechanism;
            InitParameterLength = (ulong)mechanism.ParameterLen;
            if (mechanism.Parameter == IntPtr.Zero || InitParameterLength == 0)
                return CKR.CKR_OK;
            if (InitParameterLength == (ulong)Pkcs11Marshal.SizeOf<CK_GCM_MESSAGE_PARAMS>())
            {
                CK_GCM_MESSAGE_PARAMS gcm = Pkcs11Marshal.ReadStructure<CK_GCM_MESSAGE_PARAMS>(mechanism.Parameter);
                InitIv = UnmanagedMemory.Read(gcm.Iv, (int)(ulong)gcm.IvLen);
                InitTagBits = (ulong)gcm.TagBits;
            }
            return CKR.CKR_OK;
        }

        private static CKR Identity(ReadOnlySpan<byte> input, NativeBuffer<byte> output, ref NativeCULong length)
        {
            length = (NativeCULong)(ulong)input.Length;
            if (output.IsNull)
                return CKR.CKR_OK;
            if (output.Span.Length < input.Length)
                return CKR.CKR_BUFFER_TOO_SMALL;
            input.CopyTo(output.Span);
            return CKR.CKR_OK;
        }
    }
}
