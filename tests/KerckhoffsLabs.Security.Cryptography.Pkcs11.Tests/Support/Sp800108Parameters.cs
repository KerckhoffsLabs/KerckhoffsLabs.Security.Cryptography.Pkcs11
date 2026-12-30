using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.MechanismParams;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Support;

/// <summary>
/// SP 800-108 parameters over a given PRF, built for the mode of the KDF they are used with: <see cref="Mechanism"/>'s
/// constructor refuses one mode's parameters for another, since feedback mode's struct is not the other two's.
/// </summary>
internal static class Sp800108Parameters
{
    internal static CkmSp800108KdfParams For(CKM kdf, CKM prf) => kdf switch
    {
        CKM.CKM_SP800_108_COUNTER_KDF => CkmSp800108KdfParams.CounterModeHmac(prf, "label"u8, "context"u8),
        CKM.CKM_SP800_108_FEEDBACK_KDF => CkmSp800108KdfParams.Feedback(prf).ByteArray("label"u8).Build(),
        CKM.CKM_SP800_108_DOUBLE_PIPELINE_KDF => CkmSp800108KdfParams.DoublePipeline(prf).ByteArray("label"u8).Build(),
        _ => throw new ArgumentOutOfRangeException(nameof(kdf), kdf, "Not an SP 800-108 KDF."),
    };
}
