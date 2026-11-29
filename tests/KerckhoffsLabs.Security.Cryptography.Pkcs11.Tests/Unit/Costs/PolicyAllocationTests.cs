using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit.Costs;

/// <summary>
/// What a built-in policy allocates to allow a mechanism: nothing. Every policy-checked operation asks the policy
/// about its mechanism, so the allow path stays free; only a denial words its reason (and names the mechanism).
/// </summary>
public sealed class PolicyAllocationTests
{
    // Policy; mechanism; operation. Each is on that policy's allow-list for that operation, with no parameter check.
    public static TheoryData<string, CKM, CryptoOperation> AllowedRequests => new()
    {
        { nameof(CryptoPolicy.Recommended), CKM.CKM_SHA256, CryptoOperation.Digest },
        { nameof(CryptoPolicy.Recommended), CKM.CKM_SHA256_HMAC, CryptoOperation.Sign },
        { nameof(CryptoPolicy.NistApproved), CKM.CKM_SHA256, CryptoOperation.Digest },
        { nameof(CryptoPolicy.NistApproved), CKM.CKM_SHA256_HMAC, CryptoOperation.Sign },
        { nameof(CryptoPolicy.Cnsa20), CKM.CKM_SHA384, CryptoOperation.Digest },
        { nameof(CryptoPolicy.Cnsa20), CKM.CKM_SHA384_HMAC, CryptoOperation.Sign },
    };

    [Theory]
    [MemberData(nameof(AllowedRequests))]
    public void AllowedMechanism_AllocatesNothing(string policyName, CKM type, CryptoOperation operation)
    {
        ICryptoPolicy policy = policyName switch
        {
            nameof(CryptoPolicy.Recommended) => CryptoPolicy.Recommended,
            nameof(CryptoPolicy.NistApproved) => CryptoPolicy.NistApproved,
            nameof(CryptoPolicy.Cnsa20) => CryptoPolicy.Cnsa20,
            _ => throw new ArgumentOutOfRangeException(nameof(policyName), policyName, null),
        };
        var request = new MechanismUseRequest(new Mechanism(type), operation);

        // Two warm-up calls pay the one-time costs (JIT, tiering, statics), and prove the request is allowed.
        Assert.True(policy.Evaluate(request).IsAllowed, $"{policyName} denies {type} for {operation}.");
        Assert.True(policy.Evaluate(request).IsAllowed);
        long before = GC.GetAllocatedBytesForCurrentThread();
        PolicyDecision decision = policy.Evaluate(request);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.True(decision.IsAllowed);
        Assert.Equal(0, allocated);
    }
}
