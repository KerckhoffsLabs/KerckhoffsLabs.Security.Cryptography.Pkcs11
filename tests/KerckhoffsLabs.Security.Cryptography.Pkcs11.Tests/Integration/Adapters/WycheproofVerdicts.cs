using KerckhoffsLabs.Security.Cryptography.Pkcs11.Common;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Integration.Adapters;

/// <summary>
/// Collects the verdicts of a run of Wycheproof vectors, the way <see cref="WycheproofMlDsaTestCases"/> does, so that
/// one failure lists every vector with the wrong verdict by its tcId and comment.
/// </summary>
/// <remarks>
/// A "valid" vector must give <see cref="Verified"/>, an "invalid" one <see cref="Refused"/>, and an "acceptable"
/// one either: Wycheproof marks a vector acceptable where the standard leaves the verdict to the implementation
/// (RFC 8032 lets a verifier take or refuse a small-order Ed25519 key). Any other outcome, an unexpected return
/// code, is wrong whatever the vector. A backend declares a vector it gets wrong, with the reason: the vector is then
/// not counted, and a declared vector it now gets right is listed so the declaration goes. A backend that refuses a
/// whole run as something it does not take (every vector refused with one of the codes in <see cref="NotTaken"/>)
/// declares that with <c>notTakenBecause</c>: the case then skips with that reason, and fails once the backend takes
/// the run, so the declaration goes.
/// </remarks>
internal sealed class WycheproofVerdicts(string what)
{
    internal const string Verified = "verified";
    internal const string Refused = "refused";

    private static readonly CKR[] NotTaken =
    [
        CKR.CKR_MECHANISM_INVALID, CKR.CKR_MECHANISM_PARAM_INVALID, CKR.CKR_CURVE_NOT_SUPPORTED, CKR.CKR_DOMAIN_PARAMS_INVALID,
        CKR.CKR_ATTRIBUTE_VALUE_INVALID, CKR.CKR_KEY_SIZE_RANGE, CKR.CKR_FUNCTION_NOT_SUPPORTED,
    ];

    private readonly List<string> _wrong = [];
    private readonly List<string> _outcomes = [];
    private int _run;

    internal void Record(int tcId, string comment, string result, string outcome, string? declared)
    {
        _run++;
        _outcomes.Add(outcome);
        bool right = result switch
        {
            "valid" => outcome == Verified,
            "invalid" => outcome == Refused,
            "acceptable" => outcome is Verified or Refused,
            _ => throw new InvalidOperationException($"tcId {tcId}: unknown Wycheproof result \"{result}\"."),
        };
        if (declared is not null && right)
            _wrong.Add($"tcId {tcId} ({comment}): now gets the right verdict; drop its declaration (\"{declared}\").");
        else if (declared is null && !right)
            _wrong.Add($"tcId {tcId} ({comment}, {result}): {outcome}.");
    }

    internal void AssertAllRight(string? notTakenBecause = null)
    {
        Assert.True(_run > 0, $"No {what} vector ran.");
        if (notTakenBecause is not null)
        {
            if (_outcomes.All(o => NotTaken.Any(code => o.EndsWith(" " + code, StringComparison.Ordinal))))
                Assert.Skip(notTakenBecause);
            Assert.Fail($"The backend now takes the {what} vectors; drop its notTakenBecause (\"{notTakenBecause}\").");
        }
        Assert.True(_wrong.Count == 0,
            $"{_wrong.Count} of {_run} Wycheproof {what} vectors got the wrong verdict:{Environment.NewLine}" +
            string.Join(Environment.NewLine, _wrong));
    }
}
