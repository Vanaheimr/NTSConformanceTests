using System.Text.RegularExpressions;

using NUnit.Framework;
using NUnit.Framework.Interfaces;
using NUnit.Framework.Internal;

using NTSConformance.Core;

/// <summary>
/// Does not let an interop lane that ran only in part end green, and says at its end which of its
/// checks skipped, and why.
///
/// <para>
/// A check whose peer or whose network path is missing calls <c>Assert.Ignore</c>, NUnit counts
/// that as a skip, and dotnet test exits 0. On 2026-12-26 that hid 27 of 57 checks - every one
/// with a peer in WSL as the client of Norn - on a machine whose firewall rule for this lane had
/// lost the network adapter it was bound to: the lane was "green" with the whole direction
/// unproven.
/// </para>
///
/// <para>
/// What a skip means is set by <see cref="Variable"/>. Unset, skips fail the lane where another
/// of its checks could run: the peers are there, and something is broken that can be mended.
/// Where nothing could run, as on a Windows host without WSL, there is nothing to mend and the
/// lane skips as a whole, which dotnet test itself reports as "Skipped!". <c>fail</c> fails it
/// there too, for a CI job that has installed the peers. <c>allow</c> never fails it: dotnet test
/// names the skipped checks then, and the reasons are in the TRX file.
/// </para>
///
/// <para>
/// In no namespace, so that it encloses every fixture of the assembly.
/// </para>
/// </summary>
[SetUpFixture]
public class SkippedInteropChecks
{

    /// <summary>
    /// The environment variable that says what a skipped check means: fail, allow, or unset.
    /// </summary>
    public const String Variable = "NTS_INTEROP_SKIPS";


    [OneTimeTearDown]
    public void SayWhatSkipped()
    {

        var checks   = Checks(TestExecutionContext.CurrentContext.CurrentResult).ToArray();

        // Not the [Explicit] ones: nobody asked for those, so nobody misses them.
        var skipped  = checks.Where(check => check.ResultState.Status == TestStatus.Skipped &&
                                             check.ResultState.Label  == ResultState.Ignored.Label).ToArray();

        if (skipped.Length == 0)
            return;

        var ran      = checks.Count(check => check.ResultState.Status != TestStatus.Skipped);

        var fails    = Environment.GetEnvironmentVariable(Variable)?.Trim().ToLowerInvariant() switch {
                           "fail"      => true,
                           "allow"     => false,
                           null or ""  => ran > 0,
                           var other   => throw new ArgumentException($"{Variable} is '{other}', and knows only 'fail' and 'allow'.")
                       };

        if (!fails)
            return;

        var report   = $"{skipped.Length} of {skipped.Length + ran} interop checks were skipped and prove nothing:" +
                       String.Concat(skipped.GroupBy(check => Reason(check)).
                                             OrderByDescending(reason => reason.Count()).
                                             Select (reason => $"{Environment.NewLine}{Environment.NewLine}{reason.Count()} x {reason.Key}" +
                                                               String.Concat(reason.Select(check => $"{Environment.NewLine}    {check.Test.ClassName?.Split('.').Last()}.{check.Name}"))));

        Assert.Fail($"{report}{Environment.NewLine}{Environment.NewLine}Mend what is named above, or set {Variable}=allow to let the lane pass without them.");

    }


    private static IEnumerable<ITestResult> Checks(ITestResult Result)

        => Result.Test.IsSuite
               ? Result.Children.SelectMany(Checks)
               : [ Result ];


    /// <summary>
    /// The first line of the reason, without NUnit's word for where it was given. What follows it
    /// is the output of a peer, different for every check; the TRX file has it.
    /// </summary>
    private static String Reason(ITestResult Check)

        => Regex.Replace(Check.Message ?? "", @"^\s*((OneTime)?SetUp\s*:\s*)+", "").
                 Split('\n').First().Trim() is { Length: > 0 } reason
               ? reason
               : "no reason given";

}
