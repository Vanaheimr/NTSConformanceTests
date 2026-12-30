using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NTSConformance.Core.Report
{

    /// <summary>
    /// How strongly a specification asks for something, RFC 2119.
    /// </summary>
    public enum ReportLevel
    {

        /// <summary>
        /// "MUST", "SHALL": a server that does not is not conformant.
        /// </summary>
        Must,

        /// <summary>
        /// "SHOULD", or what an answer has to be to be of use: worth looking at.
        /// </summary>
        Should,

        /// <summary>
        /// Nobody asks for it. It is written down as it says something about the server.
        /// </summary>
        Info

    }


    /// <summary>
    /// What came of a check.
    /// </summary>
    public enum ReportOutcome
    {

        /// <summary>
        /// The server does it.
        /// </summary>
        Passed,

        /// <summary>
        /// The server does not.
        /// </summary>
        Failed,

        /// <summary>
        /// Nothing can be said: no answer came, or what the check needs was not there.
        /// </summary>
        Inconclusive

    }


    /// <summary>
    /// One line of the report.
    /// </summary>
    /// <param name="Id">Its name, which does not change between versions.</param>
    /// <param name="Area">What it is about.</param>
    /// <param name="Reference">Where it is written.</param>
    /// <param name="Level">How strongly.</param>
    /// <param name="Requirement">What is asked of the server.</param>
    /// <param name="Outcome">Whether it does it.</param>
    /// <param name="Detail">What was seen.</param>
    public sealed record ReportFinding(String         Id,
                                       String         Area,
                                       String         Reference,
                                       ReportLevel    Level,
                                       String         Requirement,
                                       ReportOutcome  Outcome,
                                       String?        Detail);


    /// <summary>
    /// What an <see cref="NtsServerExaminer"/> found out about a server.
    /// </summary>
    /// <param name="Server">The server, as it was given.</param>
    /// <param name="ExaminedAt">When.</param>
    /// <param name="Facts">What the server is and measures, by name.</param>
    /// <param name="Findings">The checks, in their order.</param>
    public sealed record NtsServerReport(String                               Server,
                                         DateTime                             ExaminedAt,
                                         IReadOnlyDictionary<String, String>  Facts,
                                         IReadOnlyList<ReportFinding>         Findings)
    {

        private static readonly JsonSerializerOptions jsonOptions = new () {
                                                                        WriteIndented  = true,
                                                                        Encoder        = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                                                                        Converters     = { new JsonStringEnumConverter() }
                                                                    };

        /// <summary>
        /// The checks of one outcome and level.
        /// </summary>
        public IEnumerable<ReportFinding> Of(ReportOutcome Outcome, ReportLevel Level)
            => Findings.Where(finding => finding.Outcome == Outcome && finding.Level == Level);

        /// <summary>
        /// Whether the server does all it must, as far as that could be found out - and whether it
        /// could be: a server of which nothing is known does not conform.
        /// </summary>
        public Boolean Conforms
            => !Of(ReportOutcome.Failed,       ReportLevel.Must).Any() &&
               !Of(ReportOutcome.Inconclusive, ReportLevel.Must).Any();

        /// <summary>
        /// The report in one sentence.
        /// </summary>
        public String Summary
        {
            get
            {

                var must         = Of(ReportOutcome.Failed,       ReportLevel.Must).  Count();
                var should       = Of(ReportOutcome.Failed,       ReportLevel.Should).Count();
                var open         = Findings.Count(finding => finding.Outcome == ReportOutcome.Inconclusive);
                var passed       = Findings.Count(finding => finding.Outcome == ReportOutcome.Passed && finding.Level != ReportLevel.Info);

                return $"{(must > 0 ? "does not conform" : Conforms ? "conforms" : "undecided")}: {passed} checks passed, " +
                       $"{must} requirement(s) violated, {should} recommendation(s) not followed, {open} without a result";

            }
        }


        #region ToJSON()

        public String ToJSON()

            => JsonSerializer.Serialize(new {
                   server      = Server,
                   examinedAt  = ExaminedAt.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture),
                   conforms    = Conforms,
                   summary     = Summary,
                   facts       = Facts,
                   findings    = Findings.Select(finding => new {
                                     id           = finding.Id,
                                     area         = finding.Area,
                                     reference    = finding.Reference,
                                     level        = finding.Level,
                                     requirement  = finding.Requirement,
                                     outcome      = finding.Outcome,
                                     detail       = finding.Detail
                                 })
               },
               jsonOptions);

        #endregion

        #region ToMarkdown()

        public String ToMarkdown()
        {

            // What a server sends ends up in a table: no line of it may end the row or start markup.
            static String Cell(String? text)
                => String.Concat((text ?? "").Select(character => Char.IsControl(character) ? " " : character is '|' or '<' or '`' ? "\\" + character : character.ToString()));

            var markdown = new StringBuilder();

            markdown.AppendLine($"# NTS conformance report: {Cell(Server)}");
            markdown.AppendLine();
            markdown.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"Examined on {ExaminedAt:yyyy-MM-dd HH:mm:ss} UTC. The server **{Summary}**.");
            markdown.AppendLine();
            markdown.AppendLine("| | |");
            markdown.AppendLine("|---|---|");

            foreach (var (name, value) in Facts)
                markdown.AppendLine($"| {Cell(name)} | {Cell(value)} |");

            foreach (var area in Findings.GroupBy(finding => finding.Area))
            {

                markdown.AppendLine();
                markdown.AppendLine($"## {area.Key}");
                markdown.AppendLine();
                markdown.AppendLine("| Result | Level | Requirement | Reference | Seen |");
                markdown.AppendLine("|---|---|---|---|---|");

                foreach (var finding in area)
                    markdown.AppendLine($"| {Mark(finding)} | {finding.Level.ToString().ToUpperInvariant()} | {Cell(finding.Requirement)} | {finding.Reference} | {Cell(finding.Detail)} |");

            }

            return markdown.ToString();

        }

        /// <summary>
        /// The outcome in a word. What nobody asks for is not violated.
        /// </summary>
        public static String Mark(ReportFinding Finding)

            => (Finding.Outcome, Finding.Level) switch {
                   (ReportOutcome.Passed,        ReportLevel.Info)    => "yes",
                   (ReportOutcome.Failed,        ReportLevel.Info)    => "no",
                   (ReportOutcome.Passed,        _)                   => "passed",
                   (ReportOutcome.Failed,        ReportLevel.Must)    => "**VIOLATED**",
                   (ReportOutcome.Failed,        _)                   => "*not followed*",
                   _                                                  => "no result"
               };

        #endregion

    }

}
