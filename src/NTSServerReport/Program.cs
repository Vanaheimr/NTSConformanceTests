using System.Globalization;

using NTSConformance.Core.Report;

namespace NTSServerReportCLI
{

    /// <summary>
    /// <c>nts-server-report</c>: what an NTS server does of what it has to.
    /// </summary>
    public static class Program
    {

        private const String Usage =
            """
            nts-server-report - examines an NTS server and says what of RFC 8915 it does.

            Usage:
              nts-server-report HOST[:PORT] [options]    PORT is that of the key exchange, 4460 by default

            Options:
              --trust-anchor FILE  the certificate authority to trust, as PEM  (default those of this machine)
              --markdown FILE      write the report as Markdown
              --json FILE          write the report as JSON
              --brief              one key exchange and two time requests, as any client: leaves out
                                   what the server has to refuse
              --pause SECONDS      how long to wait between two requests       (default 2)
              --timeout SECONDS    how long to wait for an answer              (default 10)

            It sends some fifteen requests, none of them made to do harm. Even so, ask before you
            examine a server that is not yours more than now and then.

            Exit code: 0 the server conforms, 1 it does not, 2 the arguments make no sense,
            3 nothing can be said, as it was not reached or did not answer.
            """;


        public static async Task<Int32> Main(String[] Arguments)
        {

            using var cts = new CancellationTokenSource();

            Console.CancelKeyPress += (_, args) => {
                args.Cancel = true;
                cts.Cancel();
            };

            try
            {
                return await Run(Arguments, Console.Out, Console.Error, cts.Token);
            }
            catch (OperationCanceledException)
            {
                return 3;
            }

        }


        /// <summary>
        /// The tool without its console, which is how a test runs it.
        /// </summary>
        public static async Task<Int32> Run(String[]           Arguments,
                                            TextWriter         Output,
                                            TextWriter         Errors,
                                            CancellationToken  CancellationToken)
        {

            #region Arguments

            String?  server       = null;
            String?  trustAnchor  = null;
            String?  markdown     = null;
            String?  json         = null;
            var      pause        = 2.0;
            var      timeout      = 10.0;
            var      brief        = false;

            Int32 Fail(String what)
            {
                Errors.WriteLine(what);
                Errors.WriteLine();
                Errors.WriteLine(Usage);
                return 2;
            }

            if (Arguments.Length == 0 || Arguments.Contains("--help"))
            {
                Output.WriteLine(Usage);
                return 0;
            }

            static Boolean Seconds(String text, out Double seconds)
                => Double.TryParse(text, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out seconds) && seconds <= 3600;

            for (var i = 0; i < Arguments.Length; i++)
            {

                var option = Arguments[i];

                if (!option.StartsWith('-'))
                {

                    if (server is not null)
                        return Fail("One server at a time.");

                    server = option;
                    continue;

                }

                if (option == "--brief")
                {
                    brief = true;
                    continue;
                }

                if (++i == Arguments.Length)
                    return Fail($"'{option}' is unknown, or misses its value.");

                var value = Arguments[i];

                switch (option)
                {

                    case "--trust-anchor":  trustAnchor  = value;  break;
                    case "--markdown":      markdown     = value;  break;
                    case "--json":          json         = value;  break;

                    case "--pause":
                        if (!Seconds(value, out pause))
                            return Fail($"'{value}' is no number of seconds.");
                        break;

                    case "--timeout":
                        if (!Seconds(value, out timeout) || timeout == 0)
                            return Fail($"'{value}' is no number of seconds.");
                        break;

                    default:
                        return Fail($"'{option}' is unknown.");

                }

            }

            if (server is null)
                return Fail("Which server?");

            // "host", "host:port", "[address]:port", and an IPv6 address by itself.
            UInt16 port = 4460;

            if (!System.Net.IPAddress.TryParse(server, out var literal) || literal.ToString().Contains('.') || server.StartsWith('['))
            {

                var colon = server.LastIndexOf(':');

                if (colon > server.LastIndexOf(']'))
                {

                    if (!UInt16.TryParse(server[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) || port == 0)
                        return Fail($"'{server[(colon + 1)..]}' is no port.");

                    server = server[..colon];

                }

                server = server.Trim('[', ']');

            }

            if (Uri.CheckHostName(server) == UriHostNameType.Unknown)
                return Fail($"'{server}' is no name of a server.");

            String? trustAnchorPem = null;

            if (trustAnchor is not null)
            {
                try
                {
                    trustAnchorPem = await File.ReadAllTextAsync(trustAnchor, CancellationToken);
                    System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(trustAnchorPem).Dispose();
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                {
                    return Fail($"'{trustAnchor}' has no certificate: {e.Message}");
                }
            }

            #endregion

            var report = await new NtsServerExaminer(server, port) {
                                   TrustAnchorPem  = trustAnchorPem,
                                   Pause           = TimeSpan.FromSeconds(pause),
                                   Timeout         = TimeSpan.FromSeconds(timeout),
                                   Brief           = brief,
                                   Observer        = what => Errors.WriteLine($"  asking: {what}")
                               }.Examine(CancellationToken);

            #region The report

            Output.WriteLine();
            Output.WriteLine($"{report.Server} {report.Summary}.");
            Output.WriteLine();

            foreach (var (name, value) in report.Facts)
                Output.WriteLine($"  {name,-17}{value}");

            foreach (var area in report.Findings.GroupBy(finding => finding.Area))
            {

                Output.WriteLine();
                Output.WriteLine(area.Key);

                foreach (var finding in area)
                    Output.WriteLine($"  {NtsServerReport.Mark(finding).Trim('*'),-13} {finding.Requirement} ({finding.Reference})" +
                                     (finding.Detail is not null ? $"{Environment.NewLine}                {finding.Detail}" : ""));

            }

            if (markdown is not null)
                await File.WriteAllTextAsync(markdown, report.ToMarkdown(), CancellationToken);

            if (json is not null)
                await File.WriteAllTextAsync(json,     report.ToJSON(),     CancellationToken);

            #endregion

            return report.Conforms                                        ? 0
                 : report.Of(ReportOutcome.Failed, ReportLevel.Must).Any() ? 1
                 : 3;

        }

    }

}
