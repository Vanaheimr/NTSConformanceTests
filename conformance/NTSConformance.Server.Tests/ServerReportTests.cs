using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.NTPv5;

using NTSConformance.Core;
using NTSConformance.Core.Evil;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.Report;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// <c>nts-server-report</c>: finds nothing to complain about in a server that is right, and what is
    /// wrong in one that is not.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class ServerReportTests
    {

        #region (private) Examine(Port, TrustAnchorPem, Brief)

        private static Task<NtsServerReport> Examine(UInt16 Port, String TrustAnchorPem, Boolean Brief = false)

            => new NtsServerExaminer("127.0.0.1", Port) {
                   TrustAnchorPem  = TrustAnchorPem,
                   Pause           = TimeSpan.Zero,
                   Timeout         = TimeSpan.FromSeconds(10),
                   Brief           = Brief
               }.Examine();

        private static String Problems(NtsServerReport Report)

            => String.Join(Environment.NewLine,
                           Report.Findings.
                                  Where (finding => finding.Level != ReportLevel.Info && finding.Outcome != ReportOutcome.Passed).
                                  Select(finding => $"{finding.Id}: {finding.Outcome}, {finding.Detail}"));

        #endregion


        #region Norn_DoesAllItMustAndShould()

        /// <summary>
        /// Everything that is asked of a server, asked of Norn by a client that shares no code with it.
        /// </summary>
        [Test]
        public async Task Norn_DoesAllItMustAndShould()
        {

            var certificate          = TestCertificate.Generate("127.0.0.1", ipAddresses: [ "127.0.0.1" ]);

            await using var fixture  = await NornServerFixture.StartAsync(certificate: certificate, externalHostName: "127.0.0.1", ntpv5: NTPv5Support.Draft);

            var report               = await Examine(fixture.NTSKEPort.ToUInt16(), certificate.ToPem());

            TestContext.Out.WriteLine(report.ToMarkdown());

            Assert.Multiple(() => {
                Assert.That(Problems(report),   Is.Empty);
                Assert.That(report.Conforms,    Is.True, report.Summary);
                Assert.That(report.Findings.Select(finding => finding.Id), Is.Unique);
                Assert.That(report.Findings.Where(finding => finding.Id is "plain-ntp" or "ntpv5" or "ntpv5-time" or "aes-128-gcm-siv").
                                            Select(finding => finding.Outcome),
                            Is.EqualTo(Enumerable.Repeat(ReportOutcome.Passed, 4)));
            });

        }

        #endregion

        #region WhatIsWrong_IsFound(Trick, Finding)

        /// <summary>
        /// The control: every one of these is a server that does one thing wrong, and the report has to
        /// say which. Beside it stands the honest one, of which it must not say the same.
        /// </summary>
        [TestCase("foreign-certificate",      "certificate")]
        [TestCase("expired-certificate",      "certificate")]
        [TestCase("another-name",             "certificate-name")]
        [TestCase("no-alpn",                  "alpn")]
        [TestCase("unoffered-protocol",       "next-protocol")]
        [TestCase("unoffered-aead",           "aead")]
        [TestCase("unknown-critical-record",  "no-unknown-critical")]
        [TestCase("error-record",             "no-error")]
        [TestCase("endless-key-exchange",     "ke-response")]
        [TestCase("wrong-mode",               "ntpv4")]
        [TestCase("stripped",                 "authentic")]
        [TestCase("identifier-only",          "authentic")]
        [TestCase("altered",                  "authentic")]
        [TestCase("wrong-key",                "authentic")]
        [TestCase("kiss-with-time",           "authentic")]
        [TestCase("another-identifier",       "unique-identifier")]
        [TestCase("wrong-origin",             "origin")]
        [TestCase("no-new-cookies",           "new-cookie")]
        [TestCase("cookie-flood",             "new-cookie")]
        [TestCase("negative-delay",           "timestamps")]
        [TestCase("sent-before-received",     "timestamps")]
        [TestCase("zero-transmit",            "timestamps")]
        [TestCase("unsynchronized",           "synchronized")]
        [TestCase("stratum-16",               "synchronized")]
        [TestCase("far-from-the-root",        "root-distance")]
        [TestCase("set-tomorrow",             "clock-was-set")]
        public async Task WhatIsWrong_IsFound(String Trick, String Finding)
        {

            // The evil server knows how to deceive, and not how to refuse: hence brief.
            await using var evil     = new EvilTimeServer(EvilTricks.Find(Trick)!);
            await using var honest   = new EvilTimeServer(EvilTricks.Find("honest")!);

            var reports              = await Task.WhenAll(Examine(evil.  NTSKEPort.ToUInt16(), evil.  TrustAnchorPem, Brief: true),
                                                          Examine(honest.NTSKEPort.ToUInt16(), honest.TrustAnchorPem, Brief: true));

            Assert.Multiple(() => {
                Assert.That(reports[0].Findings.SingleOrDefault(finding => finding.Id == Finding)?.Outcome,  Is.EqualTo(ReportOutcome.Failed), Problems(reports[0]));
                Assert.That(reports[1].Findings.SingleOrDefault(finding => finding.Id == Finding)?.Outcome,  Is.EqualTo(ReportOutcome.Passed), Problems(reports[1]));
            });

        }

        #endregion

        #region ATLS12Server_IsFound(Protocol, Speaks)

        /// <summary>
        /// The control of a check the evil server cannot serve, as it speaks nothing but TLS 1.3. Without
        /// it a computer that cannot speak TLS 1.2 itself would find that every server refuses it.
        /// </summary>
        [TestCase(SslProtocols.Tls12, true)]
        [TestCase(SslProtocols.Tls13, false)]
        public async Task ATLS12Server_IsFound(SslProtocols Protocol, Boolean Speaks)
        {

            using var certificate  = TestCertificate.Generate("127.0.0.1", ipAddresses: [ "127.0.0.1" ]).ToDotNetWithPrivateKey();
            using var listener     = new TcpListener(IPAddress.Loopback, 0);

            listener.Start();

            var server             = Task.Run(async () => {

                                         using var       client = await listener.AcceptTcpClientAsync();
                                         await using var tls    = new SslStream(client.GetStream());

                                         try
                                         {
                                             await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                                                                                     ServerCertificate     = certificate,
                                                                                     EnabledSslProtocols   = Protocol,
                                                                                     ApplicationProtocols  = [ new SslApplicationProtocol("ntske/1") ]
                                                                                 });
                                         }
                                         catch (Exception e) when (e is AuthenticationException or IOException)
                                         {
                                             // The handshake that is to fail.
                                         }

                                     });

            var (speaks, seen)     = await NtsServerExaminer.SpeaksTls12(IPAddress.Loopback,
                                                                         (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port,
                                                                         "127.0.0.1",
                                                                         TimeSpan.FromSeconds(10));

            await server;

            Assert.That(speaks, Is.EqualTo(Speaks), seen);

        }

        #endregion

        #region TheCommandLine_...()

        private static async Task<(Int32 ExitCode, String Output, String Errors)> Run(params String[] arguments)
        {
            var output   = new StringWriter();
            var errors   = new StringWriter();
            return (await NTSServerReportCLI.Program.Run(arguments, output, errors, CancellationToken.None), output.ToString(), errors.ToString());
        }

        [Test]
        public async Task TheCommandLine_WritesTheReport_AndSaysWhetherTheServerConforms()
        {

            var certificate          = TestCertificate.Generate("127.0.0.1", ipAddresses: [ "127.0.0.1" ]);

            await using var fixture  = await NornServerFixture.StartAsync(certificate: certificate, externalHostName: "127.0.0.1");
            await using var evil     = new EvilTimeServer(EvilTricks.Find("wrong-key")!);

            // Bound, and nobody listens.
            using var closed         = FreePort.ReserveTcp();

            var directory            = Directory.CreateTempSubdirectory("nts-server-report");

            try
            {

                var pem       = Path.Combine(directory.FullName, "ca.pem");
                var markdown  = Path.Combine(directory.FullName, "report.md");
                var json      = Path.Combine(directory.FullName, "report.json");

                await File.WriteAllTextAsync(pem, certificate.ToPem());

                var good      = await Run($"127.0.0.1:{fixture.NTSKEPort}", "--trust-anchor", pem, "--pause", "0", "--timeout", "5", "--markdown", markdown, "--json", json);
                var bad       = await Run($"127.0.0.1:{evil.NTSKEPort}",   "--brief", "--pause", "0", "--timeout", "10");
                var nobody    = await Run($"127.0.0.1:{closed.Port}",      "--pause", "0", "--timeout", "2");
                var nonsense  = await Run("127.0.0.1", "--pause", "soon");

                using var read = JsonDocument.Parse(await File.ReadAllTextAsync(json));

                Assert.Multiple(() => {

                    Assert.That(good.ExitCode,       Is.Zero, good.Output);
                    Assert.That(good.Output,         Does.Contain("conforms"));
                    Assert.That(bad.ExitCode,        Is.EqualTo(1), bad.Output);
                    Assert.That(nobody.ExitCode,     Is.EqualTo(3), "of a server that was not reached nothing can be said");
                    Assert.That(nonsense.ExitCode,   Is.EqualTo(2));

                    Assert.That(File.ReadAllText(markdown),                                       Does.StartWith("# NTS conformance report: 127.0.0.1"));
                    Assert.That(read.RootElement.GetProperty("conforms").GetBoolean(),            Is.True);
                    Assert.That(read.RootElement.GetProperty("findings").GetArrayLength(),        Is.GreaterThan(40));

                });

            }
            finally
            {
                directory.Delete(recursive: true);
            }

        }

        #endregion

    }

}
