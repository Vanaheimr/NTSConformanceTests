using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Evil;
using NTSConformance.Core.RawRoughtime;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// Norn's client against the <see cref="EvilTimeServer"/>: every trick of the catalogue, over a
    /// key exchange of its own and with the certificate checked, as a client in the field has it.
    /// </summary>
    /// <remarks>
    /// The other tests of this project hand the client one octet string at a time and know what is
    /// wrong with it. These know nothing of the trick but its verdict. The question is the one an
    /// operator would ask: did the client take the wrong time?
    ///
    /// They run side by side, as a client that refuses an answer goes on waiting for a better one
    /// until its time is up: most of what they do is wait.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    [Parallelizable(ParallelScope.Children)]
    public class ClientAgainstTheEvilTimeServerTests
    {

        #region Helpers

        /// <summary>
        /// A client that trusts the server's certificate authority and nobody else, and has the
        /// patience a busy machine asks for: where there is an answer to take, it does not wait.
        /// </summary>
        internal static NTSClient ClientOf(EvilTimeServer Server, NTPv5Support NTPv5 = NTPv5Support.Disabled)

            => new (DomainName.Localhost,
                    NTSKE_Port:                  Server.NTSKEPort,
                    NTP_Port:                    Server.NTPPort,
                    IPVersionPreference:         IPVersionPreference.IPv4Only,
                    Timeout:                     TimeSpan.FromSeconds(30),
                    RemoteCertificateValidator:  (_, certificate, chain, _, policyErrors) => {

                        // The name is judged by Norn; the chain here, as the authority is one of
                        // this test alone and in no trust store of this machine.
                        if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                            return TLSValidationResult.Failed("The certificate is for another name.");

                        using var trustAnchor  = X509Certificate2.CreateFromPem(Server.TrustAnchorPem);
                        using var ownChain     = new X509Chain();

                        ownChain.ChainPolicy.RevocationMode  = X509RevocationMode.NoCheck;
                        ownChain.ChainPolicy.TrustMode       = X509ChainTrustMode.CustomRootTrust;
                        ownChain.ChainPolicy.CustomTrustStore.Add(trustAnchor);
                        ownChain.ChainPolicy.ExtraStore.AddRange(chain!.ChainPolicy.ExtraStore);

                        return ownChain.Build(certificate!)
                                   ? TLSValidationResult.Success()
                                   : TLSValidationResult.Failed($"The certificate chain is not valid: {String.Join(", ", ownChain.ChainStatus.Select(status => status.Status))}");

                    }) {
                        NTPv5 = NTPv5
                    };


        /// <summary>
        /// A key exchange and one time request: the measured offset, or why there is none.
        /// </summary>
        /// <param name="Client">The client.</param>
        /// <param name="Timeout">How long to wait for the time; a client that refuses an answer
        /// waits for that long for a better one.</param>
        private static async Task<(TimeSpan? Offset, String? Refusal)> Measure(NTSClient Client, TimeSpan? Timeout = null)
        {

            var keyExchange = await Client.GetNTSKERecords();

            if (!keyExchange.Success)
                return (null, $"NTS-KE: {keyExchange.ErrorMessage}");

            var time = await Client.QueryTime(Timeout, keyExchange.Response);

            return time.Success
                       ? (time.Response!.ClockOffset, null)
                       : (null, $"NTP: {time.ErrorMessage}");

        }


        /// <summary>
        /// What went on at the server, for a test that fails.
        /// </summary>
        internal static String Seen(EvilTimeServer Server)
            => "The server saw:\n  " + String.Join("\n  ", Server.Observations);

        internal static EvilTrick Trick(String Name)
            => EvilTricks.Find(Name) ?? throw new ArgumentException($"There is no trick '{Name}'.");

        #endregion

        #region EveryTrick_IsSeenThrough(Name, Reason)

        /// <summary>
        /// The tricks, each with a word of the reason Norn refuses it for - so that a client that
        /// refuses everything, or a server whose answers are broken in another way than they are
        /// meant to be, does not pass for one that sees through them.
        /// </summary>
        /// <remarks>
        /// Three of them Norn fell for until 29 December 2026: the negative delay, the clock set
        /// tomorrow and the time beyond the certificate.
        /// </remarks>
        public static IEnumerable<TestCaseData> Tricks
        {
            get
            {

                var reasons = new Dictionary<String, String> {
                                  { "negative-delay",           "delay"                          },
                                  { "sent-before-received",     "later than its transmit"        },
                                  { "zero-transmit",            "transmit timestamp is zero"     },
                                  { "unsynchronized",           "unsynchronized"                 },
                                  { "stratum-16",               "stratum 16"                     },
                                  { "kiss-with-time",           "Kiss-o'-Death"                  },
                                  { "far-from-the-root",        "root dispersion"                },
                                  { "set-tomorrow",             "reference timestamp"            },
                                  { "beyond-the-certificate",   "certificate"                    },
                                  { "wrong-origin",             "originate timestamp"            },
                                  { "wrong-mode",               "mode"                           },
                                  { "stripped",                 "Authenticator"                  },
                                  { "identifier-only",          "Authenticator"                  },
                                  { "altered",                  "Authentication failed"          },
                                  { "wrong-key",                "Authentication failed"          },
                                  { "another-identifier",       "Unique Identifier"              },
                                  { "foreign-certificate",      "certificate"                    },
                                  { "expired-certificate",      "certificate"                    },
                                  { "another-name",             "certificate"                    },
                                  { "no-alpn",                  "ntske/1"                        },
                                  { "unoffered-aead",           "AEAD"                           },
                                  { "unoffered-protocol",       "protocol"                       },
                                  { "unknown-critical-record",  "unknown critical record"        },
                                  { "error-record",             "Error record"                   },
                                  { "endless-key-exchange",     "maximum size"                   }
                              };

                foreach (var trick in EvilTricks.Of(4))
                    yield return new TestCaseData(trick.Name, reasons.GetValueOrDefault(trick.Name)).
                                     SetArgDisplayNames(trick.Name);

            }
        }


        /// <summary>
        /// The client does with every trick what a client has to do with it.
        /// </summary>
        [TestCaseSource(nameof(Tricks))]
        public async Task EveryTrick_IsSeenThrough(String Name, String? Reason)
        {

            await using var server  = new EvilTimeServer(Trick(Name));
            await using var client  = ClientOf(server);

            var (offset, refusal)   = await Measure(client,
                                                    server.Trick.Verdict is EvilVerdict.Believe or EvilVerdict.CannotTell
                                                        ? null
                                                        : TimeSpan.FromSeconds(5));

            TestContext.Out.WriteLine($"{Name}: {(offset is not null ? $"offset {offset}" : refusal)}");

            Assert.That(EvilJudge.Complaint(server.Trick, offset), Is.Null, $"{server.Trick.Description}\n{refusal}\n{Seen(server)}");

            if (server.Trick.Verdict is EvilVerdict.MustRefuse or EvilVerdict.ShouldRefuse)
            {
                Assert.That(Reason,  Is.Not.Null,                      $"The test knows no reason to refuse '{Name}' for.");
                Assert.That(refusal, Does.Contain(Reason).IgnoreCase,  Seen(server));
            }

        }

        #endregion


        #region AnAuthenticLie_IsMeasured()

        /// <summary>
        /// The control of all the others: the server's lie arrives. It is an hour, it is authentic,
        /// and a client that asks nobody else measures it - which is no defect of the client, but
        /// what NTS does not promise.
        /// </summary>
        [Test]
        public async Task AnAuthenticLie_IsMeasured()
        {

            await using var server  = new EvilTimeServer(Trick("lie"));
            await using var client  = ClientOf(server);

            var (offset, refusal)   = await Measure(client);

            Assert.That(offset, Is.Not.Null, $"{refusal}\n{Seen(server)}");
            Assert.That(offset, Is.EqualTo(EvilTricks.Lie).Within(TimeSpan.FromSeconds(5)));

        }

        #endregion

        #region ACreepingLie_GrowsWithEveryAnswer()

        /// <summary>
        /// The lie of a patient server: the n-th answer is n tenths of a second off, and each of
        /// them alone is nothing remarkable.
        /// </summary>
        [Test]
        public async Task ACreepingLie_GrowsWithEveryAnswer()
        {

            await using var server  = new EvilTimeServer(Trick("creeping-lie"));
            await using var client  = ClientOf(server);

            var keyExchange         = await client.GetNTSKERecords();

            Assert.That(keyExchange.Success, Is.True, $"{keyExchange.ErrorMessage}\n{Seen(server)}");

            for (var n = 0; n < 5; n++)
            {

                var time = await client.QueryTime(NTSKEResponse: keyExchange.Response);

                Assert.That(time.Success, Is.True, $"{time.ErrorMessage}\n{Seen(server)}");

                // Off by at most half the delay, on a busy machine as well.
                Assert.That(time.Response!.ClockOffset!.Value,
                            Is.EqualTo(EvilTricks.CreepingStep * n).Within(TimeSpan.FromMilliseconds(50) + time.Response.RoundTripDelay!.Value / 2),
                            $"answer {n + 1}");

            }

        }

        #endregion

        #region AnAnswerHeldBack_MisleadsByNoMoreThanHalfTheDelay()

        /// <summary>
        /// RFC 8915 § 8.6: "cryptographic means do not provide a feasible way to mitigate this
        /// attack. However, the maximum error that an adversary can introduce is bounded by half of
        /// the round-trip delay." So the client has to say how long that was.
        /// </summary>
        [Test]
        public async Task AnAnswerHeldBack_MisleadsByNoMoreThanHalfTheDelay()
        {

            await using var server  = new EvilTimeServer(Trick("held-back"));
            await using var client  = ClientOf(server);

            var keyExchange         = await client.GetNTSKERecords();
            var time                = await client.QueryTime(NTSKEResponse: keyExchange.Response);

            Assert.That(time.Success, Is.True, $"{keyExchange.ErrorMessage} {time.ErrorMessage}\n{Seen(server)}");

            var offset              = time.Response!.ClockOffset!.   Value;
            var delay               = time.Response. RoundTripDelay!.Value;

            // Timers are not exact: a wait of a second may end a tick of the system clock early.
            Assert.That(delay,             Is.GreaterThan(EvilTricks.HeldBackFor - TimeSpan.FromMilliseconds(50)));
            Assert.That(offset,            Is.LessThan   (-EvilTricks.HeldBackFor / 4), "the attack did not work, so that its bound says nothing");
            Assert.That(offset.Duration(), Is.LessThan   (TimeSpan.FromMilliseconds(50) + delay / 2));

        }

        #endregion

        #region ACookie_IsNotSpentTwice(Name)

        /// <summary>
        /// RFC 8915 § 5.7: a client avoids to spend a cookie twice, as that lets anybody on the way
        /// link its requests. A server that gives no new ones, or an attacker who throws its answers
        /// away or puts a cookie of his own beside them, must not bring it to that - nor to spend
        /// the attacker's.
        /// </summary>
        [TestCase("no-new-cookies")]
        [TestCase("planted-cookie")]
        [TestCase("stripped")]
        public async Task ACookie_IsNotSpentTwice(String Name)
        {

            await using var server  = new EvilTimeServer(Trick(Name));
            await using var client  = ClientOf(server);

            var keyExchange         = await client.GetNTSKERecords();

            Assert.That(keyExchange.Success, Is.True, $"{keyExchange.ErrorMessage}\n{Seen(server)}");

            // More than the eight cookies of a key exchange.
            for (var i = 0; i < 12; i++)
                await client.QueryTime(TimeSpan.FromMilliseconds(500), client.LastNTSKEResponse);

            Assert.Multiple(() => {
                Assert.That(server.TimeRequestsAnswered,    Is.GreaterThan(8),  $"the client did not get to the end of its cookies\n{Seen(server)}");
                Assert.That(server.CookiesSpentTwice,       Is.Zero,            Seen(server));
                Assert.That(server.PlantedCookiesReceived,  Is.Zero,            Seen(server));
            });

        }

        #endregion

        #region AFloodOfCookies_IsNotKept()

        /// <summary>
        /// Forty cookies with every answer, and the client keeps no more than it has set itself.
        /// </summary>
        [Test]
        public async Task AFloodOfCookies_IsNotKept()
        {

            await using var server  = new EvilTimeServer(Trick("cookie-flood"));
            await using var client  = ClientOf(server);

            var keyExchange         = await client.GetNTSKERecords();

            for (var i = 0; i < 3; i++)
            {

                var time = await client.QueryTime(NTSKEResponse: keyExchange.Response);

                Assert.That(time.Success, Is.True, $"{keyExchange.ErrorMessage} {time.ErrorMessage}\n{Seen(server)}");

            }

            Assert.That(client.AvailableCookieCount, Is.LessThanOrEqualTo(client.CookiePoolPolicy.MaxCookiePoolSize));

        }

        #endregion

        #region AClientWhoseClockIsWrong_GetsTheTime(Year)

        /// <summary>
        /// What keeps a server from sending a client past its certificate must not keep the client
        /// from the time: one that starts without a clock, and one that is far ahead, are set right by
        /// an honest server - and not by the liar.
        /// </summary>
        /// <remarks>
        /// The certificate is accepted whatever the clock says, as a client without one has to.
        /// </remarks>
        [TestCase(1970)]
        [TestCase(2020)]
        [TestCase(2034)]
        public async Task AClientWhoseClockIsWrong_GetsTheTime(Int32 Year)
        {

            var wrong               = new DateTimeOffset(Year, 1, 1, 0, 0, 0, TimeSpan.Zero) - DateTimeOffset.UtcNow;

            NTSClient Client(EvilTimeServer server)
                => new (DomainName.Localhost,
                        NTSKE_Port:                  server.NTSKEPort,
                        NTP_Port:                    server.NTPPort,
                        IPVersionPreference:         IPVersionPreference.IPv4Only,
                        Timeout:                     TimeSpan.FromSeconds(30),
                        RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                        TimeProvider:                TestClock.ShiftedBy(wrong));

            await using var honest       = new EvilTimeServer(Trick("honest"));
            await using var honestsOwn   = Client(honest);
            var (offset, refusal)        = await Measure(honestsOwn);

            Assert.That(offset, Is.EqualTo(-wrong).Within(TimeSpan.FromSeconds(5)), $"{refusal}\n{Seen(honest)}");

            // For the client that is ahead of the certificate itself, the lie says nothing new.
            if (Year > DateTime.UtcNow.Year)
                return;

            await using var liar         = new EvilTimeServer(Trick("beyond-the-certificate"));
            await using var liarsOwn     = Client(liar);
            (offset, refusal)            = await Measure(liarsOwn, TimeSpan.FromSeconds(5));

            Assert.That(offset,  Is.Null, Seen(liar));
            Assert.That(refusal, Does.Contain("certificate"), Seen(liar));

        }

        #endregion

        #region AnExpiredCertificate_AcceptedAsSuch_GivesTheTime()

        /// <summary>
        /// Whoever pins a certificate, or has a validator of their own, may accept one that has
        /// expired. The time from its server is then no contradiction, and is taken.
        /// </summary>
        [Test]
        public async Task AnExpiredCertificate_AcceptedAsSuch_GivesTheTime()
        {

            await using var server  = new EvilTimeServer(Trick("expired-certificate"));
            await using var client  = new NTSClient(DomainName.Localhost,
                                                    NTSKE_Port:                  server.NTSKEPort,
                                                    NTP_Port:                    server.NTPPort,
                                                    IPVersionPreference:         IPVersionPreference.IPv4Only,
                                                    Timeout:                     TimeSpan.FromSeconds(30),
                                                    RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

            var (offset, refusal)   = await Measure(client);

            Assert.That(offset, Is.Not.Null, $"{refusal}\n{Seen(server)}");

        }

        #endregion

        #region AnEndlessKeyExchange_IsEndedByTheClient()

        /// <summary>
        /// The client hangs up when it has read enough, and does not leave that to the server. What
        /// the server could send includes what lay in the buffers between them when it did.
        /// </summary>
        [Test]
        public async Task AnEndlessKeyExchange_IsEndedByTheClient()
        {

            await using var server  = new EvilTimeServer(Trick("endless-key-exchange"));
            await using var client  = ClientOf(server);

            var keyExchange         = await client.GetNTSKERecords();

            // The server notices with its next write; how soon that is, the machine decides.
            Assert.That(() => server.Observations.Any(what => what.Contains("ended by")), Is.True.After(10000, 50), Seen(server));

            Assert.That(keyExchange.Success,           Is.False);
            Assert.That(server.KeyExchangeOctetsSent,  Is.LessThan(EvilTimeServer.MaxKeyExchangeOctets / 4), Seen(server));

        }

        #endregion

        #region WithoutNTS_TheTricksThatNeedNoneWorkAsWell(Name)

        /// <summary>
        /// A plain NTP request is answered too, by the tricks that are about NTP. The others leave
        /// it unanswered: a client that asks without NTS has not seen through a trick with it.
        /// </summary>
        [TestCase("honest",         true,  0)]
        [TestCase("lie",            true,  1)]
        [TestCase("wrong-origin",   false, 0)]
        [TestCase("stripped",       false, 0)]
        public async Task WithoutNTS_TheTricksThatNeedNoneWorkAsWell(String Name, Boolean Measured, Int32 Hours)
        {

            await using var server  = new EvilTimeServer(Trick(Name));
            await using var client  = ClientOf(server);

            var time                = await client.QueryTime(TimeSpan.FromSeconds(Measured ? 30 : 3));

            Assert.That(time.Success,                 Is.EqualTo(Measured), $"{time.ErrorMessage}\n{Seen(server)}");
            Assert.That(server.TimeRequestsAnswered,  Is.EqualTo(server.Trick.NeedsNts ? 0 : 1), Seen(server));

            if (Measured)
                Assert.That(time.Response!.ClockOffset!.Value, Is.EqualTo(TimeSpan.FromHours(Hours)).Within(TimeSpan.FromSeconds(5)));

        }

        #endregion


        #region TheCommandLine_...

        /// <summary>
        /// What the tool has written so far, while it goes on writing.
        /// </summary>
        private sealed class SharedWriter : StringWriter
        {

            private readonly Lock writeLock = new ();

            public override void WriteLine()
            {
                lock (writeLock)
                    base.WriteLine();
            }

            public override void WriteLine(String? Value)
            {
                lock (writeLock)
                    base.WriteLine(Value);
            }

            public override String ToString()
            {
                lock (writeLock)
                    return base.ToString();
            }

        }


        /// <summary>
        /// The tool lists every trick, and what a client has to make of it.
        /// </summary>
        [Test]
        public async Task TheCommandLine_ListsTheTricks()
        {

            var output = new StringWriter();

            Assert.That(await EvilTimeServerCLI.Program.Run([ "--list" ], output, output, CancellationToken.None), Is.Zero);

            foreach (var trick in EvilTricks.All)
                Assert.That(output.ToString(), Does.Contain(trick.Name).And.Contain(trick.Description).And.Contain(trick.Reference));

        }


        /// <summary>
        /// And turns down what makes no sense, instead of starting something else than was asked for.
        /// </summary>
        [TestCase("--trick")]
        [TestCase("--trick", "no-such-trick")]
        [TestCase("--trick", "lie", "--ntp-port", "seventy")]
        [TestCase("--trick", "lie", "--address",  "nowhere")]
        [TestCase("--ntp-port", "0")]
        [TestCase("--unknown", "1")]
        public async Task TheCommandLine_TurnsDownWhatMakesNoSense(params String[] Arguments)
        {

            var errors = new StringWriter();

            Assert.That(await EvilTimeServerCLI.Program.Run(Arguments, TextWriter.Null, errors, CancellationToken.None), Is.EqualTo(2));
            Assert.That(errors.ToString(), Does.Contain("Usage:"));

        }


        /// <summary>
        /// Started from the command line it names its ports and writes the authority to trust, and a
        /// client that is given these measures the lie.
        /// </summary>
        [Test]
        public async Task TheCommandLine_StartsAServer()
        {

            var trustAnchor  = Path.Combine(Path.GetTempPath(), $"evil-time-server-{Guid.NewGuid():N}.pem");
            var output       = new SharedWriter();

            using var cts    = new CancellationTokenSource();
            var server       = EvilTimeServerCLI.Program.Run([ "--trick", "lie", "--ntske-port", "0", "--ntp-port", "0", "--trust-anchor", trustAnchor ],
                                                             output, output, cts.Token);

            try
            {

                Assert.That(() => output.ToString(), Does.Contain("Trust anchor").After(20000, 50));

                UInt16 Port(String what)
                    => UInt16.Parse(System.Text.RegularExpressions.Regex.Match(output.ToString(), $@"{what}\s+127\.0\.0\.1:(\d+)").Groups[1].Value);

                await using var client  = new NTSClient(DomainName.Localhost,
                                                        NTSKE_Port:           IPPort.Parse(Port("NTS-KE")),
                                                        NTP_Port:             IPPort.Parse(Port("NTP")),
                                                        IPVersionPreference:  IPVersionPreference.IPv4Only,
                                                        Timeout:              TimeSpan.FromSeconds(30),
                                                        RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

                var (offset, refusal)   = await Measure(client);

                Assert.That(offset, Is.EqualTo(EvilTricks.Lie).Within(TimeSpan.FromSeconds(5)), $"{refusal}\n{output}");
                Assert.That(File.ReadAllText(trustAnchor), Does.StartWith("-----BEGIN CERTIFICATE-----"));

            }
            finally
            {
                await cts.CancelAsync();
                Assert.That(await server, Is.Zero);
                File.Delete(trustAnchor);
            }

            Assert.That(output.ToString(), Does.Contain("1 key exchange(s), 1 time request(s) answered"));

        }

        [Test]
        public async Task RoughtimeCommandLine_ListsTricks_StartsLiar_AndFeedsMalfeasanceProof()
        {

            // 1. --list-roughtime must enumerate every Roughtime trick.
            var listOut = new StringWriter();
            Assert.That(await EvilTimeServerCLI.Program.Run([ "--list-roughtime" ], listOut, listOut, CancellationToken.None), Is.Zero);
            foreach (var trick in EvilRoughtimeTricks.All)
                Assert.That(listOut.ToString(), Does.Contain(trick.Name));

            // 2. Start standalone evil Roughtime liar (Ed448, +1h) and write server JSON.
            var serverJsonPath = Path.Combine(Path.GetTempPath(), $"evil-rt-{Guid.NewGuid():N}.json");
            var output         = new SharedWriter();
            using var cts      = new CancellationTokenSource();

            var runTask = EvilTimeServerCLI.Program.Run(
                              [ "--roughtime-trick",       "lie-ahead-1h",
                                "--roughtime-port",        "0",
                                "--roughtime-suite",       "ed448",
                                "--roughtime-server-json", serverJsonPath ],
                              output, output, cts.Token
                          );

            try
            {
                Assert.That(() => output.ToString(), Does.Contain("Server JSON").After(20000, 50));
                Assert.That(File.Exists(serverJsonPath), Is.True);

                Assert.That(RoughtimeServerEndpoint.TryParseServerList(await File.ReadAllTextAsync(serverJsonPath), out var evilEndpoints, out var parseErr),
                            Is.True, parseErr);

                // Chain [honest1 -> evil liar -> honest2] and confirm malfeasance proof verifies!
                await using var honest1 = new EvilRoughtimeServer(EvilRoughtimeTricks.Find("honest")!);
                await using var honest2 = new EvilRoughtimeServer(EvilRoughtimeTricks.Find("honest")!);

                var chainEndpoints = new[]
                {
                    new RoughtimeServerEndpoint("h1", RoughtimeSuites.Ed25519, honest1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", honest1.UdpPort!.Value) ]),
                    evilEndpoints![0],
                    new RoughtimeServerEndpoint("h2", RoughtimeSuites.Ed25519, honest2.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", honest2.UdpPort!.Value) ])
                };

                var chain = await new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5))
                                      .QueryChainAsync(chainEndpoints, RepeatTwice: false, MinimumResponses: 3);

                Assert.That(chain.Success, Is.False);
                Assert.That(chain.MalfeasanceDetected, Is.True);
                Assert.That(chain.MalfeasanceReport, Is.Not.Null);
                Assert.That(chain.MalfeasanceReport!.Verify(out var summary), Is.True, summary);
            }
            finally
            {
                await cts.CancelAsync();
                Assert.That(await runTask, Is.Zero);
                try { File.Delete(serverJsonPath); } catch { }
            }

            Assert.That(output.ToString(), Does.Contain("Roughtime request(s) answered"));

        }

        [Test]
        public async Task NornRoughtimeClient_MatchesVerdictOfEveryEvilRoughtimeTrick()
        {

            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5));

            foreach (var trick in EvilRoughtimeTricks.All)
            {
                var versionId = trick.Fault == RoughtimeFault.NonZeroAlignmentPadByte
                                    ? RawRoughtimeConstants.VerEd448
                                    : RawRoughtimeConstants.VerV1_Ed25519;
                var suite     = versionId == RawRoughtimeConstants.VerEd448
                                    ? RoughtimeSuites.Ed448
                                    : RoughtimeSuites.Ed25519;

                await using var srv = new EvilRoughtimeServer(trick, VersionId: versionId);

                var endpoint = new RoughtimeServerEndpoint(
                                   trick.Name,
                                   suite,
                                   srv.PublicKey,
                                   [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", srv.UdpPort!.Value) ]
                               );

                var res = await client.QuerySingleAsync(endpoint);

                if (trick.Verdict == EvilVerdict.MustRefuse)
                    Assert.That(res.Success, Is.False, $"Norn MUST refuse Roughtime trick '{trick.Name}' ({trick.Reference}).");
                else
                    Assert.That(res.Success, Is.True, $"Norn should accept cryptographically valid Roughtime trick '{trick.Name}': {res.ErrorMessage}");
            }

        }

        #endregion

    }

}
