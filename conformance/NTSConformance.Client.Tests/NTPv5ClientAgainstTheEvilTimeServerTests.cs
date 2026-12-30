using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Evil;

using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using static NTSConformance.Client.Tests.ClientAgainstTheEvilTimeServerTests;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// Norn's NTPv5 client against the <see cref="EvilTimeServer"/>: every trick there is in NTPv5,
    /// after a key exchange that agreed to it.
    /// </summary>
    /// <remarks>
    /// The counterpart of <see cref="ClientAgainstTheEvilTimeServerTests"/>, which asks the same of the
    /// NTPv4 client: the two share the key exchange and not the reading of an answer.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    [Parallelizable(ParallelScope.Children)]
    public class NTPv5ClientAgainstTheEvilTimeServerTests
    {

        #region Helpers

        /// <summary>
        /// A key exchange and one time request: the offset a clock would be set by, or why there is
        /// none.
        /// </summary>
        private static async Task<(TimeSpan? Offset, String? Refusal)> Measure(NTSClient Client, TimeSpan? Timeout = null)
        {

            var keyExchange = await Client.GetNTSKERecords();

            if (!keyExchange.Success)
                return (null, $"NTS-KE: {keyExchange.ErrorMessage}");

            // The Correction is asked for as two of the tricks are played with it, and the others
            // have to be seen through with it as well.
            var time = await Client.QueryNTPv5(Timeout,
                                               keyExchange.Response,
                                               RequestCorrection: true);

            return time.IsUsable
                       ? (time.Measurement!.BestOffset, null)
                       : (null, $"NTP: {time.ErrorMessage} {time.Unusable}");

        }

        #endregion


        #region EveryTrick_IsSeenThrough(Name, Reason)

        /// <summary>
        /// The tricks, each with a word of the reason Norn refuses it for.
        /// </summary>
        public static IEnumerable<TestCaseData> Tricks
        {
            get
            {

                var reasons = new Dictionary<String, String> {
                                  { "negative-delay",           nameof(NTPv5Unusable.HoldTime)           },
                                  { "sent-before-received",     nameof(NTPv5Unusable.HoldTime)           },
                                  { "zero-transmit",            nameof(NTPv5Unusable.MissingTimestamps)  },
                                  { "unsynchronized",           "not requested"                          },
                                  { "stratum-16",               nameof(NTPv5Unusable.Stratum)            },
                                  { "stratum-0",                nameof(NTPv5Unusable.Stratum)            },
                                  { "far-from-the-root",        nameof(NTPv5Unusable.RootDelay)          },
                                  { "infinite-dispersion",      nameof(NTPv5Unusable.RootDispersion)     },
                                  { "unknown-timescale",        nameof(NTPv5Unusable.Timescale)          },
                                  { "beyond-the-certificate",   nameof(NTPv5Unusable.Certificate)        },
                                  { "next-era",                 nameof(NTPv5Unusable.Certificate)        },
                                  { "last-era",                 nameof(NTPv5Unusable.Era)                },
                                  { "wrong-origin",             "client cookie"                          },
                                  { "wrong-mode",               "Mode 5"                                 },
                                  { "unknown-flag",             "Unknown flags"                          },
                                  { "unrequested-interleaved",  "not requested"                          },
                                  { "nak-with-time",            "could not authenticate"                 },
                                  { "another-draft",            "another draft"                          },
                                  { "stripped",                 "Authenticator"                          },
                                  { "identifier-only",          "Authenticator"                          },
                                  { "altered",                  "Authentication failed"                  },
                                  { "wrong-key",                "Authentication failed"                  },
                                  { "another-identifier",       "Unique Identifier"                      },
                                  { "answered-in-ntpv4",        "version"                                },
                                  { "foreign-certificate",      "certificate"                            },
                                  { "expired-certificate",      "certificate"                            },
                                  { "another-name",             "certificate"                            },
                                  { "no-alpn",                  "ntske/1"                                },
                                  { "unoffered-protocol",       "protocol"                               },
                                  { "unoffered-aead",           "AEAD"                                   },
                                  { "unknown-critical-record",  "unknown critical record"                },
                                  { "error-record",             "Error record"                           },
                                  { "endless-key-exchange",     "maximum size"                           }
                              };

                foreach (var trick in EvilTricks.Of(5))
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
            await using var client  = ClientOf(server, NTPv5Support.Draft);

            var (offset, refusal)   = await Measure(client,
                                                    server.Trick.Verdict is EvilVerdict.Believe or EvilVerdict.CannotTell
                                                        ? null
                                                        : TimeSpan.FromSeconds(5));

            TestContext.Out.WriteLine($"{Name}: {(offset is not null ? $"offset {offset}" : refusal)}");

            Assert.That(EvilJudge.Complaint(server.Trick, offset), Is.Null, $"{server.Trick.Description}\n{refusal}\n{Seen(server)}");

            // A server that was asked in NTPv4 has shown nothing here.
            Assert.That(server.Observations, Has.None.Contains("in NTPv4"), Seen(server));

            if (server.Trick.Verdict is EvilVerdict.MustRefuse or EvilVerdict.ShouldRefuse)
                Assert.That(Reason,  Is.Not.Null,                      $"The test knows no reason to refuse '{Name}' for.");

            // The two of the era as well, which another client may get the true time from: Norn goes
            // by the era it is told, and says what is wrong with it.
            if (Reason is not null)
                Assert.That(refusal, Does.Contain(Reason).IgnoreCase,  Seen(server));

        }

        #endregion

        #region AnAuthenticLie_IsMeasured()

        /// <summary>
        /// The control of all the others: the lie arrives, in NTPv5 as in NTPv4.
        /// </summary>
        [Test]
        public async Task AnAuthenticLie_IsMeasured()
        {

            await using var server  = new EvilTimeServer(Trick("lie"));
            await using var client  = ClientOf(server, NTPv5Support.Draft);

            var (offset, refusal)   = await Measure(client);

            Assert.That(offset, Is.EqualTo(EvilTricks.Lie).Within(TimeSpan.FromSeconds(5)), $"{refusal}\n{Seen(server)}");

        }

        #endregion

        #region AFalseCorrection_LeavesTheMeasurementAsItWas(Name)

        /// <summary>
        /// § 8: a corrected delay or a correction below zero "MUST NOT be accepted". The time is none
        /// the worse for it, and is taken: otherwise anybody on the way could stop it with a Correction.
        /// </summary>
        [TestCase("false-correction")]
        [TestCase("balanced-correction")]
        public async Task AFalseCorrection_LeavesTheMeasurementAsItWas(String Name)
        {

            await using var server  = new EvilTimeServer(Trick(Name));
            await using var client  = ClientOf(server, NTPv5Support.Draft);

            var keyExchange         = await client.GetNTSKERecords();
            var time                = await client.QueryNTPv5(NTSKEResponse: keyExchange.Response, RequestCorrection: true);

            Assert.That(time.IsUsable, Is.True, $"{keyExchange.ErrorMessage} {time.ErrorMessage} {time.Unusable}\n{Seen(server)}");

            Assert.Multiple(() => {
                Assert.That(time.Measurement!.Correction,             Is.Not.Null, "the Correction did not arrive, so that nothing was refused");
                Assert.That(time.Measurement .CorrectedOffset,        Is.Null);
                Assert.That(time.Measurement .BestOffset.Duration(),  Is.LessThan(TimeSpan.FromMilliseconds(50) + time.Measurement.Delay / 2));
            });

        }

        #endregion

        #region ACookie_IsNotSpentTwice(Name)

        /// <summary>
        /// RFC 8915 § 5.7, which the NTPv5 client has to keep by itself.
        /// </summary>
        [TestCase("no-new-cookies")]
        [TestCase("planted-cookie")]
        [TestCase("stripped")]
        public async Task ACookie_IsNotSpentTwice(String Name)
        {

            await using var server  = new EvilTimeServer(Trick(Name));
            await using var client  = ClientOf(server, NTPv5Support.Draft);

            var keyExchange         = await client.GetNTSKERecords();

            Assert.That(keyExchange.Success, Is.True, $"{keyExchange.ErrorMessage}\n{Seen(server)}");

            // More than the eight cookies of a key exchange.
            for (var i = 0; i < 12; i++)
                await client.QueryNTPv5(TimeSpan.FromMilliseconds(500), client.LastNTSKEResponse);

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
            await using var client  = ClientOf(server, NTPv5Support.Draft);

            var keyExchange         = await client.GetNTSKERecords();

            for (var i = 0; i < 3; i++)
            {

                var time = await client.QueryNTPv5(NTSKEResponse: keyExchange.Response);

                Assert.That(time.IsUsable, Is.True, $"{keyExchange.ErrorMessage} {time.ErrorMessage}\n{Seen(server)}");

            }

            Assert.That(client.AvailableCookieCount, Is.LessThanOrEqualTo(client.CookiePoolPolicy.MaxCookiePoolSize));

        }

        #endregion

        #region AVersionTheTrickIsNotIn_IsNotAnswered()

        /// <summary>
        /// A trick of NTPv5 alone is agreed to by no key exchange for NTPv4, and one of NTPv4 alone
        /// brings a client that offers both to NTPv4: nobody takes the one for the other.
        /// </summary>
        [Test]
        public async Task AVersionTheTrickIsNotIn_IsNotAnswered()
        {

            await using var onlyV5   = new EvilTimeServer(Trick("unknown-flag"));
            await using var v4Client = ClientOf(onlyV5);

            Assert.That((await v4Client.GetNTSKERecords()).Success,                              Is.False,  Seen(onlyV5));
            Assert.That((await v4Client.QueryTime(TimeSpan.FromMilliseconds(500))).Success,      Is.False,  Seen(onlyV5));
            Assert.That(onlyV5.TimeRequestsAnswered,                                             Is.Zero,   Seen(onlyV5));

            await using var onlyV4   = new EvilTimeServer(Trick("set-tomorrow"));
            await using var both     = ClientOf(onlyV4, NTPv5Support.Draft);

            var keyExchange          = await both.GetNTSKERecords();

            Assert.That(keyExchange.Success,                                                     Is.True,   keyExchange.ErrorMessage);
            Assert.That(keyExchange.Response!.NextProtocols,                                     Is.EqualTo(new UInt16[] { 0 }));

        }

        #endregion

        #region WithoutNTS_TheTricksThatNeedNoneWorkAsWell(Name)

        /// <summary>
        /// A plain NTPv5 request is answered too, by the tricks that are about NTP.
        /// </summary>
        [TestCase("honest",         true,  0)]
        [TestCase("lie",            true,  1)]
        [TestCase("wrong-origin",   false, 0)]
        [TestCase("stripped",       false, 0)]
        public async Task WithoutNTS_TheTricksThatNeedNoneWorkAsWell(String Name, Boolean Measured, Int32 Hours)
        {

            await using var server  = new EvilTimeServer(Trick(Name));
            await using var client  = ClientOf(server, NTPv5Support.Draft);

            var time                = await client.QueryNTPv5(TimeSpan.FromSeconds(Measured ? 30 : 3));

            Assert.That(time.IsUsable,                Is.EqualTo(Measured), $"{time.ErrorMessage}\n{Seen(server)}");
            Assert.That(server.TimeRequestsAnswered,  Is.EqualTo(server.Trick.NeedsNts ? 0 : 1), Seen(server));

            if (Measured)
                Assert.That(time.Measurement!.Offset, Is.EqualTo(TimeSpan.FromHours(Hours)).Within(TimeSpan.FromSeconds(5)));

        }

        #endregion

    }

}
