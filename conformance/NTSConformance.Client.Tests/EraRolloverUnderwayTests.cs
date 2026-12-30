using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// The moment of the rollover itself, 2036-02-07T06:28:16Z, for a client whose clock is right:
    /// RFC 5905 § 6. The seconds of a timestamp begin again at zero, and whatever compares two of
    /// them as numbers has the order of things upside down.
    /// </summary>
    /// <remarks>
    /// <see cref="EraRolloverWithAWrongClockTests"/> is about which era a timestamp is of. This is
    /// about the exchange that is under way when the era ends: a few that fail in 136 years, all of
    /// them within the same seconds, on every device in the world.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class EraRolloverUnderwayTests
    {

        /// <summary>
        /// A clock that runs, and can be moved.
        /// </summary>
        private sealed class MovableClock : TimeProvider
        {
            private Int64 ticks;
            public void Set(DateTime Now)
                => Interlocked.Exchange(ref ticks, (Now - DateTime.UtcNow).Ticks);
            public override DateTimeOffset GetUtcNow()
                => base.GetUtcNow() + TimeSpan.FromTicks(Interlocked.Read(ref ticks));
        }


        #region ARequestAnsweredInTheNextEra_IsMeasured()

        /// <summary>
        /// Received five milliseconds before the rollover and answered five after it: the transmit
        /// timestamp is the smaller number by nearly 2^64, and the later time.
        /// </summary>
        [Test]
        public async Task ARequestAnsweredInTheNextEra_IsMeasured()
        {

            await using var harness = new NTPv4ClientHarness();

            var received     = RawNtpTimestamp.EraRollover - TimeSpan.FromMilliseconds(5);
            var transmitted  = RawNtpTimestamp.EraRollover + TimeSpan.FromMilliseconds(5);

            harness.Clock.Advance(received - harness.Now);

            harness.Script   = datagram => {

                var request  = NTPv4ClientHarness.Read(datagram);
                var response = new RawNtpPacket {
                                   LeapIndicator        = RawNtpLeapIndicator.NoWarning,
                                   Version              = 4,
                                   Mode                 = RawNtpMode.Server,
                                   Stratum              = 2,
                                   Precision            = -20,
                                   RootDelay            = RawNtpTimestamp.SecondsToShort(0.001),
                                   RootDispersion       = RawNtpTimestamp.SecondsToShort(0.001),
                                   ReferenceIdentifier  = [ 127, 0, 0, 1 ],
                                   ReferenceTimestamp   = RawNtpTimestamp.FromDateTime(received - TimeSpan.FromSeconds(16)),
                                   OriginTimestamp      = request.TransmitTimestamp,
                                   ReceiveTimestamp     = RawNtpTimestamp.FromDateTime(received),
                                   TransmitTimestamp    = RawNtpTimestamp.FromDateTime(transmitted, era: 1)
                               };

                Assert.That(response.ReceiveTimestamp, Is.GreaterThan(response.TransmitTimestamp), "this is what the test is about");

                response.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(request.UniqueIdentifier!));
                RawNtsExtensionFields.AppendAuthenticator(response, harness.S2CKey, [ RawNtsExtensionFields.NtsCookie(new Byte[64]) ]);

                return NTPv4ClientHarness.Send(RawNtpWriter.Write(response));

            };

            var time = await harness.Query();

            Assert.That(harness.Server.ScriptErrors,        Is.Empty);
            Assert.That(time.Success,                       Is.True, time.ErrorMessage);

            // The client's clock stands still at the receive time: half of the ten milliseconds.
            Assert.That(time.Response!.ClockOffset!.Value,  Is.EqualTo(TimeSpan.FromMilliseconds(5)).Within(TimeSpan.FromMicroseconds(1)));

        }

        #endregion

        #region AnAssociation_GoesOnAcrossTheRollover(Version, Interleaved)

        /// <summary>
        /// One association, its key exchange in era 0 and its queries before, during and after the
        /// rollover, by two clocks that are right. Every one of them measures next to nothing.
        /// </summary>
        [TestCase(4, false)]
        [TestCase(4, true)]
        [TestCase(5, false)]
        [TestCase(5, true)]
        public async Task AnAssociation_GoesOnAcrossTheRollover(Int32 Version, Boolean Interleaved)
        {

            var clock = new MovableClock();

            // The certificate is of the machine's own time, and accepted by the fixture's client.
            clock.Set(RawNtpTimestamp.EraRollover - TimeSpan.FromMinutes(5));

            await using var server  = await NornServerFixture.StartAsync(timeProvider: clock, ntpv5: NTPv5Support.Draft);

            await using var client  = server.CreateClient(TimeSpan.FromSeconds(30),
                                                          clock,
                                                          interleavedMode:   Interleaved && Version == 4,
                                                          ntpv5:             Version == 5 ? NTPv5Support.Draft : NTPv5Support.Disabled,
                                                          ntpv5Interleaved:  Interleaved && Version == 5 ? new NTPv5InterleavedAssociation() : null);

            var keyExchange         = await client.GetNTSKERecords();
            Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage);

            // As much time before the rollover as the first of them may take on a busy machine.
            clock.Set(RawNtpTimestamp.EraRollover - TimeSpan.FromSeconds(1));

            var before = 0;
            var after  = 0;

            while (after < 10)
            {

                var asked            = clock.GetUtcNow().UtcDateTime;
                TimeSpan? offset;
                TimeSpan? delay;
                String?   error;

                if (Version == 5)
                {
                    var time  = await client.QueryNTPv5(NTSKEResponse: keyExchange.Response);
                    offset    = time.IsUsable ? time.Measurement?.Offset : null;
                    delay     = time.Measurement?.Delay;
                    error     = $"{time.ErrorMessage} {time.Unusable}";
                }
                else
                {
                    var time  = await client.QueryTime(NTSKEResponse: keyExchange.Response);
                    offset    = time.Success ? time.InterleavedMeasurement?.ClockOffset ?? time.Response?.ClockOffset : null;
                    delay     = time.InterleavedMeasurement?.RoundtripDelay ?? time.Response?.RoundTripDelay;
                    error     = time.ErrorMessage;
                }

                var when = $"asked {(asked - RawNtpTimestamp.EraRollover).TotalMilliseconds:+0.0;-0.0} ms from the rollover: {error}";

                Assert.That(offset,                   Is.Not.Null, when);
                Assert.That(offset!.Value.Duration(), Is.LessThan(TimeSpan.FromMilliseconds(50) + (delay ?? TimeSpan.Zero).Duration()), when);

                if (asked < RawNtpTimestamp.EraRollover)
                    before++;
                else
                    after++;

                await Task.Delay(20);

            }

            Assert.That(before, Is.GreaterThan(0), "none of them was before the rollover");

        }

        #endregion

    }

}
