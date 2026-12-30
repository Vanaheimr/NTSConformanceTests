using System.Buffers.Binary;
using System.Diagnostics;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpOverSsh;
using NTSConformance.Core.RawNtpV5;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// What Norn's server must do with NTP over SSH, section 10 of the white paper "NTS Key
    /// Establishment over SSH"
    /// (since 2026-12-06 a white paper of its own, whose section n is section 10.n here:
    /// https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/NTP-over-SSH.md):
    /// the subsystem <c>ntp@open.charging.cloud</c>, and in its channel NTPv4 and NTPv5 messages,
    /// each behind a two-octet length.
    ///
    /// <para>
    /// Every message is written by the suite's own codecs (<see cref="RawNtpPacket"/>,
    /// <see cref="RawNtpV5Packet"/>) and framed by <see cref="RawNtpOverSsh"/>, which is written from
    /// the text of section 10.3 and can lie about a length as readily as tell the truth. The server
    /// is one of NTS alone on UDP, so that every answer in the channel is also the proof of section
    /// 10.4's rule that a plain request is answered there.
    /// </para>
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NtpOverSshServerTests
    {

        private static readonly ISshHostKey ClientKey = SshHostKey.GenerateEd25519();

        private static readonly TimeSpan    Silence   = TimeSpan.FromSeconds(1.5);

        private NornServerFixture? fixture;


        [OneTimeSetUp]
        public async Task StartServer()
            => fixture = await NornServerFixture.StartAsync(sshClientKey:  ClientKey,
                                                            ntpOverSsh:    true,
                                                            ntpv5:         NTPv5Support.Draft,
                                                            plainNtp:      false);

        [OneTimeTearDown]
        public async Task StopServer()
        {
            if (fixture is not null)
                await fixture.DisposeAsync();
        }


        #region (private) helpers

        private NornServerFixture Fixture
            => fixture ?? throw new InvalidOperationException("the server fixture did not start");

        /// <summary>
        /// A connection and the subsystem on it, closed together.
        /// </summary>
        private sealed record Opened(SSHClient Connection, RawNtpOverSshChannel Channel) : IAsyncDisposable
        {
            public async ValueTask DisposeAsync()
            {
                await Channel.DisposeAsync();
                await Connection.DisposeAsync();
            }
        }

        /// <summary>
        /// A connection of its own and the subsystem on it, which the server must not refuse.
        /// </summary>
        private async Task<Opened> OpenAsync()
        {

            var connection = await Fixture.ConnectSshAsync(ClientKey);
            var channel    = await RawNtpOverSsh.OpenAsync(connection);

            if (channel is null)
            {
                await connection.DisposeAsync();
                Assert.Fail($"the subsystem {RawNtpOverSsh.SubsystemName} was refused, by a server started to offer it");
            }

            return new Opened(connection, channel!);

        }

        private static RawNtpPacket ParseV4(Byte[]? message, String what)
        {

            Assert.That(message, Is.Not.Null, $"{what}: no message came back in the channel");
            Assert.That(RawNtpReader.TryRead(message!, out var packet, out var error), Is.True,
                        $"{what}: the message does not parse as NTPv4: {error}{Environment.NewLine}{Bytes.Dump(message!)}");

            return packet!;

        }

        private static RawNtpV5Packet ParseV5(Byte[]? message, String what)
        {

            Assert.That(message, Is.Not.Null, $"{what}: no message came back in the channel");
            Assert.That(RawNtpV5Packet.TryRead(message!, out var packet, out var error), Is.True,
                        $"{what}: the message does not parse as NTPv5: {error}{Environment.NewLine}{Bytes.Dump(message!)}");

            return packet!;

        }

        /// <summary>
        /// A server's answer to the given request: mode 4, version 4, its origin the request's
        /// transmit timestamp, and a time.
        /// </summary>
        private static void AssertAnswers(RawNtpPacket response, RawNtpPacket request, String what)

            => Assert.Multiple(() => {
                   Assert.That(response.Mode,              Is.EqualTo(RawNtpMode.Server),            $"{what}: mode");
                   Assert.That(response.Version,           Is.EqualTo(4),                            $"{what}: version");
                   Assert.That(response.OriginTimestamp,   Is.EqualTo(request.TransmitTimestamp),    $"{what}: origin");
                   Assert.That(response.Stratum,           Is.InRange(1, 15),                        $"{what}: stratum ({response})");
                   Assert.That(response.TransmitTimestamp, Is.Not.Zero,                              $"{what}: transmit");
               });

        #endregion


        #region § 10.2 - the subsystem

        /// <summary>
        /// § 10.2: the name, as the white paper gives it, without a version.
        /// </summary>
        [Test]
        public async Task TheSubsystem_IsOffered_UnderItsName()
        {

            await using var connection = await Fixture.ConnectSshAsync(ClientKey);
            await using var channel    = await RawNtpOverSsh.OpenAsync(connection);

            Assert.That(channel, Is.Not.Null, $"the subsystem {RawNtpOverSsh.SubsystemName}");

        }


        /// <summary>
        /// § 10.2: a name with a version is not the subsystem, and is refused; nothing in the
        /// paper offers <c>ntp/1@…</c> or <c>ntp4@…</c>.
        /// </summary>
        [TestCase("ntp/1@open.charging.cloud")]
        [TestCase("ntp4@open.charging.cloud")]
        [TestCase("ntp")]
        public async Task AnotherName_IsRefused(String name)
        {

            await using var connection = await Fixture.ConnectSshAsync(ClientKey);
            await using var channel    = await RawNtpOverSsh.OpenAsync(connection, name);

            Assert.That(channel, Is.Null, $"the subsystem {name}");

        }

        #endregion

        #region § 10.3, § 10.4 - NTPv4 and NTPv5 in the channel

        /// <summary>
        /// § 10.3 and § 10.4: an NTPv4 request behind its length is answered with one message behind
        /// its length, the answer the server gives on UDP - and by a server that answers only NTS on
        /// UDP, since in the channel a plain request is answered.
        /// </summary>
        [Test]
        public async Task NTPv4_Request_IsAnswered()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var request  = RawNtpPacket.ClientRequest();

            await channel.SendAsync(RawNtpWriter.Write(request));

            var response = ParseV4(await channel.ReceiveAsync(), "the answer to an NTPv4 request");

            AssertAnswers(response, request, "the answer to an NTPv4 request");

        }


        /// <summary>
        /// The control of <see cref="NTPv4_Request_IsAnswered"/>: the same request on UDP is not
        /// answered, because the server answers only NTS there. So what the channel answers, it
        /// answers because it is the channel.
        /// </summary>
        [Test]
        public void NTPv4_PlainRequest_OnUdp_IsNotAnswered()
        {

            var response = RawNtpExchange.TryExchange(RawNtpPacket.ClientRequest(), "127.0.0.1", Fixture.NTPPort, timeout: Silence);

            Assert.That(response, Is.Null, "a plain request on UDP to a server of NTS alone");

        }


        /// <summary>
        /// § 10.4: NTPv5 as on UDP, the client cookie echoed and the draft named back.
        /// </summary>
        [Test]
        public async Task NTPv5_Request_IsAnswered()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var request  = RawNtpV5Packet.ClientRequest();

            await channel.SendAsync(request.Write());

            var response = ParseV5(await channel.ReceiveAsync(), "the answer to an NTPv5 request");

            Assert.Multiple(() => {
                Assert.That(response.Version,      Is.EqualTo(5),                        "version");
                Assert.That(response.Mode,         Is.EqualTo(4),                        "mode");
                Assert.That(response.ClientCookie, Is.EqualTo(request.ClientCookie),     "client cookie");
                Assert.That(response.Find(RawNtpV5Draft.DraftIdentification)?.Data,
                            Is.EqualTo(request.Find(RawNtpV5Draft.DraftIdentification)!.Data),
                            "draft identification");
            });

        }


        /// <summary>
        /// § 10.4: a request of a draft the server does not implement is not answered, as on UDP -
        /// and the channel stays, so the next request is.
        /// </summary>
        [Test]
        public async Task NTPv5_RequestOfAnotherDraft_IsPassedOver_AndTheChannelStays()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            await channel.SendAsync(RawNtpV5Packet.ClientRequest(DraftIdentification: "draft-ietf-ntp-ntpv5-99").Write());

            Assert.That(await channel.ReceiveAsync(Silence), Is.Null, "an answer to a request of another draft");

            var request  = RawNtpPacket.ClientRequest();
            await channel.SendAsync(RawNtpWriter.Write(request));

            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "the next request"), request, "the next request");

        }


        /// <summary>
        /// § 10.4: <c>v5, v4</c> asks in NTPv4 with the magic of draft-ietf-ntp-ntpv5-10 § 12, and a
        /// server that speaks NTPv5 echoes it - in the channel, where nobody on the way can take it
        /// out.
        /// </summary>
        [Test]
        public async Task NTPv4_OfferingNTPv5_IsAnsweredWithTheEcho()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var request = RawNtpPacket.ClientRequest();
            request.ReferenceTimestamp = RawNtpV5Draft.NegotiationMagic;

            await channel.SendAsync(RawNtpWriter.Write(request));

            var response = ParseV4(await channel.ReceiveAsync(), "the answer to the offer");

            AssertAnswers(response, request, "the answer to the offer");
            Assert.That(response.ReferenceTimestamp, Is.EqualTo(RawNtpV5Draft.NegotiationMagic), "the echo of the offer");

        }


        /// <summary>
        /// § 10.4: only client requests are answered. A message of mode 4, a server's, is passed
        /// over, and the channel stays.
        /// </summary>
        [TestCase(RawNtpMode.Server)]
        [TestCase(RawNtpMode.SymmetricActive)]
        [TestCase(RawNtpMode.Broadcast)]
        public async Task ANonRequest_IsPassedOver_AndTheChannelStays(Byte mode)
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var notARequest = RawNtpPacket.ClientRequest();
            notARequest.Mode = mode;

            await channel.SendAsync(RawNtpWriter.Write(notARequest));

            Assert.That(await channel.ReceiveAsync(Silence), Is.Null, $"an answer to a message of mode {mode}");

            var request = RawNtpPacket.ClientRequest();
            await channel.SendAsync(RawNtpWriter.Write(request));

            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "the next request"), request, "the next request");

        }


        /// <summary>
        /// § 10.5: the client keeps the channel for its polls, and every one of them is answered.
        /// </summary>
        [Test]
        public async Task ManyRequests_OnOneChannel_AreEachAnswered()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            for (var i = 0; i < 8; i++)
            {

                var request = RawNtpPacket.ClientRequest();

                await channel.SendAsync(RawNtpWriter.Write(request));

                AssertAnswers(ParseV4(await channel.ReceiveAsync(), $"request {i + 1}"), request, $"request {i + 1}");

            }

        }


        /// <summary>
        /// § 10.4: NTPv4 and NTPv5 in one channel, one after the other, each answered in its version.
        /// </summary>
        [Test]
        public async Task NTPv4AndNTPv5_InOneChannel_AreEachAnsweredInTheirVersion()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var v4 = RawNtpPacket.ClientRequest();
            await channel.SendAsync(RawNtpWriter.Write(v4));
            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "NTPv4"), v4, "NTPv4");

            var v5 = RawNtpV5Packet.ClientRequest();
            await channel.SendAsync(v5.Write());
            Assert.That(ParseV5(await channel.ReceiveAsync(), "NTPv5").ClientCookie, Is.EqualTo(v5.ClientCookie), "NTPv5");

            var v4again = RawNtpPacket.ClientRequest();
            await channel.SendAsync(RawNtpWriter.Write(v4again));
            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "NTPv4 again"), v4again, "NTPv4 again");

        }


        /// <summary>
        /// § 10.4: the server answers the messages of a channel one after another, in the order they
        /// arrived - also three that arrive in one write, which a client should not send but a server
        /// must read, as SSH packets do not delimit messages (§ 10.3).
        /// </summary>
        [Test]
        public async Task ThreeRequests_InOneWrite_AreAnsweredInTheirOrder()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var requests = Enumerable.Range(0, 3).Select(i => {
                               var request = RawNtpPacket.ClientRequest();
                               request.TransmitTimestamp += (UInt64) i;    // three origins, whatever the clock
                               return request;
                           }).ToArray();

            await channel.SendRawAsync([ .. requests.SelectMany(request => RawNtpOverSsh.Frame(RawNtpWriter.Write(request))) ]);

            for (var i = 0; i < requests.Length; i++)
                AssertAnswers(ParseV4(await channel.ReceiveAsync(), $"answer {i + 1}"), requests[i], $"answer {i + 1}, in the order of the requests");

        }


        /// <summary>
        /// § 10.3: a message may span many SSH packets - here one per octet, the length cut in half
        /// as well - and is read as one.
        /// </summary>
        [Test]
        public async Task ARequest_WrittenOctetByOctet_IsAnswered()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var request = RawNtpPacket.ClientRequest();

            foreach (var octet in RawNtpOverSsh.Frame(RawNtpWriter.Write(request)))
                await channel.SendRawAsync([ octet ]);

            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "a request written octet by octet"), request, "a request written octet by octet");

        }


        /// <summary>
        /// § 10.3: a server reads at least 1,280 octets. An NTPv5 request padded to exactly that,
        /// with the Padding field of the draft, is answered.
        /// </summary>
        [Test]
        public async Task ARequestOf1280Octets_IsRead()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var request = RawNtpV5Packet.ClientRequest();
            request.ExtensionFields.Add(RawNtpV5ExtensionField.Padding(RawNtpOverSsh.MinAccepted - request.Write().Length - 4));

            var octets  = request.Write();
            Assert.That(octets, Has.Length.EqualTo(RawNtpOverSsh.MinAccepted), "the request as built");

            await channel.SendAsync(octets);

            Assert.That(ParseV5(await channel.ReceiveAsync(), "a request of 1,280 octets").ClientCookie,
                        Is.EqualTo(request.ClientCookie),
                        "a request of 1,280 octets");

        }

        #endregion

        #region § 10.5 - the end of a channel

        /// <summary>
        /// § 10.5: a length below 48 is a protocol error. The server ends the channel with
        /// exit-status 1, and answers nothing.
        /// </summary>
        [TestCase((UInt16) 0)]
        [TestCase((UInt16) 1)]
        [TestCase((UInt16) 47)]
        public async Task ALengthBelow48_EndsTheChannel_WithExitStatus1(UInt16 length)
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            await channel.SendRawAsync(RawNtpOverSsh.FrameWithLength(length, new Byte[length]));

            var exitStatus = await channel.ExitStatusAsync();
            var ended      = await channel.EndedAsync();

            Assert.Multiple(() => {
                Assert.That(exitStatus,       Is.EqualTo(1U), $"the exit-status after a length of {length}");
                Assert.That(ended,            Is.True,        $"the end of the server's stream after a length of {length}");
                Assert.That(channel.Received, Is.Empty,       $"what the server sent after a length of {length}");
            });

        }


        /// <summary>
        /// § 10.5: a length above what the server reads is a protocol error, and the server does not
        /// wait for the 65,535 octets promised: it ends the channel at once.
        /// </summary>
        [Test]
        public async Task ALengthAboveWhatTheServerReads_EndsTheChannel_WithExitStatus1()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            await channel.SendRawAsync(RawNtpOverSsh.FrameWithLength(UInt16.MaxValue, RawNtpWriter.Write(RawNtpPacket.ClientRequest())));

            var exitStatus = await channel.ExitStatusAsync();

            Assert.Multiple(() => {
                Assert.That(exitStatus,       Is.EqualTo(1U), "the exit-status after a length of 65,535");
                Assert.That(channel.Received, Is.Empty,       "what the server sent");
            });

        }


        /// <summary>
        /// § 10.5: a message cut off by the end of the channel is a protocol error.
        /// </summary>
        [Test]
        public async Task AMessageCutOffByTheEndOfTheChannel_EndsItWithExitStatus1()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            await channel.SendRawAsync(RawNtpOverSsh.FrameWithLength(100, RawNtpWriter.Write(RawNtpPacket.ClientRequest())));
            await channel.SendEofAsync();

            var exitStatus = await channel.ExitStatusAsync();

            Assert.Multiple(() => {
                Assert.That(exitStatus,       Is.EqualTo(1U), "the exit-status after 48 of 100 octets and the EOF");
                Assert.That(channel.Received, Is.Empty,       "what the server sent");
            });

        }


        /// <summary>
        /// § 10.5: a client's EOF ends the channel with exit-status 0 - after the answer to what came
        /// before it.
        /// </summary>
        [Test]
        public async Task TheClientsEOF_EndsTheChannel_WithExitStatus0_AfterTheAnswer()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var request = RawNtpPacket.ClientRequest();

            await channel.SendAsync(RawNtpWriter.Write(request));
            await channel.SendEofAsync();

            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "the answer before the EOF"), request, "the answer before the EOF");

            var exitStatus = await channel.ExitStatusAsync();
            var ended      = await channel.EndedAsync();

            Assert.Multiple(() => {
                Assert.That(exitStatus,  Is.EqualTo(0U),                           "the exit-status after the client's EOF");
                Assert.That(ended,       Is.True,                                  "the end of the server's stream");
                Assert.That(channel.End, Is.EqualTo(RawNtpOverSshEnd.EndOfStream), "how it ended");
            });

        }


        /// <summary>
        /// § 10.5: a channel ends, the connection stays. After a protocol error ends one channel, a
        /// new one on the same connection is served.
        /// </summary>
        [Test]
        public async Task AfterAProtocolError_TheConnectionServesANewChannel()
        {

            await using var connection = await Fixture.ConnectSshAsync(ClientKey);

            await using (var broken = await RawNtpOverSsh.OpenAsync(connection))
            {
                Assert.That(broken, Is.Not.Null, "the first channel");
                await broken!.SendRawAsync(RawNtpOverSsh.FrameWithLength(0, []));
                Assert.That(await broken.ExitStatusAsync(), Is.EqualTo(1U), "the exit-status of the first channel");
            }

            await using var channel = await RawNtpOverSsh.OpenAsync(connection);
            Assert.That(channel, Is.Not.Null, "a second channel on the same connection");

            var request = RawNtpPacket.ClientRequest();
            await channel!.SendAsync(RawNtpWriter.Write(request));

            AssertAnswers(ParseV4(await channel.ReceiveAsync(), "the second channel"), request, "the second channel");

        }

        #endregion

        #region § 10.6 - timestamps

        /// <summary>
        /// § 10.6: T2 is read once the request has been read, T3 right before the response is written.
        /// On one machine and one clock both lie between this side's T1 and T4.
        /// </summary>
        [Test]
        public async Task T2AndT3_LieBetweenT1AndT4()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            // The resolution of the clock, both ways: a reading may lag the true time by one tick.
            var slack = TimeSpan.FromMilliseconds(2);

            for (var i = 0; i < 5; i++)
            {

                var request  = RawNtpPacket.ClientRequest();
                var t1       = RawNtpTimestamp.ToDateTime(request.TransmitTimestamp);

                await channel.SendAsync(RawNtpWriter.Write(request));

                var message  = await channel.ReceiveAsync();
                var t4       = DateTime.UtcNow;
                var response = ParseV4(message, $"exchange {i + 1}");

                var t2       = RawNtpTimestamp.ToDateTime(response.ReceiveTimestamp);
                var t3       = RawNtpTimestamp.ToDateTime(response.TransmitTimestamp);

                Assert.Multiple(() => {
                    Assert.That(t2, Is.GreaterThanOrEqualTo(t1 - slack), $"exchange {i + 1}: T2 {t2:O} before T1 {t1:O}");
                    Assert.That(t3, Is.GreaterThanOrEqualTo(t2),         $"exchange {i + 1}: T3 {t3:O} before T2 {t2:O}");
                    Assert.That(t4, Is.GreaterThanOrEqualTo(t3 - slack), $"exchange {i + 1}: T4 {t4:O} before T3 {t3:O}");
                });

            }

        }


        /// <summary>
        /// § 10.6: on loopback the round trip of an exchange in the channel is short, its delay
        /// (T4 - T1) - (T3 - T2) well under a millisecond: 0.17 to 0.25 ms on the machine this was
        /// written on, the first exchange about 19 ms for the JIT. A server that waited for an
        /// acknowledgement (Nagle against a delayed ACK), or read T2 late and so charged its own work
        /// to the network, would show it in every exchange. The shortest of twenty is what counts, as
        /// the clock filter of RFC 5905 § 10 has it; 4 ms leaves a busy runner room, and a T2 read
        /// 5 ms late does not pass.
        /// </summary>
        [Test]
        public async Task TheShortestDelay_OnLoopback_IsShort()
        {

            await using var opened  = await OpenAsync();
            var             channel = opened.Channel;

            var delays = new List<TimeSpan>();

            for (var i = 0; i < 20; i++)
            {

                var request = RawNtpPacket.ClientRequest();
                var watch   = Stopwatch.StartNew();

                await channel.SendAsync(RawNtpWriter.Write(request));
                var message = await channel.ReceiveAsync();

                watch.Stop();

                var response = ParseV4(message, $"exchange {i + 1}");
                var server   = RawNtpTimestamp.ToDateTime(response.TransmitTimestamp) - RawNtpTimestamp.ToDateTime(response.ReceiveTimestamp);

                delays.Add(watch.Elapsed - server);

            }

            Assert.That(delays.Min(), Is.LessThan(TimeSpan.FromMilliseconds(4)),
                        $"the shortest delay of twenty exchanges; all of them: {String.Join(", ", delays.Select(delay => $"{delay.TotalMilliseconds:F2} ms"))}");

        }

        #endregion

        #region § 10.8 - limits

        /// <summary>
        /// § 10.8: the server limits the NTP channels per connection - Norn to two. A third is ended
        /// at once, with exit-status 1; once one of the two is closed, a new one is served again.
        /// </summary>
        /// <remarks>
        /// The first two are served before the third is opened. Norn counts a channel once the
        /// handler of its subsystem runs, and Hermod runs the handler of every channel on a task of
        /// its own, so of channels opened one right after the other the later one can be counted
        /// first. Under load the second channel was once the one ended, and the third was served:
        /// two channels all the same, as section 10.8 asks, but not the third ended. A channel that
        /// has answered has been counted.
        /// </remarks>
        [Test]
        public async Task AThirdChannel_OnOneConnection_IsEndedAtOnce()
        {

            await using var connection = await Fixture.ConnectSshAsync(ClientKey);

            var first  = await RawNtpOverSsh.OpenAsync(connection);
            await using var second = await RawNtpOverSsh.OpenAsync(connection);

            Assert.That(first,  Is.Not.Null, "the first channel");
            Assert.That(second, Is.Not.Null, "the second channel");

            async Task BothAreServed(String when)
            {
                foreach (var (channel, name) in new[] { (first!, $"the first channel, {when}"), (second!, $"the second channel, {when}") })
                {
                    var request = RawNtpPacket.ClientRequest();
                    await channel.SendAsync(RawNtpWriter.Write(request));
                    AssertAnswers(ParseV4(await channel.ReceiveAsync(), name), request, name);
                }
            }

            await BothAreServed("before the third is opened");

            await using var third  = await RawNtpOverSsh.OpenAsync(connection);

            Assert.That(third,  Is.Not.Null, "the third channel: the subsystem itself is not refused");
            Assert.That(await third!.ExitStatusAsync(), Is.EqualTo(1U), "the exit-status of the third channel");

            await BothAreServed("after the third was ended");

            await first!.DisposeAsync();

            // The server learns of the close in its own time.
            RawNtpOverSshChannel? fourth = null;

            for (var attempt = 0; attempt < 20; attempt++)
            {

                fourth = await RawNtpOverSsh.OpenAsync(connection);

                if (fourth is not null && await fourth.ExitStatusAsync(TimeSpan.FromMilliseconds(200)) is null)
                    break;

                if (fourth is not null)
                    await fourth.DisposeAsync();

                fourth = null;
                await Task.Delay(100);

            }

            Assert.That(fourth, Is.Not.Null, "a channel opened after the first was closed");

            await using (fourth)
            {
                var request = RawNtpPacket.ClientRequest();
                await fourth!.SendAsync(RawNtpWriter.Write(request));
                AssertAnswers(ParseV4(await fourth.ReceiveAsync(), "the channel opened after the first was closed"), request, "the channel opened after the first was closed");
            }

        }


        /// <summary>
        /// § 10.8, with the channels counted in the order they were opened: the one ended is the
        /// third, also where the SSH server runs its handler before the second's. Norn's own SSH
        /// listener counts a channel as its subsystem is asked for, before the request is confirmed
        /// (NTPOverSSHHandlerFor); counted in the handler, which Hermod runs on a task of its own for
        /// every channel, the second channel had once been the one ended under load.
        /// </summary>
        /// <remarks>
        /// An SSH server of the test's own, serving the subsystem with Norn's handlers as a shared
        /// listener of a charging infrastructure node would, holds back the handler of the second
        /// channel until the third has been ended - the order load had made. A Norn server of its
        /// own as well, so that the handler held back holds up no other test.
        /// </remarks>
        [Test]
        public async Task AThirdChannel_IsTheOneEnded_WhenItsHandlerRunsBeforeTheSecondOnes()
        {

            await using var norn        = await NornServerFixture.StartAsync();

            var asked                   = 0;
            var secondMayRun            = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var listener    = await SharedListener.StartAsync((session, name, cancellationToken) => {

                                              if (name != RawNtpOverSsh.SubsystemName)
                                                  return ValueTask.FromResult<SshSubsystemHandler?>(null);

                                              var handler = norn.Server.NTPOverSSHHandlerFor(session, cancellationToken);

                                              return ValueTask.FromResult<SshSubsystemHandler?>(
                                                         Interlocked.Increment(ref asked) == 2
                                                             ? async (context, token) => {
                                                                   await secondMayRun.Task.WaitAsync(token);
                                                                   await handler(context, token);
                                                               }
                                                             : handler
                                                     );

                                          });

            await using var connection  = await listener.ConnectAsync();

            await using var first       = await RawNtpOverSsh.OpenAsync(connection);
            await using var second      = await RawNtpOverSsh.OpenAsync(connection);
            await using var third       = await RawNtpOverSsh.OpenAsync(connection);

            Assert.That(first,  Is.Not.Null, "the first channel");
            Assert.That(second, Is.Not.Null, "the second channel, its handler held back");
            Assert.That(third,  Is.Not.Null, "the third channel: the subsystem itself is not refused");

            Assert.That(await third!.ExitStatusAsync(), Is.EqualTo(1U), "the exit-status of the third channel, its handler run before the second's");

            secondMayRun.SetResult();

            foreach (var (channel, name) in new[] { (first!, "the first channel"), (second!, "the second channel") })
            {
                var request = RawNtpPacket.ClientRequest();
                await channel.SendAsync(RawNtpWriter.Write(request));
                AssertAnswers(ParseV4(await channel.ReceiveAsync(), name), request, name);
            }

        }


        /// <summary>
        /// § 10.8, the channels of each connection counted on their own, also where the handlers of
        /// one Norn server serve two SSH listeners: its own, and the shared one of a charging
        /// infrastructure node that offers NTP next to OCPP. Hermod numbers the connections of each
        /// SSH server from one, so the first connection to either is number 1. Counted by that
        /// number alone, the two channels of the one used up the places of the other, and its first
        /// channel was ended.
        /// </summary>
        [Test]
        public async Task TheChannelsOfTwoListeners_AreCountedApart()
        {

            await using var norn      = await NornServerFixture.StartAsync(sshClientKey:  ClientKey,
                                                                           ntpOverSsh:    true);

            await using var shared    = await SharedListener.StartAsync((session, name, cancellationToken) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                                            name == RawNtpOverSsh.SubsystemName
                                                                                ? norn.Server.NTPOverSSHHandlerFor(session, cancellationToken)
                                                                                : null
                                                                        ));

            await using var atNorn    = await norn.ConnectSshAsync(ClientKey);
            await using var atShared  = await shared.ConnectAsync();

            await using var first     = await RawNtpOverSsh.OpenAsync(atNorn);
            await using var second    = await RawNtpOverSsh.OpenAsync(atNorn);
            await using var third     = await RawNtpOverSsh.OpenAsync(atShared);

            foreach (var (channel, name) in new[] { (first,  "the first channel at Norn's own listener"),
                                                    (second, "the second channel at Norn's own listener"),
                                                    (third,  "the first channel at the shared listener") })
            {

                Assert.That(channel, Is.Not.Null, name);

                var request = RawNtpPacket.ClientRequest();

                try
                {
                    await channel!.SendAsync(RawNtpWriter.Write(request));
                }
                catch (SshChannelClosedException)
                {
                    Assert.Fail($"{name}: ended by the server before its first request, exit-status {(await channel!.ExitStatusAsync(TimeSpan.Zero))?.ToString() ?? "none"}");
                }

                var answer  = await channel.ReceiveAsync();

                Assert.That(answer, Is.Not.Null, $"{name}: no answer, exit-status {(await channel.ExitStatusAsync(TimeSpan.Zero))?.ToString() ?? "none"}");
                AssertAnswers(ParseV4(answer, name), request, name);

            }

        }


        /// <summary>
        /// An SSH server of the test's own that serves subsystems as the given factory says, as the
        /// shared listener of a charging infrastructure node serves NTP next to OCPP.
        /// </summary>
        private sealed class SharedListener(SshServer Server, IPPort Port, ISshHostKey HostKey) : IAsyncDisposable
        {

            public static async Task<SharedListener> StartAsync(SshSubsystemFactory Subsystems)
            {

                var hostKey = SshHostKey.GenerateEd25519();

                for (var attempt = 1; ; attempt++)
                {

                    IPPort port;

                    using (var reservation = FreePort.ReserveTcp())
                        port = reservation.Port;

                    var server = new SshServer(
                                     new SshServerOptions {
                                         HostKeys       = [ hostKey ],
                                         Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(ClientKey.PublicKeyBlob),
                                         Subsystems     = Subsystems
                                     }
                                 );

                    try
                    {
                        await server.StartAsync(new IPSocket(IPv4Address.Localhost, port));
                        return new SharedListener(server, port, hostKey);
                    }
                    catch (System.Net.Sockets.SocketException e) when (e.SocketErrorCode == System.Net.Sockets.SocketError.AddressAlreadyInUse && attempt < 5)
                    {
                        await server.DisposeAsync();
                        await Task.Delay(TimeSpan.FromMilliseconds(50 * attempt));
                    }

                }

            }

            public ValueTask<SSHClient> ConnectAsync()

                => SSHClient.Connect("127.0.0.1",
                                     Port,
                                     new SSHClientOptions {
                                         Username       = User_Id.Parse("ntp"),
                                         Credentials    = [ ClientKey ],
                                         VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(HostKey.PublicKeyBlob)
                                     });

            public ValueTask DisposeAsync()
                => Server.DisposeAsync();

        }

        #endregion

    }


    /// <summary>
    /// The subsystem where the server does not offer it: refused, so the client gives up (§ 10.2).
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NtpOverSshNotOfferedTests
    {

        private static readonly ISshHostKey ClientKey = SshHostKey.GenerateEd25519();

        [Test]
        public async Task WithoutNTPOverSSH_TheSubsystemIsRefused_AndNTSKEStillServed()
        {

            await using var fixture    = await NornServerFixture.StartAsync(sshClientKey: ClientKey);
            await using var connection = await fixture.ConnectSshAsync(ClientKey);

            await using var channel    = await RawNtpOverSsh.OpenAsync(connection);

            Assert.That(channel, Is.Null, $"the subsystem {RawNtpOverSsh.SubsystemName} on a server that does not offer it");

            var ntske = await Core.RawNtsKe.RawNtsKeOverSsh.ExchangeAsync(connection,
                                                                        Core.RawNtsKe.RawNtsKeCodec.Encode([
                                                                            Core.RawNtsKe.RawNtsKeRecord.NextProtocolNegotiation(Core.RawNtsKe.RawNtsKeNextProtocols.Ntpv4),
                                                                            Core.RawNtsKe.RawNtsKeRecord.AeadAlgorithmNegotiation(15),
                                                                            Core.RawNtsKe.RawNtsKeRecord.SshKeyBinding(Bytes.FromHex("00020000")),
                                                                            Core.RawNtsKe.RawNtsKeRecord.EndOfMessage()
                                                                        ]));

            Assert.That(ntske.RecordsOfType(Core.RawNtsKe.RawNtsKeRecordTypes.NewCookieForNtpv4), Is.Not.Empty,
                        $"NTS-KE over SSH on the same connection{Environment.NewLine}{ntske}");

        }

    }


    /// <summary>
    /// § 10.4: rate limits apply in the channel as on UDP, with the RATE kiss where the server sends
    /// one, and the channel stays.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NtpOverSshRateLimitTests
    {

        private static readonly ISshHostKey ClientKey = SshHostKey.GenerateEd25519();

        [Test]
        public async Task ARequestOverTheLimit_IsAnsweredWithTheRATEKiss_AndTheChannelStays()
        {

            await using var fixture    = await NornServerFixture.StartAsync(sshClientKey:  ClientKey,
                                                                            ntpOverSsh:    true,
                                                                            rateLimiter:   new NTPRateLimiter(MinimumInterval:  TimeSpan.FromSeconds(100),
                                                                                                              Burst:            1,
                                                                                                              KissInterval:     TimeSpan.FromMilliseconds(1),
                                                                                                              Leak:             0));

            await using var connection = await fixture.ConnectSshAsync(ClientKey);
            await using var channel    = await RawNtpOverSsh.OpenAsync(connection);

            Assert.That(channel, Is.Not.Null, "the subsystem");

            var first = RawNtpPacket.ClientRequest();
            await channel!.SendAsync(RawNtpWriter.Write(first));

            Assert.That(RawNtpReader.TryRead((await channel.ReceiveAsync())!, out var answer, out _), Is.True, "the first request's answer");
            Assert.That(answer!.Stratum, Is.InRange(1, 15), $"the first request, within the limit: {answer}");

            var second = RawNtpPacket.ClientRequest();
            await channel.SendAsync(RawNtpWriter.Write(second));

            var message = await channel.ReceiveAsync();

            Assert.That(message, Is.Not.Null, "an answer to the request over the limit");
            Assert.That(RawNtpReader.TryRead(message!, out var kiss, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(kiss!.Stratum,         Is.Zero,                            $"a kiss: {kiss}");
                Assert.That(kiss.KissCode,         Is.EqualTo("RATE"),                 $"the kiss code: {kiss}");
                Assert.That(kiss.OriginTimestamp,  Is.EqualTo(second.TransmitTimestamp), "the kiss answers the second request");
                Assert.That(fixture.Server.Metrics.NTPRequestsRateLimited, Is.EqualTo(1), $"{fixture.Server.Metrics}");
            });

        }

    }

}
