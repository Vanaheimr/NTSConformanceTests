using System.Diagnostics;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpOverSsh;
using NTSConformance.Core.RawNtpV5;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// What Norn's client must do with NTP over SSH, section 10 of the white paper "NTS Key
    /// Establishment over SSH": its requests behind their lengths in the channel of
    /// <c>ntp@open.charging.cloud</c>, one at a time, the answers matched as on UDP, and an ended
    /// channel a failure, never a reason to ask over UDP.
    ///
    /// <para>
    /// The server is <see cref="ScriptedNtpOverSshServer"/>, Hermod's SSH server with a script in the
    /// subsystem, which reads the client's messages by the suite's own reading of section 10.3 and
    /// answers with the suite's codecs - or with what no conformant server sends.
    /// </para>
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class ClientNtpOverSshTests
    {

        private static readonly TimeSpan Offset = TimeSpan.FromSeconds(3);


        #region (private) helpers

        private static NTSClient Client(TimeSpan? timeout = null)

            => new (DomainName.Localhost,
                    IPVersionPreference:  IPVersionPreference.IPv4Only,
                    Timeout:              timeout ?? TimeSpan.FromSeconds(5));


        /// <summary>
        /// A script that answers NTPv4 correctly, the server's clock <see cref="Offset"/> ahead, and
        /// NTPv5 as well.
        /// </summary>
        private static ScriptedNtpOverSshReply Correct(ReceivedNtpOverSshMessage message)
        {

            if (message.Version == 5)
            {
                RawNtpV5Packet.TryRead(message.Octets, out var v5, out _);
                return ScriptedNtpOverSshReply.Messages(RawNtpV5Responses.Answer(v5!, message.ReceivedAt + Offset).Write());
            }

            RawNtpReader.TryRead(message.Octets, out var v4, out _);
            return ScriptedNtpOverSshReply.Messages(RawNtpWriter.Write(RawNtpOverSshAnswers.V4(v4!, message.ReceivedAt, Offset)));

        }


        /// <summary>
        /// The server, a connection and the client's channel, closed together.
        /// </summary>
        private sealed class Session(ScriptedNtpOverSshServer  server,
                                     org.GraphDefined.Vanaheimr.Hermod.SSH.Client.SSHClient connection,
                                     NTPOverSSHChannel         channel) : IAsyncDisposable
        {

            public ScriptedNtpOverSshServer  Server   { get; } = server;
            public NTPOverSSHChannel         Channel  { get; } = channel;

            public async ValueTask DisposeAsync()
            {
                await Channel.DisposeAsync();
                await connection.DisposeAsync();
                await Server.DisposeAsync();
            }

        }

        private static async Task<Session> Start(Func<ReceivedNtpOverSshMessage, ScriptedNtpOverSshReply> script)
        {

            var server     = await ScriptedNtpOverSshServer.StartAsync(script);
            var connection = await server.ConnectAsync();
            var channel    = await NTPOverSSHChannel.OpenAsync(connection);

            return new Session(server, connection, channel);

        }

        private static void AssertOffset(TimeSpan? offset, String what)
        {
            Assert.That(offset, Is.Not.Null, $"{what}: no offset");
            Assert.That(offset!.Value, Is.EqualTo(Offset).Within(TimeSpan.FromMilliseconds(100)), $"{what}: the offset");
        }

        #endregion


        #region § 10.3 - the request in the channel

        /// <summary>
        /// § 10.3 and § 10.4: one NTPv4 request, mode 3, behind a length that is its own, and the
        /// answer taken - with the server's clock where the script put it.
        /// </summary>
        [Test]
        public async Task NTPv4_Request_IsFramed_AndItsAnswerTaken()
        {

            await using var session = await Start(Correct);

            var result = await Client().QueryTimeOverSSH(session.Channel);

            Assert.That(result.Success, Is.True, $"the query: {result.ErrorMessage}");

            var messages = session.Server.Messages;

            Assert.Multiple(() => {
                Assert.That(messages,                      Has.Count.EqualTo(1),           "messages in the channel for one query");
                Assert.That(messages[0].Version,           Is.EqualTo(4),                  "the version of the request");
                Assert.That(messages[0].Mode,              Is.EqualTo(RawNtpMode.Client),  "the mode of the request");
                Assert.That(session.Server.ScriptErrors,   Is.Empty,                       "script errors");
            });

            Assert.That(RawNtpReader.TryRead(messages[0].Octets, out var request, out var error), Is.True,
                        $"the request, read by the suite's codec: {error}");

            AssertOffset(result.Response?.ClockOffset, "the query");

        }


        /// <summary>
        /// § 10.5: one channel for many polls, each answered, none sent anywhere else.
        /// </summary>
        [Test]
        public async Task ManyQueries_GoInOneChannel()
        {

            await using var session = await Start(Correct);

            var client = Client();

            for (var i = 0; i < 5; i++)
            {
                var result = await client.QueryTimeOverSSH(session.Channel);
                Assert.That(result.Success, Is.True, $"query {i + 1}: {result.ErrorMessage}");
            }

            Assert.That(session.Server.Messages.Select(message => message.Channel).Distinct(), Has.Exactly(1).Items,
                        "the channels the five queries were sent on");

            Assert.That(session.Server.Messages.Select(message => message.Index), Is.EqualTo(new[] { 1, 2, 3, 4, 5 }),
                        "one message per query");

        }


        /// <summary>
        /// § 10.4: an NTPv5 request in the channel, plain, its answer matched by the client cookie
        /// and measured.
        /// </summary>
        [Test]
        public async Task NTPv5_Request_IsFramed_AndItsAnswerTaken()
        {

            await using var session = await Start(Correct);

            var result = await Client().QueryNTPv5OverSSH(session.Channel);

            Assert.That(result.Success, Is.True, $"the query: {result.ErrorMessage}");

            Assert.Multiple(() => {
                Assert.That(session.Server.Messages,             Has.Count.EqualTo(1), "messages for one query");
                Assert.That(session.Server.Messages[0].Version,  Is.EqualTo(5),        "the version of the request");
                Assert.That(session.Server.Messages[0].Mode,     Is.EqualTo(3),        "the mode of the request");
            });

            Assert.That(result.Measurement, Is.Not.Null, "the measurement");
            Assert.That(result.Measurement!.BestOffset, Is.EqualTo(Offset).Within(TimeSpan.FromMilliseconds(100)), "the offset");

        }

        #endregion

        #region § 10.4 - matching

        /// <summary>
        /// § 10.4: a response that does not match - here one whose origin is another request's, as a
        /// late answer is - is passed over, and the one that matches is taken.
        /// </summary>
        [Test]
        public async Task NTPv4_AnAnswerToAnotherRequest_IsPassedOver()
        {

            await using var session = await Start(message => {

                RawNtpReader.TryRead(message.Octets, out var request, out _);

                var stale = RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, TimeSpan.FromSeconds(100));
                stale.OriginTimestamp ^= 0xFFFF_0000;

                return ScriptedNtpOverSshReply.Messages(RawNtpWriter.Write(stale),
                                                        RawNtpWriter.Write(RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, Offset)));

            });

            var result = await Client().QueryTimeOverSSH(session.Channel);

            Assert.That(result.Success, Is.True, $"the query: {result.ErrorMessage}");
            AssertOffset(result.Response?.ClockOffset, "the answer that matches, not the one 100 s off");

        }


        /// <summary>
        /// § 10.4: in NTPv5 the client cookie decides. An answer with another is passed over.
        /// </summary>
        [Test]
        public async Task NTPv5_AnAnswerWithAnotherClientCookie_IsPassedOver()
        {

            await using var session = await Start(message => {

                RawNtpV5Packet.TryRead(message.Octets, out var request, out _);

                var stale = RawNtpV5Responses.Answer(request!, message.ReceivedAt + TimeSpan.FromSeconds(100));
                stale.ClientCookie ^= 1;

                return ScriptedNtpOverSshReply.Messages(stale.Write(),
                                                        RawNtpV5Responses.Answer(request!, message.ReceivedAt + Offset).Write());

            });

            var result = await Client().QueryNTPv5OverSSH(session.Channel);

            Assert.That(result.Success, Is.True, $"the query: {result.ErrorMessage}");
            Assert.That(result.Measurement!.BestOffset, Is.EqualTo(Offset).Within(TimeSpan.FromMilliseconds(100)),
                        "the answer with the client's cookie, not the one 100 s off");

        }


        /// <summary>
        /// § 10.4: an answer that came after its query gave up is no answer to the next one. The
        /// first query gets nothing in time; its answer comes while the second is being asked, and
        /// the second takes its own.
        /// </summary>
        [Test]
        public async Task TheLateAnswerOfOneQuery_IsNotTakenForTheNext()
        {

            var held = new TaskCompletionSource<Byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var session = await Start(message => {

                RawNtpReader.TryRead(message.Octets, out var request, out _);

                if (message.Index == 1)
                {
                    // Kept back, and sent in front of the answer to the second request.
                    held.TrySetResult(RawNtpWriter.Write(RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, TimeSpan.FromSeconds(100))));
                    return ScriptedNtpOverSshReply.Nothing;
                }

                return ScriptedNtpOverSshReply.Messages(held.Task.Result,
                                                        RawNtpWriter.Write(RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, Offset)));

            });

            var client = Client(TimeSpan.FromSeconds(1));

            var first  = await client.QueryTimeOverSSH(session.Channel);
            Assert.That(first.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.NTPTimeout), $"the first query: {first.ErrorMessage}");

            var second = await client.QueryTimeOverSSH(session.Channel);
            Assert.That(second.Success, Is.True, $"the second query: {second.ErrorMessage}");

            AssertOffset(second.Response?.ClockOffset, "the second query, with its own answer and not the first one's");

        }


        /// <summary>
        /// § 10.3: SSH packets do not delimit messages. An answer written octet by octet, the length
        /// split as well, is read as one.
        /// </summary>
        [Test]
        public async Task AnAnswer_WrittenOctetByOctet_IsRead()
        {

            await using var session = await Start(message => {

                RawNtpReader.TryRead(message.Octets, out var request, out _);

                var framed = RawNtpOverSsh.Frame(RawNtpWriter.Write(RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, Offset)));

                return new ScriptedNtpOverSshReply([ .. framed.Select(octet => new[] { octet }) ]);

            });

            var result = await Client().QueryTimeOverSSH(session.Channel);

            Assert.That(result.Success, Is.True, $"the query: {result.ErrorMessage}");
            AssertOffset(result.Response?.ClockOffset, "the answer written octet by octet");

        }


        /// <summary>
        /// § 10.4: a Kiss-o'-Death RATE in the channel is a kiss, as on UDP.
        /// </summary>
        [Test]
        public async Task TheRATEKiss_IsAKiss()
        {

            await using var session = await Start(message => {

                RawNtpReader.TryRead(message.Octets, out var request, out _);

                var kiss = RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, TimeSpan.Zero).WithReferenceIdentifier("RATE");
                kiss.Stratum = 0;

                return ScriptedNtpOverSshReply.Messages(RawNtpWriter.Write(kiss));

            });

            var result = await Client(TimeSpan.FromSeconds(1)).QueryTimeOverSSH(session.Channel);

            Assert.That(result.Success,       Is.False,                                   "a query answered with a kiss");
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.KissOfDeath), $"what the kiss was taken for: {result.ErrorMessage}");

        }

        #endregion

        #region § 10.4 - NTPv5 offered in NTPv4

        /// <summary>
        /// § 10.4 and draft-ietf-ntp-ntpv5-10 § 12: <c>v5, v4</c> asks in NTPv4 with the magic, and
        /// changes to NTPv5 once the server echoes it - in the channel, its next request NTPv5.
        /// </summary>
        [Test]
        public async Task Negotiated_OffersNTPv5InNTPv4_AndChangesOnTheEcho()
        {

            await using var session = await Start(message => {

                if (message.Version == 5)
                    return Correct(message);

                RawNtpReader.TryRead(message.Octets, out var request, out _);

                var answer = RawNtpOverSshAnswers.V4(request!, message.ReceivedAt, Offset);

                if (request!.ReferenceTimestamp == RawNtpV5Draft.NegotiationMagic)
                    answer.ReferenceTimestamp = RawNtpV5Draft.NegotiationMagic;

                return ScriptedNtpOverSshReply.Messages(RawNtpWriter.Write(answer));

            });

            var client      = Client();
            var negotiation = new NTPv5VersionNegotiation();

            var first  = await client.QueryNegotiatedOverSSH(session.Channel, negotiation);
            var second = await client.QueryNegotiatedOverSSH(session.Channel, negotiation);

            var messages = session.Server.Messages;

            Assert.That(RawNtpReader.TryRead(messages[0].Octets, out var offer, out _), Is.True, "the first request");

            Assert.Multiple(() => {
                Assert.That(messages[0].Version,         Is.EqualTo(4),                            "the first request's version");
                Assert.That(offer!.ReferenceTimestamp,   Is.EqualTo(RawNtpV5Draft.NegotiationMagic), "the offer in the first request");
                Assert.That(first.NTPv4?.Success,        Is.True,                                  $"the first query: {first.NTPv4?.ErrorMessage}");
                Assert.That(first.NextVersion,           Is.EqualTo(NTPv5NegotiatedVersion.NTPv5), "what the echo made of the negotiation");
                Assert.That(messages,                    Has.Count.EqualTo(2),                     "two requests");
                Assert.That(messages[1].Version,         Is.EqualTo(5),                            "the second request's version, after the echo");
                Assert.That(second.NTPv5?.Success,       Is.True,                                  $"the second query: {second.NTPv5?.ErrorMessage}");
                Assert.That(messages.Select(m => m.Channel).Distinct(), Has.Exactly(1).Items,   "both in one channel");
            });

        }


        /// <summary>
        /// The control: a server that answers NTPv4 without the echo keeps the client on NTPv4.
        /// </summary>
        [Test]
        public async Task Negotiated_WithoutTheEcho_StaysOnNTPv4()
        {

            await using var session = await Start(Correct);

            var client      = Client();
            var negotiation = new NTPv5VersionNegotiation();

            for (var i = 0; i < 3; i++)
                Assert.That((await client.QueryNegotiatedOverSSH(session.Channel, negotiation)).NTPv4?.Success, Is.True, $"query {i + 1}");

            Assert.That(session.Server.Messages.Select(message => message.Version), Is.All.EqualTo(4),
                        "the versions of three requests to a server that never echoed the offer");

        }

        #endregion

        #region § 10.2, § 10.5 - refusals and ends

        /// <summary>
        /// § 10.2: a server that does not offer the subsystem refuses it, and the client gives up
        /// with an error of its own.
        /// </summary>
        [Test]
        public async Task ARefusedSubsystem_IsAnErrorOfItsOwn()
        {

            await using var server     = await ScriptedNtpOverSshServer.StartAsync(Correct, offerSubsystem: false);
            await using var connection = await server.ConnectAsync();

            Assert.That(async () => await NTPOverSSHChannel.OpenAsync(connection),
                        Throws.InstanceOf<SshSubsystemRefusedException>(),
                        $"opening {NTPOverSSH.SubsystemName} where it is not offered");

        }


        /// <summary>
        /// § 10.5 and § 10.7: a channel the server ended fails the query at once - not after its
        /// timeout - and so does every query after it. Nothing is asked over UDP instead.
        /// </summary>
        [Test]
        public async Task AChannelTheServerEnded_FailsTheQuery_AtOnce_AndTheNext()
        {

            await using var session = await Start(_ => ScriptedNtpOverSshReply.End());

            var client = Client(TimeSpan.FromSeconds(10));
            var watch  = Stopwatch.StartNew();

            var first  = await client.QueryTimeOverSSH(session.Channel);

            watch.Stop();

            Assert.Multiple(() => {
                Assert.That(first.Success,        Is.False,                                  "a query whose channel ended");
                Assert.That(first.ErrorCategory,  Is.Not.EqualTo(NTSQueryErrorCategory.NTPTimeout), $"what it was taken for: {first.ErrorMessage}");
                Assert.That(watch.Elapsed,        Is.LessThan(TimeSpan.FromSeconds(5)),      "how long it took, with a timeout of 10 s");
            });

            var second = await client.QueryTimeOverSSH(session.Channel);

            Assert.Multiple(() => {
                Assert.That(second.Success,               Is.False,                          "the next query on the ended channel");
                Assert.That(session.Channel.IsOpen,       Is.False,                          "the channel");
                Assert.That(session.Channel.EndStatus,    Is.EqualTo(NTPOverSSHReadStatus.EndOfStream), "how it ended");
                Assert.That(session.Server.Messages,      Has.Count.EqualTo(1),              "requests the server received: the second was never sent");
            });

        }


        /// <summary>
        /// § 10.5: a length below 48 from the server breaks the stream; the client ends there.
        /// </summary>
        [Test]
        public async Task ALengthBelow48_FromTheServer_EndsTheChannel()
        {

            await using var session = await Start(_ => new ScriptedNtpOverSshReply([ RawNtpOverSsh.FrameWithLength(10, new Byte[10]) ]));

            var result = await Client(TimeSpan.FromSeconds(10)).QueryTimeOverSSH(session.Channel);

            Assert.Multiple(() => {
                Assert.That(result.Success,              Is.False,                                       "the query");
                Assert.That(result.ErrorCategory,        Is.Not.EqualTo(NTSQueryErrorCategory.NTPTimeout), $"what it was taken for: {result.ErrorMessage}");
                Assert.That(session.Channel.EndStatus,   Is.EqualTo(NTPOverSSHReadStatus.TooShort),      "how the channel ended");
            });

        }


        /// <summary>
        /// § 10.4: a server that does not answer is waited for as long as the timeout, as on UDP.
        /// </summary>
        [Test]
        public async Task NoAnswer_IsATimeout()
        {

            await using var session = await Start(_ => ScriptedNtpOverSshReply.Nothing);

            var result = await Client(TimeSpan.FromMilliseconds(500)).QueryTimeOverSSH(session.Channel);

            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.NTPTimeout), $"the query: {result.ErrorMessage}");
            Assert.That(session.Channel.IsOpen, Is.True, "the channel, after a timeout");

        }


        /// <summary>
        /// § 10.5: closing the client's end ends the channel for the server, at a message's boundary:
        /// with the EOF, or the CLOSE right behind it, whichever the server's read sees first - the
        /// section allows either.
        /// </summary>
        [Test]
        public async Task ClosingTheChannel_EndsItForTheServer()
        {

            var server     = await ScriptedNtpOverSshServer.StartAsync(Correct);
            await using var _ = server;
            await using var connection = await server.ConnectAsync();

            var channel    = await NTPOverSSHChannel.OpenAsync(connection);

            Assert.That((await Client().QueryTimeOverSSH(channel)).Success, Is.True, "a query before closing");

            await channel.DisposeAsync();

            var watch = Stopwatch.StartNew();
            while (server.ChannelEnds.Count == 0 && watch.Elapsed < TimeSpan.FromSeconds(5))
                await Task.Delay(20);

            Assert.That(server.ChannelEnds, Is.EqualTo(new[] { "EOF" }).Or.EqualTo(new[] { "closed" }),
                        "how the server saw the channel end: at a message's boundary, not within one");

        }

        #endregion

    }

}
