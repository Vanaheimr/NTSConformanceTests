using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.Fuzzing;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// A running server, given what the parsers were given: through its sockets, its workers and
    /// everything it does with a request once it is parsed.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Fuzz)]
    [Category(TestCategories.Loopback)]
    public class ServerFuzzTests
    {

        #region (private) Helpers

        private const Int32 Sockets = 32;

        /// <summary>
        /// A plain NTPv4 request, known again by its transmit timestamp, which its answer echoes.
        /// </summary>
        private static Byte[] Probe(UInt64 transmitTimestamp)
        {
            var probe = new Byte[48];
            probe[0]  = 0x23;
            BinaryPrimitives.WriteUInt64BigEndian(probe.AsSpan(40), transmitTimestamp);
            return probe;
        }

        private static Boolean IsAnswerTo(ReadOnlySpan<Byte> datagram, UInt64 transmitTimestamp)
            => datagram.Length == 48 &&
               BinaryPrimitives.ReadUInt64BigEndian(datagram[24..]) == transmitTimestamp;


        /// <summary>
        /// Requests of both versions with keys and cookies this very server handed out.
        /// </summary>
        private static async Task<Byte[][]> AuthenticatedRequests(NornServerFixture fixture)
        {

            // AES-SIV-CMAC-256 for NTPv4, as the raw request of this suite is sealed with that.
            using var v4Client = fixture.CreateClient(TimeSpan.FromSeconds(10), aeadAlgorithms: [ AEADAlgorithms.AES_SIV_CMAC_256 ]);
            using var v5Client = fixture.CreateClient(TimeSpan.FromSeconds(10), ntpv5: NTPv5Support.Draft);

            var v4 = await v4Client.GetNTSKERecords();
            var v5 = await v5Client.GetNTSKERecords();

            Assert.Multiple(() => {
                Assert.That(v4.Success, Is.True, v4.ErrorMessage);
                Assert.That(v5.Success, Is.True, v5.ErrorMessage);
            });

            return [
                       RawNtpWriter.Write(RawNtsExtensionFields.BuildNtsRequest(v4.Response!.C2SKey, v4.Response.Cookies.First())),
                       RawNtpV5Nts.Request(RawNtpV5Packet.ClientRequest(), (UInt16) v5.Response!.AEADAlgorithm, v5.Response.C2SKey, v5.Response.Cookies.First())
                   ];

        }

        #endregion


        #region MalformedDatagrams_LeaveTheServerAsItWas()

        /// <summary>
        /// Thousands of nearly valid datagrams: not one ends in an exception inside the server, none is
        /// answered with more than was sent, and the server answers what is right all the while.
        /// </summary>
        [Test]
        public async Task MalformedDatagrams_LeaveTheServerAsItWas()
        {

            await using var fixture = await NornServerFixture.StartAsync(ntpv5: NTPv5Support.Draft);

            var authenticated  = await AuthenticatedRequests(fixture);
            var target         = new IPEndPoint(IPAddress.Loopback, fixture.NTPPort.ToUInt16());
            var perSocket      = 250 * FuzzRun.Factor;
            var failuresBefore = fixture.Server.Metrics.NTPRequestFailures;

            // Open until the counters are read: an answer to a socket that is closed comes back to the
            // server as an ICMP message, which Windows reports as a failed receive - and that counts.
            var sockets        = Enumerable.Range(0, Sockets).Select(_ => {
                                     var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                                     socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                                     return socket;
                                 }).ToArray();

            // Each with its own source of inputs, as they run at the same time: which of them comes
            // first is up to the scheduler, but what each of them sends is not.
            var results        = await Task.WhenAll(Enumerable.Range(0, Sockets).Select(number => Task.Run(async () => {

                var socket          = sockets[number];

                var random          = new Random(unchecked(FuzzRun.Seed + number));
                var version5        = number % 2 == 1;

                // Beyond 4096 octets the server's receive buffer ends, which is the socket's affair.
                var mutator         = new ByteMutator(random, version5 ? FuzzCorpus.NtpV5 : FuzzCorpus.NtpV4, MaxLength: 4096);

                Byte[][] corpus     = version5
                                          ? [ .. FuzzCorpus.V5Requests, authenticated[1], authenticated[1] ]
                                          : [ .. FuzzCorpus.V4Requests, authenticated[0], authenticated[0] ];

                var buffer          = new Byte[65535];
                var longest         = new Dictionary<UInt64, Int32>();
                var answers         = 0;
                var unanswered      = 0;

                for (var i = 0; i < perSocket; i++)
                {

                    // The unchanged ones first, so that authenticated requests are known to be answered.
                    var input  = i < corpus.Length ? (Byte[]) corpus[i].Clone() : mutator.Next(corpus);
                    var nonce  = 0xF000_0000_0000_0000UL | ((UInt64) number << 40) | (UInt32) i;

                    // What an answer echoes says which datagram it answers, as it may come after
                    // the answers to later ones. The corpus has one value for all, which becomes one
                    // of its own here; the authenticated requests have another, which stays, as they
                    // would not verify any more.
                    if (input.Length >= 48)
                    {

                        var echoed = input.AsSpan(version5 ? 24 : 40, 8);

                        if (BinaryPrimitives.ReadUInt64BigEndian(echoed) == (version5 ? 0x1122_3344_5566_7788 : 0xEC00_0001_3333_3333))
                            BinaryPrimitives.WriteUInt64BigEndian(echoed, nonce ^ 0x1000_0000_0000_0000UL);

                    }

                    foreach (var offset in new[] { 24, 40 })
                        if (input.Length >= offset + 8)
                        {
                            var echo      = BinaryPrimitives.ReadUInt64BigEndian(input.AsSpan(offset));
                            longest[echo] = Math.Max(input.Length, longest.GetValueOrDefault(echo));
                        }

                    await socket.SendToAsync(input,        SocketFlags.None, target);
                    await socket.SendToAsync(Probe(nonce), SocketFlags.None, target);

                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

                    try
                    {

                        while (true)
                        {

                            var length = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);

                            if (IsAnswerTo(buffer.AsSpan(0, length), nonce))
                                break;

                            answers++;

                            if (length < 48 ||
                                longest.GetValueOrDefault(BinaryPrimitives.ReadUInt64BigEndian(buffer.AsSpan(24))) < length)
                            {
                                throw new FuzzFailureException($"No datagram was as long as this answer to it, up to number {i} of socket {number}:{Environment.NewLine}{Bytes.Dump(buffer.AsSpan(0, length))}");
                            }

                        }

                    }
                    catch (OperationCanceledException)
                    {
                        unanswered++;
                    }

                }

                return (Answers: answers, Unanswered: unanswered);

            })));

            var sent       = Sockets * perSocket;
            var answered   = results.Sum(result => result.Answers);
            var unanswered = results.Sum(result => result.Unanswered);

            TestContext.Out.WriteLine($"{sent} datagrams, {answered} answered; {unanswered} of as many probes unanswered");

            Assert.Multiple(() => {

                Assert.That(fixture.Server.Metrics.NTPRequestFailures - failuresBefore,  Is.Zero,
                            "requests that ended in an exception inside the server");

                Assert.That(answered,    Is.InRange(sent / 50, sent * 19 / 20),          "answers to the datagrams themselves");

                // UDP may lose one; a server that stopped answering loses all that follow.
                Assert.That(unanswered,  Is.LessThanOrEqualTo(sent / 1000),              "probes without an answer");

            });

            foreach (var socket in sockets)
                socket.Dispose();

            // And whoever comes next is served as if nothing had been.
            _ = await AuthenticatedRequests(fixture);

        }

        #endregion

        #region MalformedKeyExchanges_LeaveTheServerAsItWas()

        /// <summary>
        /// The same for NTS-KE: each message inside a TLS connection of its own, among them some that never
        /// end. Afterwards a key exchange succeeds.
        /// </summary>
        [Test]
        public async Task MalformedKeyExchanges_LeaveTheServerAsItWas()
        {

            // More connections than the 8 an address may have by default, and than are opened here: the
            // server frees the place of a connection a moment after its client has left, and would turn
            // away the next one that comes before that.
            await using var fixture = await NornServerFixture.StartAsync(ntpv5:                         NTPv5Support.Draft,
                                                                         maxNtsKeConnectionsPerClient:  64);

            var layout   = new TlvLayout(Start:               0,
                                         LengthCountsHeader:  false,
                                         PaddedToFour:        false,
                                         Types:               [ 0x8000, 0x8001, 0x8002, 0x8003, 0x8004, 0x0005, 0x0006, 0x0400, 0x4001, 0x4E00, 0xCE02, 0xFFFF ]);

            Byte[][] corpus = [
                                  RawNtsKeCodec.ClientRequest(),
                                  RawNtsKeCodec.Encode([
                                      RawNtsKeRecord.NextProtocolNegotiation(RawNtsKeNextProtocols.Ntpv5Draft, RawNtsKeNextProtocols.Ntpv4),
                                      RawNtsKeRecord.AeadAlgorithmNegotiation(30, 15),
                                      RawNtsKeRecord.CompliantAes128GcmSivExporterContext(),
                                      new (false, RawNtsKeRecordTypes.NornRequestPublicKey, []),
                                      RawNtsKeRecord.EndOfMessage()
                                  ])
                              ];

            var mutator    = new ByteMutator(new Random(FuzzRun.Seed), layout, MaxLength: 20_000);
            var atATime    = new SemaphoreSlim(8);
            var connected  = 0;
            var succeeded  = 0;
            var refused    = 0;
            var silent     = 0;

            for (var round = 0; round < FuzzRun.Factor; round++)
            {

                var inputs     = Enumerable.Range(0, 48).Select(_ => mutator.Next(corpus)).ToArray();

                var exchanges  = await Task.WhenAll(inputs.Select(async input => {

                                     await atATime.WaitAsync();

                                     try
                                     {

                                         // Ample time for the handshake, of which the first ones on a busy
                                         // machine take seconds, and little for the reply that never comes.
                                         return await RawNtsKeClient.ExchangeAsync("127.0.0.1",
                                                                                   fixture.NTSKEPort,
                                                                                   input,
                                                                                   timeout:       TimeSpan.FromSeconds(60),
                                                                                   replyTimeout:  TimeSpan.FromSeconds(3));

                                     }
                                     finally
                                     {
                                         atATime.Release();
                                     }

                                 }));

                connected += exchanges.Count(exchange => exchange.HandshakeSucceeded);

                for (var i = 0; i < exchanges.Length; i++)
                {

                    var exchange = exchanges[i];

                    if (exchange.Records is not { Count: > 0 })
                        silent++;

                    else if (exchange.ErrorCode is UInt16 errorCode)
                    {
                        refused++;
                        Assert.That(errorCode, Is.Not.EqualTo(RawNtsKeErrorCodes.InternalServerError),
                                    $"an internal error of the server, for{Environment.NewLine}{Bytes.Dump(inputs[i])}");
                    }

                    else
                        succeeded++;

                }

            }

            TestContext.Out.WriteLine($"{succeeded} succeeded, {refused} refused with an Error record, {silent} without a response");

            Assert.Multiple(() => {
                Assert.That(connected,  Is.EqualTo(48 * FuzzRun.Factor),  $"TLS handshakes; the server rejected {fixture.Server.Metrics.NTSKEConnectionsRejected} connections");
                Assert.That(succeeded,  Is.GreaterThan(0), "key exchanges that succeeded all the same");
                Assert.That(refused,    Is.GreaterThan(0), "key exchanges refused with an Error record");
            });

            _ = await AuthenticatedRequests(fixture);

        }

        #endregion

    }

}
