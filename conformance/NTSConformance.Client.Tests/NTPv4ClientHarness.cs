using System.Security.Cryptography;

using NTSConformance.Core;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// Norn's NTPv4 client against a <see cref="ScriptedNtpV5Server"/>, which hands it whatever
    /// datagrams a test scripts: a client on a clock that stands still, so that T1 and T4 are the
    /// same known instant and an offset comes out exactly, and an NTS key exchange of this suite's
    /// making - keys and cookies it knows - that agreed to NTPv4 and names the scripted server.
    /// </summary>
    /// <remarks>
    /// The counterpart of <see cref="NTPv5ClientHarness"/>. The key exchange is records, not a
    /// handshake: what is under test is the time exchange, and RFC 8915 § 4 leaves the cookies
    /// opaque to the client, so any octets do.
    /// </remarks>
    internal sealed class NTPv4ClientHarness : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The instant the client's clock stands at, by default.
        /// </summary>
        public static readonly DateTimeOffset DefaultNow = new (2030, 6, 1, 12, 0, 0, TimeSpan.Zero);

        /// <summary>
        /// AEAD_AES_SIV_CMAC_256, the algorithm RFC 8915 § 5.1 has every implementation support.
        /// </summary>
        public const UInt16 Aead = 15;

        #endregion

        #region Properties

        public ScriptedNtpV5Server  Server        { get; }
        public ManualClock          Clock         { get; }
        public NTSClient            Client        { get; }

        public Byte[]               C2SKey        { get; } = RandomNumberGenerator.GetBytes(32);
        public Byte[]               S2CKey        { get; } = RandomNumberGenerator.GetBytes(32);

        /// <summary>
        /// The key exchange: NTPv4, AES-SIV-CMAC-256, eight cookies, the public keys, and the
        /// scripted server's address and port.
        /// </summary>
        public NTSKE_Response       KeyExchange   { get; }

        /// <summary>
        /// What the server answers each request with. Set by the test, read per request.
        /// </summary>
        public Func<ReceivedNtpV5Request, IEnumerable<ScriptedDatagram>> Script { get; set; } = _ => [];

        /// <summary>
        /// The client's T1 and T4.
        /// </summary>
        public DateTime             Now
            => Clock.GetUtcNow().UtcDateTime;

        #endregion

        #region Constructor(s)

        public NTPv4ClientHarness(IEnumerable<RawNtsPublicKey>? PublicKeys = null)
        {

            Server       = new ScriptedNtpV5Server(request => Script(request));
            Clock        = new ManualClock(DefaultNow);

            var port     = Server.Port.ToUInt16();

            KeyExchange  = new NTSKE_Response(
                               [
                                   new NTSKE_Record(true, NTSKE_RecordTypes.NTSNextProtocolNegotiation, [ 0x00, 0x00 ]),
                                   new NTSKE_Record(true, NTSKE_RecordTypes.AEADAlgorithmNegotiation,   [ 0x00, (Byte) Aead ]),
                                   .. Enumerable.Range(0, 8).Select(_ => new NTSKE_Record(false, NTSKE_RecordTypes.NewCookieForNTPv4, RandomNumberGenerator.GetBytes(64))),
                                   // The public keys signed responses are checked against, as the
                                   // suite writes their records (white paper § 2.3).
                                   .. (PublicKeys ?? []).Select(key => new NTSKE_Record(false, NTSKE_RecordTypes.NTSPublicKey, key.Encode())),
                                   NTSKE_Record.NTPv4ServerNegotiation(System.Text.Encoding.ASCII.GetBytes("127.0.0.1")),
                                   NTSKE_Record.NTPv4PortNegotiation([ (Byte) (port >> 8), (Byte) port ]),
                                   NTSKE_Record.EndOfMessage
                               ],
                               C2SKey.ToArray(),
                               S2CKey.ToArray()
                           );

            Client       = new NTSClient(DomainName.Parse("127.0.0.1"),
                                         NTP_Port:             Server.Port,
                                         IPVersionPreference:  IPVersionPreference.IPv4Only,
                                         Timeout:              TimeSpan.FromSeconds(2),
                                         TimeProvider:         Clock);

        }

        #endregion


        #region Query(Timeout = null, SignedResponseMode = None, SignedResponseKeyId = 0)

        /// <summary>
        /// One NTPv4 query of the client under the key exchange.
        /// </summary>
        public Task<NTSQueryResult> Query(TimeSpan?           Timeout              = null,
                                          SignedResponseMode  SignedResponseMode   = SignedResponseMode.None,
                                          UInt16              SignedResponseKeyId  = 0)

            => Client.QueryTime(Timeout:              Timeout ?? TimeSpan.FromSeconds(2),
                                NTSKEResponse:        KeyExchange,
                                SignedResponseMode:   SignedResponseMode,
                                SignedResponseKeyId:  SignedResponseKeyId);

        #endregion


        #region Requests and answers

        /// <summary>
        /// A request, read by this suite.
        /// </summary>
        public static RawNtpPacket Read(ReceivedNtpV5Request Request)
        {

            NUnit.Framework.Assert.That(RawNtpReader.TryRead(Request.Octets, out var packet, out var error, RawNtpReadOptions.Strict),
                                        NUnit.Framework.Is.True,
                                        $"the request does not read: {error}\n{Bytes.Dump(Request.Octets)}");

            return packet!;

        }

        /// <summary>
        /// The first request the server received.
        /// </summary>
        public RawNtpPacket FirstRequest
        {
            get
            {

                var requests = Server.Requests;

                NUnit.Framework.Assert.That(requests, NUnit.Framework.Is.Not.Empty, "the client sent no request");

                return Read(requests[0]);

            }
        }

        /// <summary>
        /// A valid, usable, sealed response to the request: its receive and transmit time the
        /// client's clock plus the given offset - so that the client measures exactly that offset -
        /// the Unique Identifier echoed, the given fields under the authenticator after it, one new
        /// cookie in it, and the given fields after it.
        /// </summary>
        public Byte[] Sealed(ReceivedNtpV5Request             Request,
                             TimeSpan                         Offset,
                             IEnumerable<RawExtensionField>?  Authenticated       = null,
                             IEnumerable<RawExtensionField>?  AfterAuthenticator  = null)
        {

            var request   = Read(Request);
            var time      = RawNtpTimestamp.FromDateTime(Now + Offset);

            var response  = new RawNtpPacket {
                                LeapIndicator        = RawNtpLeapIndicator.NoWarning,
                                Version              = 4,
                                Mode                 = RawNtpMode.Server,
                                Stratum              = 2,
                                Poll                 = request.Poll,
                                Precision            = -20,
                                RootDelay            = RawNtpTimestamp.SecondsToShort(0.001),
                                RootDispersion       = RawNtpTimestamp.SecondsToShort(0.001),
                                ReferenceIdentifier  = [ 127, 0, 0, 1 ],
                                ReferenceTimestamp   = RawNtpTimestamp.FromDateTime(Now + Offset - TimeSpan.FromSeconds(16)),
                                OriginTimestamp      = request.TransmitTimestamp,
                                ReceiveTimestamp     = time,
                                TransmitTimestamp    = time
                            };

            response.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(request.UniqueIdentifier!));
            response.ExtensionFields.AddRange(Authenticated ?? []);

            RawNtsExtensionFields.AppendAuthenticator(response,
                                                      S2CKey,
                                                      [ RawNtsExtensionFields.NtsCookie(RandomNumberGenerator.GetBytes(64)) ]);

            response.ExtensionFields.AddRange(AfterAuthenticator ?? []);

            return RawNtpWriter.Write(response);

        }

        /// <summary>
        /// Datagrams to answer with, in order, from the server's port.
        /// </summary>
        public static IEnumerable<ScriptedDatagram> Send(params Byte[][] Datagrams)
            => Datagrams.Select(datagram => new ScriptedDatagram(datagram));

        #endregion


        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await Server.DisposeAsync();
        }

    }

}
