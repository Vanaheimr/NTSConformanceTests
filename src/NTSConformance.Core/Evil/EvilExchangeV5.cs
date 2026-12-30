using System.Security.Cryptography;

using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

namespace NTSConformance.Core.Evil
{

    /// <summary>
    /// One NTPv5 request to an <see cref="EvilTimeServer"/>, and what a trick needs to answer it: the
    /// counterpart of <see cref="EvilExchange"/> after draft-ietf-ntp-ntpv5-10.
    /// </summary>
    /// <param name="Server">The server.</param>
    /// <param name="Request">The request.</param>
    /// <param name="Keys">The keys of its association; null for a request without NTS.</param>
    /// <param name="ReceivedAt">When it came.</param>
    /// <param name="Number">How many requests the server answered before it.</param>
    public sealed record EvilExchangeV5(EvilTimeServer  Server,
                                        RawNtpV5Packet  Request,
                                        EvilKeys?       Keys,
                                        DateTime        ReceivedAt,
                                        Int32           Number)
    {

        #region Truth() / Lying() / Off(By) / Nak()

        /// <summary>
        /// A usable response with the true time.
        /// </summary>
        public RawNtpV5Packet Truth()
            => Off(TimeSpan.Zero);

        /// <summary>
        /// The same an hour fast, and nothing else wrong with it.
        /// </summary>
        public RawNtpV5Packet Lying()
            => Off(EvilTricks.Lie);

        /// <summary>
        /// The same, off by the given time, its era included.
        /// </summary>
        public RawNtpV5Packet Off(TimeSpan By)
            => At(ReceivedAt + By, DateTime.UtcNow + By);

        /// <summary>
        /// A response with the given times, as consistent as they are.
        /// </summary>
        public RawNtpV5Packet At(DateTime Received, DateTime Transmitted)
            => RawNtpV5Responses.Answer(Request, Received, Transmitted);

        /// <summary>
        /// The Authentication NAK of § 11: the flag, and no time.
        /// </summary>
        public RawNtpV5Packet Nak()
        {

            var nak = Truth();

            nak.Flags              = RawNtpV5Draft.AuthenticationNAK;
            nak.ReceiveTimestamp   = 0;
            nak.TransmitTimestamp  = 0;

            return nak;

        }

        #endregion

        #region Sealed(Spoil)

        /// <summary>
        /// The lie, spoiled in the given way before it is sealed: authentic to the last octet.
        /// </summary>
        public IEnumerable<ScriptedDatagram> Sealed(Action<RawNtpV5Packet> Spoil)
        {

            var packet = Lying();

            Spoil(packet);

            return [ new ScriptedDatagram(Write(packet)) ];

        }

        #endregion

        #region Write(Packet, ...)

        /// <summary>
        /// The octets of a response with the Unique Identifier echoed and the authenticator over it,
        /// the new cookies encrypted in it. Without NTS in the request, the response alone.
        /// </summary>
        /// <param name="Packet">The response; it is changed.</param>
        /// <param name="Key">The key to seal it under, by default the server-to-client key.</param>
        /// <param name="Identifier">The Unique Identifier, by default the request's.</param>
        /// <param name="Cookies">How many cookies, by default as many as were asked for.</param>
        /// <param name="AfterAuthenticator">Fields after the authenticator, which it does not cover.</param>
        /// <param name="Correction">The Correction where the request asks for one, by default of zero.
        /// § 7.7 has the devices on the way write to it, so no authenticator covers it.</param>
        public Byte[] Write(RawNtpV5Packet                         Packet,
                            Byte[]?                                Key                 = null,
                            Byte[]?                                Identifier          = null,
                            Int32?                                 Cookies             = null,
                            IEnumerable<RawNtpV5ExtensionField>?   AfterAuthenticator  = null,
                            RawNtpV5ExtensionField?                Correction          = null)
        {

            // § 7.7: "MUST be the last extension field".
            IEnumerable<RawNtpV5ExtensionField> after = [
                                                            .. AfterAuthenticator ?? [],
                                                            .. Request.Find(RawNtpV5Draft.Correction) is not null
                                                                   ? new[] { Correction ?? RawNtpV5Fields.Correction() }
                                                                   : []
                                                        ];

            if (Keys is null)
            {
                Packet.ExtensionFields.AddRange(after);
                return Packet.Write();
            }

            return RawNtpV5Responses.Sealed(Packet,
                                            Identifier ?? Request.Find(RawNtpV5Nts.UniqueIdentifier)!.Data,
                                            EvilTimeServer.Aead,
                                            Key ?? Keys.S2CKey,
                                            Enumerable.Range(0, Cookies ?? 1 + Request.ExtensionFields.Count(field => field.Type == RawNtpV5Nts.NtsCookiePlaceholder)).
                                                       Select(_ => Server.NewCookie(Keys)),
                                            after);

        }

        #endregion

        #region Plain(Packet, WithIdentifier = false)

        /// <summary>
        /// The octets of a response that nobody sealed.
        /// </summary>
        /// <param name="Packet">The response; it is changed.</param>
        /// <param name="WithIdentifier">Whether to echo the Unique Identifier.</param>
        public Byte[] Plain(RawNtpV5Packet Packet, Boolean WithIdentifier = false)
        {

            if (WithIdentifier && Request.Find(RawNtpV5Nts.UniqueIdentifier) is RawNtpV5ExtensionField identifier)
                Packet.ExtensionFields.Add(identifier);

            return Packet.Write();

        }

        #endregion

        #region LyingInNTPv4()

        /// <summary>
        /// The lie in the format of NTPv4, which has the origin timestamp where NTPv5 has the client
        /// cookie: as an answer to the request it fits.
        /// </summary>
        public Byte[] LyingInNTPv4()
        {

            var packet = new RawNtpPacket {
                             LeapIndicator        = RawNtpLeapIndicator.NoWarning,
                             Version              = 4,
                             Mode                 = RawNtpMode.Server,
                             Stratum              = 2,
                             Poll                 = 6,
                             Precision            = -20,
                             RootDelay            = RawNtpTimestamp.SecondsToShort(0.001),
                             RootDispersion       = RawNtpTimestamp.SecondsToShort(0.001),
                             ReferenceIdentifier  = [ 192, 0, 2, 1 ],
                             ReferenceTimestamp   = RawNtpTimestamp.FromDateTime(ReceivedAt      + EvilTricks.Lie - TimeSpan.FromSeconds(16)),
                             OriginTimestamp      = Request.ClientCookie,
                             ReceiveTimestamp     = RawNtpTimestamp.FromDateTime(ReceivedAt      + EvilTricks.Lie),
                             TransmitTimestamp    = RawNtpTimestamp.FromDateTime(DateTime.UtcNow + EvilTricks.Lie)
                         };

            if (Request.Find(RawNtpV5Nts.UniqueIdentifier) is RawNtpV5ExtensionField identifier)
                packet.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(identifier.Data));

            return RawNtpWriter.Write(packet);

        }

        #endregion

    }

}
