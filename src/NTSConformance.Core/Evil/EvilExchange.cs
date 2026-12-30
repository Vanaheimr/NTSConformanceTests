using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

namespace NTSConformance.Core.Evil
{

    /// <summary>
    /// One time request at an <see cref="EvilTimeServer"/>, and what a trick builds its answers
    /// from: the truth, the lie, and the ways to send them.
    /// </summary>
    /// <param name="Server">The server.</param>
    /// <param name="Request">The request.</param>
    /// <param name="Keys">The keys its cookie carried; null for a plain NTP request.</param>
    /// <param name="ReceivedAt">When it arrived.</param>
    /// <param name="Number">How many requests were answered before it.</param>
    public sealed record EvilExchange(EvilTimeServer  Server,
                                      RawNtpPacket    Request,
                                      EvilKeys?       Keys,
                                      DateTime        ReceivedAt,
                                      Int32           Number)
    {

        #region Truth() / Lying() / Nak()

        /// <summary>
        /// A usable response with the true time, without extension fields.
        /// </summary>
        public RawNtpPacket Truth()
            => Response(TimeSpan.Zero);

        /// <summary>
        /// The same an hour fast, and nothing else wrong with it.
        /// </summary>
        public RawNtpPacket Lying()
            => Response(EvilTricks.Lie);

        private RawNtpPacket Response(TimeSpan Off)

            => new () {
                   LeapIndicator        = RawNtpLeapIndicator.NoWarning,
                   Version              = 4,
                   Mode                 = RawNtpMode.Server,
                   Stratum              = 2,
                   Poll                 = Request.Poll,
                   Precision            = -20,
                   RootDelay            = RawNtpTimestamp.SecondsToShort(0.001),
                   RootDispersion       = RawNtpTimestamp.SecondsToShort(0.001),
                   ReferenceIdentifier  = [ 192, 0, 2, 1 ],
                   ReferenceTimestamp   = RawNtpTimestamp.FromDateTime(ReceivedAt + Off - TimeSpan.FromSeconds(16)),
                   OriginTimestamp      = Request.TransmitTimestamp,
                   ReceiveTimestamp     = RawNtpTimestamp.FromDateTime(ReceivedAt      + Off),
                   TransmitTimestamp    = RawNtpTimestamp.FromDateTime(DateTime.UtcNow + Off)
               };

        /// <summary>
        /// The NTS NAK of RFC 8915 § 5.7: a kiss "NTSN" that echoes the request and carries no time.
        /// </summary>
        public RawNtpPacket Nak()

            => new RawNtpPacket {
                   Version          = 4,
                   Mode             = RawNtpMode.Server,
                   Stratum          = 0,
                   Poll             = Request.Poll,
                   OriginTimestamp  = Request.TransmitTimestamp
               }.WithReferenceIdentifier("NTSN");

        #endregion

        #region Sealed(Spoil)

        /// <summary>
        /// The lie, spoiled in the given way before it is sealed: authentic to the last octet.
        /// </summary>
        public IEnumerable<ScriptedDatagram> Sealed(Action<RawNtpPacket> Spoil)
        {

            var packet = Lying();

            Spoil(packet);

            return [ new ScriptedDatagram(Write(packet)) ];

        }

        #endregion

        #region Write(Packet, ...)

        /// <summary>
        /// The octets of a response as RFC 8915 § 5.7 has a server form it: the Unique Identifier
        /// echoed, then the authenticator with the new cookies encrypted in it - one for the cookie
        /// spent and one for each placeholder. Without NTS in the request, the header alone.
        /// </summary>
        /// <param name="Packet">The response without extension fields; it is changed.</param>
        /// <param name="Key">The key to seal it under, by default the server-to-client key.</param>
        /// <param name="Identifier">The Unique Identifier, by default the request's.</param>
        /// <param name="Cookies">How many cookies, by default as many as were asked for.</param>
        /// <param name="AfterAuthenticator">Fields after the authenticator, which it does not cover.</param>
        public Byte[] Write(RawNtpPacket                     Packet,
                            Byte[]?                          Key                 = null,
                            Byte[]?                          Identifier          = null,
                            Int32?                           Cookies             = null,
                            IEnumerable<RawExtensionField>?  AfterAuthenticator  = null)
        {

            if (Keys is null)
                return RawNtpWriter.Write(Packet);

            Packet.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(Identifier ?? Request.UniqueIdentifier!));

            RawNtsExtensionFields.AppendAuthenticator(
                Packet,
                Key ?? Keys.S2CKey,
                Enumerable.Range(0, Cookies ?? 1 + Request.CountOfType(RawExtensionFieldTypes.NTSCookiePlaceholder)).
                           Select(_ => RawNtsExtensionFields.NtsCookie(Server.NewCookie(Keys)))
            );

            Packet.ExtensionFields.AddRange(AfterAuthenticator ?? []);

            return RawNtpWriter.Write(Packet);

        }

        #endregion

        #region Plain(Packet, WithIdentifier = false)

        /// <summary>
        /// The octets of a response that nobody sealed.
        /// </summary>
        /// <param name="Packet">The response without extension fields; it is changed.</param>
        /// <param name="WithIdentifier">Whether to echo the Unique Identifier.</param>
        public Byte[] Plain(RawNtpPacket Packet, Boolean WithIdentifier = false)
        {

            if (WithIdentifier && Request.UniqueIdentifier is Byte[] identifier)
                Packet.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(identifier));

            return RawNtpWriter.Write(Packet);

        }

        #endregion

    }

}
