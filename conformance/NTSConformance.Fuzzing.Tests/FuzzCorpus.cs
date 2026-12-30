using System.Buffers.Binary;
using System.Collections.Concurrent;

using NTSConformance.Core;
using NTSConformance.Core.Fuzzing;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// The valid messages the fuzz tests start from, the same octets in every run: keys, nonces,
    /// identifiers and times are fixed, and the cookies are sealed by this suite's own AES-SIV, as
    /// Norn draws a new nonce for each.
    /// </summary>
    internal static class FuzzCorpus
    {

        #region Keys, identifiers and layouts

        public  const UInt64           MasterKeyId  = 7;

        public  static readonly Byte[] C2SKey       = Octets(0x20, 32);
        public  static readonly Byte[] S2CKey       = Octets(0x80, 32);
        public  static readonly Byte[] UniqueId     = Octets(0x40, 32);

        private static readonly Byte[] Nonce        = Octets(0x01, 16);

        public  static readonly MasterKey MasterKey = new (Id:         MasterKeyId,
                                                           Value:      Octets(0xA0, 32),
                                                           NotBefore:  DateTimeOffset.FromUnixTimeSeconds(1_600_000_000),
                                                           NotAfter:   DateTimeOffset.FromUnixTimeSeconds(4_000_000_000));

        public  static readonly ConcurrentDictionary<UInt64, MasterKey> MasterKeys = new ([ new (MasterKeyId, MasterKey) ]);


        public static readonly TlvLayout NtpV4 = new (Start:               48,
                                                      LengthCountsHeader:  true,
                                                      PaddedToFour:        true,
                                                      Types:               [ 0x0104, 0x0204, 0x0304, 0x0404, 0xFF00, 0xFF01, 0xFF02, 0xFFFF, 0x0002 ]);

        public static readonly TlvLayout NtpV5 = new (Start:               48,
                                                      LengthCountsHeader:  true,
                                                      PaddedToFour:        true,
                                                      Types:               [ 0x0104, 0x0204, 0x0304, 0x0404, 0xFF00, 0xFF01, 0xFF02, 0xF5FF,
                                                                             0xF501, 0xF502, 0xF503, 0xF504, 0xF505, 0xF506, 0xF507, 0xF508, 0xF509, 0xF50A, 0xF50B ]);


        /// <summary>
        /// As many octets as asked for, counted up from the first.
        /// </summary>
        public static Byte[] Octets(Byte first, Int32 count)
            => [ .. Enumerable.Range(0, count).Select(i => (Byte) (first + i)) ];

        #endregion

        #region Cookies

        /// <summary>
        /// The body of a cookie, as Norn lays it out: the time, the algorithm, both keys, and for a
        /// protocol other than NTPv4 its id.
        /// </summary>
        public static Byte[] CookieBody(UInt16   nextProtocol   = 0,
                                        UInt16   aeadAlgorithm  = 15,
                                        Byte[]?  c2sKey         = null,
                                        Byte[]?  s2cKey         = null)
        {

            var head = new Byte[10];
            BinaryPrimitives.WriteUInt64BigEndian(head,           1_800_000_000);
            BinaryPrimitives.WriteUInt16BigEndian(head.AsSpan(8), aeadAlgorithm);

            return Bytes.Concat(head,
                                c2sKey ?? C2SKey,
                                s2cKey ?? S2CKey,
                                nextProtocol == 0 ? [] : [ (Byte) (nextProtocol >> 8), (Byte) nextProtocol ]);

        }

        /// <summary>
        /// The given body, sealed under the master key.
        /// </summary>
        public static Byte[] Seal(Byte[] cookieBody)
        {

            var header = new Byte[10];
            var nonce  = Octets(0x60, 32);

            BinaryPrimitives.WriteUInt64BigEndian(header,           MasterKeyId);
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(8), (UInt16) (16 + cookieBody.Length));

            return Bytes.Concat(header,
                                nonce,
                                new RawAesSiv(MasterKey.Value).Encrypt([ header ], nonce, cookieBody));

        }

        /// <summary>
        /// A sealed cookie, padded to a multiple of 4 as an extension field carries it.
        /// </summary>
        public static Byte[] Cookie(UInt16 nextProtocol = 0)
            => Padded(Seal(CookieBody(nextProtocol)));

        private static Byte[] Padded(Byte[] octets)
            => Bytes.Concat(octets, new Byte[-octets.Length & 3]);

        #endregion

        #region NTPv4

        private static RawNtpPacket V4(Byte mode, params RawExtensionField[] fields)
        {

            var packet = new RawNtpPacket {
                             Version             = 4,
                             Mode                = mode,
                             Stratum             = (Byte) (mode == RawNtpMode.Client ? 0 : 2),
                             Poll                = 6,
                             Precision           = -20,
                             RootDelay           = 0x0000_0123,
                             RootDispersion      = 0x0000_0456,
                             ReferenceTimestamp  = 0xEC00_0000_0000_0000,
                             OriginTimestamp     = mode == RawNtpMode.Client ? 0 : 0xEC00_0001_1111_1111,
                             ReceiveTimestamp    = mode == RawNtpMode.Client ? 0 : 0xEC00_0001_2222_2222,
                             TransmitTimestamp   = 0xEC00_0001_3333_3333
                         };

            packet.ExtensionFields.AddRange(fields);

            return packet;

        }

        private static Byte[] Authenticated(RawNtpPacket packet, Byte[] key, params RawExtensionField[] encrypted)
        {
            RawNtsExtensionFields.AppendAuthenticator(packet, key, encrypted, Nonce);
            return RawNtpWriter.Write(packet);
        }

        /// <summary>
        /// The message with Additional Padding (RFC 8915 § 5.6) in the authenticator it ends with,
        /// whose length counts it. Behind the authenticator nothing is authenticated any more, so
        /// the message is as authentic as before - as long as the padding is zero.
        /// </summary>
        public static Byte[] WithAdditionalPadding(Byte[] message, Int32 authenticatorOffset, Int32 padding)
        {

            var padded = Bytes.Concat(message, new Byte[padding]);

            BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(authenticatorOffset + 2),
                                                  (UInt16) (message.Length + padding - authenticatorOffset));

            return padded;

        }

        private static RawExtensionField Debug(Int32 length)
            => RawExtensionField.Create(RawExtensionFieldTypes.Debug, [ .. Enumerable.Range(0, length).Select(i => (Byte) ('a' + i % 26)) ]);


        public static readonly Byte[][] V4Requests = [

            RawNtpWriter.Write(V4(RawNtpMode.Client)),

            RawNtpWriter.Write(V4(RawNtpMode.Client, Debug(32))),

            Authenticated(V4(RawNtpMode.Client,
                             RawNtsExtensionFields.UniqueIdentifier(UniqueId),
                             RawNtsExtensionFields.NtsCookie(Cookie())),
                          C2SKey),

            Authenticated(V4(RawNtpMode.Client,
                             RawNtsExtensionFields.UniqueIdentifier(UniqueId),
                             RawExtensionField.Create(RawExtensionFieldTypes.NornRequestSignedResponse, [ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ]),
                             RawNtsExtensionFields.NtsCookie(Cookie()),
                             RawNtsExtensionFields.NtsCookiePlaceholder(Cookie().Length),
                             RawNtsExtensionFields.NtsCookiePlaceholder(Cookie().Length)),
                          C2SKey),

            // A cookie of NTPv5, with keys that would fit: not to be taken for one of NTPv4.
            Authenticated(V4(RawNtpMode.Client,
                             RawNtsExtensionFields.UniqueIdentifier(UniqueId),
                             RawNtsExtensionFields.NtsCookie(Cookie(0x8001))),
                          C2SKey)

        ];


        public static readonly Byte[][] V4Responses = [

            RawNtpWriter.Write(V4(RawNtpMode.Server)),

            Authenticated(V4(RawNtpMode.Server,
                             RawNtsExtensionFields.UniqueIdentifier(UniqueId)),
                          S2CKey,
                          RawNtsExtensionFields.NtsCookie(Cookie()),
                          RawNtsExtensionFields.NtsCookie(Cookie())),

            Authenticated(V4(RawNtpMode.Server,
                             RawNtsExtensionFields.UniqueIdentifier(UniqueId),
                             RawExtensionField.Create(RawExtensionFieldTypes.NornSignedResponseAnnounce, [ 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ])),
                          S2CKey,
                          RawNtsExtensionFields.NtsCookie(Cookie()),
                          Debug(24)),

            // The header and the Unique Identifier are 48 and 36 octets.
            WithAdditionalPadding(Authenticated(V4(RawNtpMode.Server,
                                                   RawNtsExtensionFields.UniqueIdentifier(UniqueId)),
                                                S2CKey,
                                                RawNtsExtensionFields.NtsCookie(Cookie())),
                                  48 + 36,
                                  16),

            RawNtpWriter.Write(V4(RawNtpMode.Server,
                                  RawNtsExtensionFields.UniqueIdentifier(UniqueId),
                                  RawExtensionField.Create(RawExtensionFieldTypes.NornSignedResponse, Bytes.Concat([ 0, 1, 0, 64 ], Octets(0x10, 64)))))

        ];

        #endregion

        #region NTPv5

        private static RawNtpV5Packet V5(Byte mode, params RawNtpV5ExtensionField[] fields)
        {

            var packet = new RawNtpV5Packet {
                             Mode          = mode,
                             Stratum       = (Byte) (mode == 3 ? 0 : 2),
                             ClientCookie  = 0x1122_3344_5566_7788
                         };

            packet.ExtensionFields.Add(RawNtpV5ExtensionField.DraftIdentification());
            packet.ExtensionFields.AddRange(fields);

            return packet;

        }

        private static Byte[] Authenticated(RawNtpV5Packet packet, Byte[] key, Byte[]? plaintext = null, params RawNtpV5ExtensionField[] after)
        {
            packet.ExtensionFields.Add(RawNtpV5Nts.Authenticator(15, key, packet.Write(), plaintext, Nonce));
            packet.ExtensionFields.AddRange(after);
            return packet.Write();
        }

        private static RawNtpV5ExtensionField V5UniqueId
            => new (RawNtpV5Nts.UniqueIdentifier, UniqueId);

        private static RawNtpV5ExtensionField V5Cookie
            => new (RawNtpV5Nts.NtsCookie, Cookie(0x8001));


        public static readonly Byte[][] V5Requests = [

            V5(3).Write(),

            V5(3,
               RawNtpV5ExtensionField.ServerInformationRequest(),
               RawNtpV5Fields.ReferenceIDsRequest(0),
               RawNtpV5Fields.ReferenceTimestampRequest(),
               RawNtpV5Fields.MonotonicReceiveTimestampRequest(),
               RawNtpV5Fields.SecondaryReceiveTimestampRequest(RawNtpV5Draft.UTC),
               RawNtpV5Fields.TimeSourcesRequest(0, 64),
               RawNtpV5Fields.Correction(),
               RawNtpV5ExtensionField.Padding(37)).Write(),

            Authenticated(V5(3, V5UniqueId, V5Cookie), C2SKey),

            Authenticated(V5(3,
                             V5UniqueId,
                             V5Cookie,
                             new (RawNtpV5Nts.NtsCookiePlaceholder, new Byte[Cookie(0x8001).Length]),
                             new (0xFF00, [ 0, 1, 0, 0 ]),
                             RawNtpV5ExtensionField.Padding(160)),
                          C2SKey,
                          after: [ RawNtpV5Fields.Correction() ]),

            // A cookie of NTPv4, with keys that would fit: not to be taken for one of NTPv5.
            Authenticated(V5(3, V5UniqueId, new (RawNtpV5Nts.NtsCookie, Cookie())), C2SKey)

        ];


        public static readonly Byte[][] V5Responses = [

            V5(4).Write(),

            V5(4,
               new (RawNtpV5Draft.ReferenceIDsResponse, Octets(0x01, 64)),
               new (RawNtpV5Draft.TimeSourcesResponse, [ 0x80, 1, 1, 4, 192, 0, 2, 1, 0x40, 0, 3, 4, (Byte) 'P', (Byte) 'T', (Byte) 'B', 0 ])).Write(),

            Authenticated(V5(4, V5UniqueId),
                          S2CKey,
                          RawNtsExtensionFields.EncodeField(RawNtsExtensionFields.NtsCookie(Cookie(0x8001)))),

            // The header, the Draft Identification and the Unique Identifier are 48, 28 and 36 octets.
            WithAdditionalPadding(Authenticated(V5(4, V5UniqueId), S2CKey),
                                  48 + 28 + 36,
                                  16)

        ];

        #endregion

    }

}
