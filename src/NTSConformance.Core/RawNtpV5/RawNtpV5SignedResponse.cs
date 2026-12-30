using System.Buffers.Binary;
using System.Security.Cryptography;

using NTSConformance.Core.RawNtsKe;

namespace NTSConformance.Core.RawNtpV5
{

    /// <summary>
    /// Signed responses in NTPv5, as the white paper "Secure Time Synchronization" § 2.3 "In
    /// NTPv5" specifies them, written and read by this suite alone: the request, the announcement
    /// and the signature of NTPv4 under the same field types, framed as the extension fields of
    /// draft-ietf-ntp-ntpv5-10 § 7.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A response of NTPv5 is as long as its request (§ 10), and so is the second, signed one: the
    /// client reserves the room of the signature with a Padding field after the request field and
    /// before its NTS authenticator, the server puts that room after the authenticator of the first
    /// response as Padding, and the second response is the first up to the end of its
    /// authenticator, then the signature field, then Padding up to the length of the request. The
    /// signature is over the octets before the signature field.
    /// </para>
    /// <para>
    /// The room is the white paper's: 8 octets and an ECDSA signature in DER of two integers of the
    /// length of the curve's order, each with one octet more for the sign, rounded up to a multiple
    /// of 4 - 80 octets for P-256, 112 for P-384 and 152 for P-521.
    /// </para>
    /// </remarks>
    public static class RawNtpV5SignedResponse
    {

        #region Codepoints

        /// <summary>The Signed Response Request: the id of the key, then two octets of zero.</summary>
        public const UInt16 Request       = 0xFF00;

        /// <summary>The Signed Response Announcement: 0x80 where a second response follows, 0 where none does, then three octets of zero.</summary>
        public const UInt16 Announcement  = 0xFF01;

        /// <summary>The Signed Response: the id of the key, the length of the signature, the signature.</summary>
        public const UInt16 Signature     = 0xFF02;

        /// <summary>The key id that asks for no key in particular.</summary>
        public const UInt16 AnyKey        = 0;

        /// <summary>The octets of the signature field around its signature: header, key id, length.</summary>
        public const Int32  SignatureOverhead = 8;

        #endregion

        #region The room

        /// <summary>
        /// The longest an ECDSA signature in DER on a curve whose order is the given number of
        /// octets long can be: a SEQUENCE of two INTEGERs, each of the order's length and one octet
        /// more where its top bit is set.
        /// </summary>
        public static Int32 MaximumDerSignatureLength(Int32 OrderLength)
        {

            var integer  = 2 + OrderLength + 1;
            var content  = 2 * integer;

            return content + (content < 128 ? 2 : 3);

        }

        /// <summary>
        /// The room the client reserves for a key on the given curve, as the length of the Padding
        /// field, header included.
        /// </summary>
        public static Int32 Room(String EllipticCurve)
            => (SignatureOverhead + MaximumDerSignatureLength(RawNtsPublicKey.OrderLength(EllipticCurve)) + 3) & ~3;

        #endregion

        #region The request

        /// <summary>
        /// The request field for the given key id.
        /// </summary>
        public static RawNtpV5ExtensionField RequestField(UInt16 KeyId)
        {

            var data = new Byte[4];

            BinaryPrimitives.WriteUInt16BigEndian(data, KeyId);

            return new RawNtpV5ExtensionField(Request, data);

        }

        /// <summary>
        /// A Padding field of the given room, header included.
        /// </summary>
        public static RawNtpV5ExtensionField RoomField(Int32 Room)
            => RawNtpV5ExtensionField.Padding(Room - 4);

        /// <summary>
        /// A client request that asks for a response signed with the given key, with the given room
        /// reserved after the request field - or none, for <paramref name="Room"/> 0.
        /// </summary>
        public static RawNtpV5Packet ClientRequest(UInt16 KeyId, Int32 Room, UInt16 Flags = 0)
        {

            var request = RawNtpV5Packet.ClientRequest(Flags: Flags);

            request.ExtensionFields.Add(RequestField(KeyId));

            if (Room > 0)
                request.ExtensionFields.Add(RoomField(Room));

            return request;

        }

        #endregion

        #region The announcement

        /// <summary>
        /// The announcement, for a scripted server.
        /// </summary>
        public static RawNtpV5ExtensionField AnnouncementField(Boolean Scheduled)
            => new (Announcement, [ (Byte) (Scheduled ? 0x80 : 0x00), 0, 0, 0 ]);

        #endregion

        #region The second response

        /// <summary>
        /// What a second response says: the key it names, its signature, the octets the signature
        /// is over, and the Padding after it.
        /// </summary>
        public sealed record SecondResponse(UInt16   KeyId,
                                            Byte[]   Signature,
                                            Byte[]   Prefix,
                                            Int32    SignatureFieldLength,
                                            Int32    PaddingLength);

        /// <summary>
        /// Where the authenticator of the given response ends: what the signature is over.
        /// </summary>
        public static Int32 PrefixLength(RawNtpV5Packet Response, Int32 AuthenticatorIndex)
            => RawNtpV5Nts.OffsetOf(Response, AuthenticatorIndex + 1);

        /// <summary>
        /// Read a second response against the first as the white paper lays it out: the first one
        /// up to the end of its authenticator, octet for octet, then the signature field, then one
        /// Padding field up to the end, or nothing.
        /// </summary>
        public static Boolean TryReadSecondResponse(Byte[]               Second,
                                                    Byte[]               First,
                                                    Int32                PrefixLength,
                                                    out SecondResponse?  Response,
                                                    out String?          Error)
        {

            Response = null;

            if (Second.Length < PrefixLength + SignatureOverhead)
            {
                Error = $"{Second.Length} octets are too short for the {PrefixLength} of the first response and a signature field";
                return false;
            }

            if (!Second.AsSpan(0, PrefixLength).SequenceEqual(First.AsSpan(0, PrefixLength)))
            {
                Error = "it does not begin with the first response up to the end of its authenticator";
                return false;
            }

            var type    = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(PrefixLength));
            var length  = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(PrefixLength + 2));

            if (type != Signature)
            {
                Error = $"the field after the authenticator is 0x{type:X4}, not the signature";
                return false;
            }

            if (length < SignatureOverhead || PrefixLength + length > Second.Length)
            {
                Error = $"the signature field says it is {length} octets long";
                return false;
            }

            var keyId            = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(PrefixLength + 4));
            var signatureLength  = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(PrefixLength + 6));

            if (signatureLength != length - SignatureOverhead)
            {
                Error = $"the signature field of {length} octets says its signature is {signatureLength} long";
                return false;
            }

            var paddedLength  = (length + 3) & ~3;

            if (!Second.AsSpan(PrefixLength + length, paddedLength - length).ToArray().All(octet => octet == 0))
            {
                Error = "the padding of the signature field is not zero";
                return false;
            }

            var rest          = Second.Length - PrefixLength - paddedLength;

            if (rest > 0)
            {

                var restType    = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(PrefixLength + paddedLength));
                var restLength  = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(PrefixLength + paddedLength + 2));

                if (restType != RawNtpV5Draft.Padding || restLength != rest)
                {
                    Error = $"after the signature field come {rest} octets that are not one Padding field to the end (0x{restType:X4}, length {restLength})";
                    return false;
                }

            }

            Response = new SecondResponse(keyId,
                                          Second[(PrefixLength + SignatureOverhead)..(PrefixLength + length)],
                                          Second[..PrefixLength],
                                          length,
                                          rest);
            Error    = null;
            return true;

        }

        /// <summary>
        /// A second response to the given first one, for a scripted server: the first up to
        /// <paramref name="PrefixLength"/>, the signature of the given key over that, Padding up to
        /// <paramref name="Length"/>.
        /// </summary>
        public static Byte[] Build(Byte[]               First,
                                   Int32                PrefixLength,
                                   UInt16               KeyId,
                                   ECDsa                PrivateKey,
                                   HashAlgorithmName    Hash,
                                   Int32                Length,
                                   Func<Byte[], Byte[]>? ChangeSignature = null)
        {

            var prefix     = First[..PrefixLength];
            var signature  = PrivateKey.SignData(prefix, Hash, DSASignatureFormat.Rfc3279DerSequence);

            if (ChangeSignature is not null)
                signature = ChangeSignature(signature);

            var data = new Byte[4 + signature.Length];

            BinaryPrimitives.WriteUInt16BigEndian(data,           KeyId);
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(2), (UInt16) signature.Length);
            signature.CopyTo(data, 4);

            var field     = new RawNtpV5ExtensionField(Signature, data);
            var second    = new Byte[Length];
            var padding   = Length - PrefixLength - field.PaddedLength;

            prefix.CopyTo(second, 0);
            WriteField(field, second.AsSpan(PrefixLength));

            if (padding > 0)
                WriteField(RawNtpV5ExtensionField.Padding(padding - 4), second.AsSpan(PrefixLength + field.PaddedLength));

            return second;

        }

        private static void WriteField(RawNtpV5ExtensionField Field, Span<Byte> Target)
        {
            BinaryPrimitives.WriteUInt16BigEndian(Target,          Field.Type);
            BinaryPrimitives.WriteUInt16BigEndian(Target[2..],     (UInt16) Field.Length);
            Field.Data.CopyTo(Target[4..]);
        }

        #endregion

    }

}
