using System.Buffers.Binary;
using System.Security.Cryptography;

namespace NTSConformance.Core.RawNtp
{

    /// <summary>
    /// Signed responses in NTPv4, as the white paper "Secure Time Synchronization" § 2.3 specifies
    /// them, written and read by this suite alone: the request (0xFF00), the announcement (0xFF01)
    /// and the signature (0xFF02) as extension fields of RFC 7822.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The white paper gives the three fields and what they carry, and their framing in NTPv5; their
    /// framing in NTPv4 is Norn's, and is written here as Norn writes it: the request and the
    /// announcement 16 octets of value each - the key id and zeros, the first octet 0x80 or 0 and
    /// zeros - and the signature the key id, the length of the signature in two octets, and the
    /// signature, padded to a multiple of 4.
    /// </para>
    /// <para>
    /// An NTPv4 response need not be as long as its request, and so the second response is simply
    /// the first, octet for octet, with the signature field after it: the signature is over the whole
    /// first response, NTS authenticator included, and nothing may come after it.
    /// </para>
    /// </remarks>
    public static class RawNtpSignedResponse
    {

        #region Codepoints

        /// <summary>The Signed Response Request: the id of the key, then zeros.</summary>
        public const UInt16 Request           = RawExtensionFieldTypes.NornRequestSignedResponse;

        /// <summary>The Signed Response Announcement: 0x80 where a second response follows, 0 where none does, then zeros.</summary>
        public const UInt16 Announcement      = RawExtensionFieldTypes.NornSignedResponseAnnounce;

        /// <summary>The Signed Response: the id of the key, the length of the signature, the signature.</summary>
        public const UInt16 Signature         = RawExtensionFieldTypes.NornSignedResponse;

        /// <summary>The key id that asks for no key in particular.</summary>
        public const UInt16 AnyKey            = 0;

        /// <summary>The octets of the request and of the announcement after their header, as Norn writes them.</summary>
        public const Int32  ValueLength       = 16;

        /// <summary>The octets of the signature field around its signature: header, key id, length.</summary>
        public const Int32  SignatureOverhead = 8;

        #endregion

        #region Fields

        /// <summary>
        /// The request field for the given key id; where it is the <paramref name="Last"/> field of
        /// a packet, 28 octets long, as RFC 7822 § 7.5.1.4 has the last field of a packet without a
        /// MAC be - 20 octets there are a legacy MAC to a reader of NTPv4.
        /// </summary>
        public static RawExtensionField RequestField(UInt16 KeyId, Boolean Last = false)
        {

            var value = new Byte[Last ? 28 - 4 : ValueLength];

            BinaryPrimitives.WriteUInt16BigEndian(value, KeyId);

            return new RawExtensionField(Request, value);

        }

        /// <summary>
        /// The announcement, for a scripted server; 28 octets long where it is the
        /// <paramref name="Last"/> field of a packet, as <see cref="RequestField"/>.
        /// </summary>
        public static RawExtensionField AnnouncementField(Boolean Scheduled, Boolean Last = false)
        {

            var value = new Byte[Last ? 28 - 4 : ValueLength];

            value[0] = (Byte) (Scheduled ? 0x80 : 0x00);

            return new RawExtensionField(Announcement, value);

        }

        /// <summary>
        /// The signature field of the given key and signature.
        /// </summary>
        public static RawExtensionField SignatureField(UInt16 KeyId, Byte[] SignatureOctets)
        {

            var value = new Byte[4 + SignatureOctets.Length];

            BinaryPrimitives.WriteUInt16BigEndian(value,           KeyId);
            BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(2), (UInt16) SignatureOctets.Length);
            SignatureOctets.CopyTo(value, 4);

            return new RawExtensionField(Signature, value);

        }

        /// <summary>
        /// The key id a request field asks for, or null where its value is too short to name one.
        /// </summary>
        public static UInt16? KeyIdOf(RawExtensionField RequestField)
            => RequestField.Value.Length >= 2
                   ? BinaryPrimitives.ReadUInt16BigEndian(RequestField.Value)
                   : null;

        /// <summary>
        /// Whether an announcement says that a second response follows.
        /// </summary>
        public static Boolean IsScheduled(RawExtensionField AnnouncementField)
            => AnnouncementField.Value.Length >= 1 && AnnouncementField.Value[0] == 0x80;

        #endregion

        #region The second response

        /// <summary>
        /// What a second response says: the key it names, and its signature.
        /// </summary>
        public sealed record SecondResponse(UInt16  KeyId,
                                            Byte[]  Signature,
                                            Int32   SignatureFieldLength);

        /// <summary>
        /// Read a second response against the first: the first one, octet for octet, then one
        /// signature field to the end, its padding zero.
        /// </summary>
        public static Boolean TryReadSecondResponse(Byte[]               Second,
                                                    Byte[]               First,
                                                    out SecondResponse?  Response,
                                                    out String?          Error)
        {

            Response = null;

            if (Second.Length < First.Length + SignatureOverhead)
            {
                Error = $"{Second.Length} octets are too short for the {First.Length} of the first response and a signature field";
                return false;
            }

            if (!Second.AsSpan(0, First.Length).SequenceEqual(First))
            {
                Error = "it does not begin with the first response";
                return false;
            }

            var offset  = First.Length;
            var type    = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(offset));
            var length  = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(offset + 2));

            if (type != Signature)
            {
                Error = $"the field after the first response is 0x{type:X4}, not the signature";
                return false;
            }

            if (offset + length != Second.Length)
            {
                Error = $"the signature field of {length} octets does not end the {Second.Length} octets of the second response";
                return false;
            }

            var keyId            = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(offset + 4));
            var signatureLength  = BinaryPrimitives.ReadUInt16BigEndian(Second.AsSpan(offset + 6));

            if (((SignatureOverhead + signatureLength + 3) & ~3) != length)
            {
                Error = $"the signature field of {length} octets says its signature is {signatureLength} long";
                return false;
            }

            if (!Second.AsSpan(offset + SignatureOverhead + signatureLength).ToArray().All(octet => octet == 0))
            {
                Error = "the padding of the signature field is not zero";
                return false;
            }

            Response = new SecondResponse(keyId,
                                          Second[(offset + SignatureOverhead)..(offset + SignatureOverhead + signatureLength)],
                                          length);
            Error    = null;
            return true;

        }

        /// <summary>
        /// A second response to the given first one, for a scripted server: the first, then the
        /// signature of the given key over it.
        /// </summary>
        public static Byte[] Build(Byte[]                 First,
                                   UInt16                 KeyId,
                                   ECDsa                  PrivateKey,
                                   HashAlgorithmName      Hash,
                                   Func<Byte[], Byte[]>?  ChangeSignature = null)
        {

            var signature = PrivateKey.SignData(First, Hash, DSASignatureFormat.Rfc3279DerSequence);

            if (ChangeSignature is not null)
                signature = ChangeSignature(signature);

            return [ .. First, .. RawNtsExtensionFields.EncodeField(SignatureField(KeyId, signature)) ];

        }

        #endregion

    }

}
