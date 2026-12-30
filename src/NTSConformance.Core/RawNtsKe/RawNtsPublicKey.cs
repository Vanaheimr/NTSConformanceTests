using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace NTSConformance.Core.RawNtsKe
{

    /// <summary>
    /// The body of Norn's NTS Public Key record (0x4E01), as the white paper "Secure Time
    /// Synchronization" § 2.3 lists what it carries - the id of the key, the key itself, its
    /// elliptic curve and signature algorithm, and the time it is valid from and until - laid out as
    /// Norn writes it: the id and the length of the key in two octets each, the key as an
    /// uncompressed point, the names of the curve and of the algorithm in ASCII, each after an octet
    /// of its length, and notBefore and notAfter in seconds of the Unix time, eight octets each, 0
    /// for none.
    /// </summary>
    /// <remarks>
    /// Read and written by this suite alone, and checked with .NET's ECDSA rather than with
    /// BouncyCastle, which Norn signs and verifies with: a signature that verifies here is one that
    /// another implementation of ECDSA takes, too.
    /// </remarks>
    public sealed record RawNtsPublicKey(UInt16           Id,
                                         Byte[]           Point,
                                         String           EllipticCurve,
                                         String           SignatureAlgorithm,
                                         DateTimeOffset?  NotBefore  = null,
                                         DateTimeOffset?  NotAfter   = null)
    {

        #region TryParse(Body, out PublicKey, out Error)

        public static Boolean TryParse(Byte[] Body, out RawNtsPublicKey? PublicKey, out String? Error)
        {

            PublicKey = null;

            if (Body.Length < 4)
            {
                Error = $"{Body.Length} octets are too short for the id and the length of the key";
                return false;
            }

            var id      = BinaryPrimitives.ReadUInt16BigEndian(Body);
            var length  = BinaryPrimitives.ReadUInt16BigEndian(Body.AsSpan(2));
            var offset  = 4 + length;

            if (offset > Body.Length)
            {
                Error = $"a key of {length} octets does not fit a body of {Body.Length}";
                return false;
            }

            if (!TryReadName(Body, ref offset, out var curve) ||
                !TryReadName(Body, ref offset, out var algorithm))
            {
                Error = "the name of the curve or of the algorithm does not fit the body";
                return false;
            }

            if (Body.Length - offset != 16)
            {
                Error = $"{Body.Length - offset} octets for notBefore and notAfter, not 16";
                return false;
            }

            PublicKey = new RawNtsPublicKey(id,
                                            Body[4..(4 + length)],
                                            curve!,
                                            algorithm!,
                                            Timestamp(BinaryPrimitives.ReadInt64BigEndian(Body.AsSpan(offset))),
                                            Timestamp(BinaryPrimitives.ReadInt64BigEndian(Body.AsSpan(offset + 8))));
            Error     = null;
            return true;

        }

        private static Boolean TryReadName(Byte[] Body, ref Int32 Offset, out String? Name)
        {

            Name = null;

            if (Offset >= Body.Length || Offset + 1 + Body[Offset] > Body.Length)
                return false;

            Name    = Encoding.ASCII.GetString(Body, Offset + 1, Body[Offset]);
            Offset += 1 + Body[Offset];

            return true;

        }

        private static DateTimeOffset? Timestamp(Int64 Seconds)
            => Seconds == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(Seconds);

        #endregion

        #region Encode()

        /// <summary>
        /// The record body, for a key exchange of this suite's making.
        /// </summary>
        public Byte[] Encode()
        {

            var curve      = Encoding.ASCII.GetBytes(EllipticCurve);
            var algorithm  = Encoding.ASCII.GetBytes(SignatureAlgorithm);
            var body       = new Byte[4 + Point.Length + 1 + curve.Length + 1 + algorithm.Length + 16];

            BinaryPrimitives.WriteUInt16BigEndian(body,             Id);
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(2),   (UInt16) Point.Length);
            Point.CopyTo(body, 4);

            var offset = 4 + Point.Length;

            body[offset++] = (Byte) curve.Length;
            curve.CopyTo(body, offset);
            offset += curve.Length;

            body[offset++] = (Byte) algorithm.Length;
            algorithm.CopyTo(body, offset);
            offset += algorithm.Length;

            BinaryPrimitives.WriteInt64BigEndian(body.AsSpan(offset),     NotBefore?.ToUnixTimeSeconds() ?? 0);
            BinaryPrimitives.WriteInt64BigEndian(body.AsSpan(offset + 8), NotAfter?. ToUnixTimeSeconds() ?? 0);

            return body;

        }

        public RawNtsKeRecord ToRecord()
            => new (false, RawNtsKeRecordTypes.NornPublicKey, Encode());

        #endregion

        #region The curves and algorithms, for .NET

        /// <summary>
        /// The curve of the given SEC 2 name, or null for one this suite does not know.
        /// </summary>
        public static ECCurve? CurveOf(String EllipticCurve)

            => EllipticCurve switch {
                   "secp256r1" => ECCurve.NamedCurves.nistP256,
                   "secp384r1" => ECCurve.NamedCurves.nistP384,
                   "secp521r1" => ECCurve.NamedCurves.nistP521,
                   _           => null
               };

        /// <summary>
        /// The hash of a BouncyCastle-style algorithm name such as "SHA-256withECDSA".
        /// </summary>
        public static HashAlgorithmName? HashOf(String SignatureAlgorithm)

            => SignatureAlgorithm.ToUpperInvariant().Replace("-", "") switch {
                   "SHA256WITHECDSA" => HashAlgorithmName.SHA256,
                   "SHA384WITHECDSA" => HashAlgorithmName.SHA384,
                   "SHA512WITHECDSA" => HashAlgorithmName.SHA512,
                   _                 => null
               };

        /// <summary>
        /// The length of the order of the given curve in octets: 32, 48 and 66.
        /// </summary>
        public static Int32 OrderLength(String EllipticCurve)

            => EllipticCurve switch {
                   "secp256r1" => 32,
                   "secp384r1" => 48,
                   "secp521r1" => 66,
                   _           => throw new ArgumentException($"unknown curve {EllipticCurve}", nameof(EllipticCurve))
               };

        #endregion

        #region Verify(Data, Signature, out Error)

        /// <summary>
        /// Whether the given signature, an ECDSA signature in DER, is this key's over the given
        /// octets.
        /// </summary>
        public Boolean Verify(ReadOnlySpan<Byte> Data, Byte[] Signature, out String? Error)
        {

            if (CurveOf(EllipticCurve) is not ECCurve curve)
            {
                Error = $"the curve {EllipticCurve} is not one this suite knows";
                return false;
            }

            if (HashOf(SignatureAlgorithm) is not HashAlgorithmName hash)
            {
                Error = $"the algorithm {SignatureAlgorithm} is not one this suite knows";
                return false;
            }

            if (Point.Length < 3 || Point[0] != 0x04 || (Point.Length - 1) % 2 != 0)
            {
                Error = $"the key of {Point.Length} octets is no uncompressed point";
                return false;
            }

            var half = (Point.Length - 1) / 2;

            try
            {

                using var ecdsa = ECDsa.Create(new ECParameters {
                                                   Curve = curve,
                                                   Q     = new ECPoint { X = Point[1..(1 + half)], Y = Point[(1 + half)..] }
                                               });

                if (ecdsa.VerifyData(Data, Signature, hash, DSASignatureFormat.Rfc3279DerSequence))
                {
                    Error = null;
                    return true;
                }

                Error = "the signature does not verify";
                return false;

            }
            catch (CryptographicException e)
            {
                Error = $"the key or the signature is not one: {e.Message}";
                return false;
            }

        }

        #endregion

        #region Generate(Id, EllipticCurve, ...)

        /// <summary>
        /// A key of this suite's own, for a scripted server to sign with: the public key, and the
        /// ECDSA object that holds the private one.
        /// </summary>
        public static (RawNtsPublicKey PublicKey, ECDsa PrivateKey) Generate(UInt16           Id,
                                                                             String           EllipticCurve  = "secp256r1",
                                                                             DateTimeOffset?  NotBefore      = null,
                                                                             DateTimeOffset?  NotAfter       = null)
        {

            var ecdsa      = ECDsa.Create(CurveOf(EllipticCurve) ?? throw new ArgumentException($"unknown curve {EllipticCurve}", nameof(EllipticCurve)));
            var q          = ecdsa.ExportParameters(false).Q;
            var algorithm  = OrderLength(EllipticCurve) switch {
                                 > 48 => "SHA-512withECDSA",
                                 > 32 => "SHA-384withECDSA",
                                 _    => "SHA-256withECDSA"
                             };

            return (new RawNtsPublicKey(Id, [ 0x04, .. q.X!, .. q.Y! ], EllipticCurve, algorithm, NotBefore, NotAfter),
                    ecdsa);

        }

        #endregion

    }

}
