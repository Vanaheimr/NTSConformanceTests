using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace NTSConformance.Core.RawRoughtime
{

    /// <summary>
    /// Independent RFC 10049 Roughtime wire constants, codec, cryptography, client and adversarial
    /// scripted server. Shares zero protocol or helper code with <c>Norn.Roughtime</c> so any
    /// disagreement between the two is genuine conformance evidence.
    /// </summary>
    public static class RawRoughtimeConstants
    {

        public const UInt64  Magic                = 0x4D49544847554F52UL; // "ROUGHTIM" LE
        public const Int32   HeaderSize           = 12;
        public const Int32   MinUdpMessageBytes   = 1024;
        public const Int32   HashSize             = 32;
        public const Int32   NonceSize            = 32;

        // IANA Roughtime Tags (RFC 10049 § 12.3), ascending uint32 LE values.
        public const UInt32  TagSIG               = 0x00474953U;
        public const UInt32  TagVER               = 0x00524556U;
        public const UInt32  TagSRV               = 0x00565253U;
        public const UInt32  TagNONC              = 0x434E4F4EU;
        public const UInt32  TagDELE              = 0x454C4544U;
        public const UInt32  TagTYPE              = 0x45505954U;
        public const UInt32  TagPATH              = 0x48544150U;
        public const UInt32  TagRADI              = 0x49444152U;
        public const UInt32  TagPUBK              = 0x4B425550U;
        public const UInt32  TagMIDP              = 0x5044494DU;
        public const UInt32  TagSREP              = 0x50455253U;
        public const UInt32  TagVERS              = 0x53524556U;
        public const UInt32  TagMINT              = 0x544E494DU;
        public const UInt32  TagROOT              = 0x544F4F52U;
        public const UInt32  TagCERT              = 0x54524543U;
        public const UInt32  TagMAXT              = 0x5458414DU;
        public const UInt32  TagINDX              = 0x58444E49U;
        public const UInt32  TagZZZZ              = 0x5A5A5A5AU;

        // Version IDs: RFC 10049 v1 + Vanaheimr private-use crypto-agile suites.
        public const UInt32  VerV1_Ed25519        = 0x00000001U;
        public const UInt32  VerEd448             = 0xC04E0001U;
        public const UInt32  VerMLDsa44           = 0xC04E0011U;
        public const UInt32  VerMLDsa65           = 0xC04E0012U;
        public const UInt32  VerMLDsa87           = 0xC04E0013U;
        public const UInt32  VerHybridEd25519     = 0xC04E0021U;
        public const UInt32  VerHybridEd448       = 0xC04E0022U;
        public const UInt32  VerSlhDsaSha2_128s   = 0xC04E0031U;

        public static readonly Byte[]  RfcDelegationContext       = Encoding.ASCII.GetBytes("Roughtime v1 delegation signature\0");
        public static readonly Byte[]  RfcResponseContext         = Encoding.ASCII.GetBytes("Roughtime v1 response signature\0");
        public static readonly Byte[]  AppendixBDelegationContext = Encoding.ASCII.GetBytes("RoughTime v1 delegation signature\0");
        public static readonly Byte[]  AppendixBResponseContext   = Encoding.ASCII.GetBytes("RoughTime v1 response signature\0");

        public static Boolean TryParseSuiteName(String Name, out UInt32 VersionId)
        {
            switch (Name.Trim().ToLowerInvariant())
            {
                case "ed25519":            VersionId = VerV1_Ed25519;      return true;
                case "ed448":              VersionId = VerEd448;           return true;
                case "ml-dsa-44":          VersionId = VerMLDsa44;         return true;
                case "ml-dsa-65":          VersionId = VerMLDsa65;         return true;
                case "ml-dsa-87":          VersionId = VerMLDsa87;         return true;
                case "ed25519+ml-dsa-65":  VersionId = VerHybridEd25519;   return true;
                case "ed448+ml-dsa-87":    VersionId = VerHybridEd448;     return true;
                case "slh-dsa-sha2-128s":  VersionId = VerSlhDsaSha2_128s; return true;
                default:                   VersionId = 0;                  return false;
            }
        }

        public static String SuiteNameFor(UInt32 VersionId)
            => VersionId switch
               {
                   VerV1_Ed25519      => "ed25519",
                   VerEd448           => "ed448",
                   VerMLDsa44         => "ml-dsa-44",
                   VerMLDsa65         => "ml-dsa-65",
                   VerMLDsa87         => "ml-dsa-87",
                   VerHybridEd25519   => "ed25519+ml-dsa-65",
                   VerHybridEd448     => "ed448+ml-dsa-87",
                   VerSlhDsaSha2_128s => "slh-dsa-sha2-128s",
                   _                  => $"0x{VersionId:X8}"
               };

        public static Boolean IsPostQuantum(UInt32 VersionId)
            => VersionId is not (VerV1_Ed25519 or VerEd448);

    }


    public enum RawRoughtimeTransport
    {
        Udp,
        Tcp
    }


    /// <summary>
    /// Independent RFC 10049 § 4 / § 5 wire encoder and strict parser, plus raw encoders capable
    /// of intentionally violating tag ordering or alignment for adversarial tests.
    /// </summary>
    public static class RawRoughtimeWire
    {

        public static Byte[] UInt32Le(UInt32 Value)
        {
            var b = new Byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(b, Value);
            return b;
        }

        public static Byte[] UInt64Le(UInt64 Value)
        {
            var b = new Byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(b, Value);
            return b;
        }

        public static Byte[] UInt32ListLe(params UInt32[] Values)
        {
            var b = new Byte[Values.Length * 4];
            for (var i = 0; i < Values.Length; i++)
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(i * 4, 4), Values[i]);
            return b;
        }

        public static Byte[] Pad4(ReadOnlySpan<Byte> Raw, Byte PadByte = 0x00)
        {
            var aligned = (Raw.Length + 3) & ~3;
            if (aligned == Raw.Length)
                return Raw.ToArray();
            var result = new Byte[aligned];
            Raw.CopyTo(result);
            for (var i = Raw.Length; i < aligned; i++)
                result[i] = PadByte;
            return result;
        }

        /// <summary>
        /// Encode a compliant RFC 10049 § 4 message (automatically sorted by ascending uint32 tag).
        /// </summary>
        public static Byte[] EncodeMessage(IEnumerable<(UInt32 Tag, Byte[] Value)> Entries)
        {
            var sorted = Entries.OrderBy(e => e.Tag).ToArray();
            return EncodeMessageRaw(sorted);
        }

        /// <summary>
        /// Encode a message in the EXACT order given (allowing intentionally unsorted or duplicate
        /// tags for negative parser tests).
        /// </summary>
        public static Byte[] EncodeMessageRaw(IReadOnlyList<(UInt32 Tag, Byte[] Value)> Entries)
        {
            var n         = Entries.Count;
            var headerLen = 4 + 4 * Math.Max(0, n - 1) + 4 * n;
            var valuesLen = 0;
            for (var i = 0; i < n; i++)
                valuesLen += Entries[i].Value.Length;

            var output = new Byte[headerLen + valuesLen];
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(0, 4), (UInt32) n);

            var offPos   = 4;
            var tagPos   = 4 + 4 * Math.Max(0, n - 1);
            var valPos   = headerLen;
            var running  = 0;

            for (var i = 0; i < n; i++)
            {
                if (i > 0)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(offPos, 4), (UInt32) running);
                    offPos += 4;
                }
                BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(tagPos, 4), Entries[i].Tag);
                tagPos += 4;

                Entries[i].Value.CopyTo(output, valPos);
                valPos  += Entries[i].Value.Length;
                running += Entries[i].Value.Length;
            }

            return output;
        }

        public static Byte[] WrapPacket(ReadOnlySpan<Byte> MessageBytes)
        {
            var pkt = new Byte[RawRoughtimeConstants.HeaderSize + MessageBytes.Length];
            BinaryPrimitives.WriteUInt64LittleEndian(pkt.AsSpan(0, 8), RawRoughtimeConstants.Magic);
            BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(8, 4), (UInt32) MessageBytes.Length);
            MessageBytes.CopyTo(pkt.AsSpan(RawRoughtimeConstants.HeaderSize));
            return pkt;
        }

        public static Boolean TryUnwrapPacket(ReadOnlySpan<Byte> Packet, out Byte[] MessageBytes, out String? Error)
        {
            MessageBytes = [];
            Error        = null;

            if (Packet.Length < RawRoughtimeConstants.HeaderSize)
            {
                Error = $"Packet too short ({Packet.Length} B).";
                return false;
            }

            var magic = BinaryPrimitives.ReadUInt64LittleEndian(Packet[..8]);
            if (magic != RawRoughtimeConstants.Magic)
            {
                Error = $"Bad magic 0x{magic:X16}.";
                return false;
            }

            var declaredLen = BinaryPrimitives.ReadUInt32LittleEndian(Packet.Slice(8, 4));
            if (declaredLen != (UInt32) (Packet.Length - RawRoughtimeConstants.HeaderSize))
            {
                Error = $"Declared length {declaredLen} != actual {Packet.Length - RawRoughtimeConstants.HeaderSize}.";
                return false;
            }

            MessageBytes = Packet[RawRoughtimeConstants.HeaderSize..].ToArray();
            return true;
        }

        public static Boolean TryParseMessage(ReadOnlySpan<Byte> Data, out Dictionary<UInt32, Byte[]> Tags, out String? Error)
        {
            Tags  = new Dictionary<UInt32, Byte[]>();
            Error = null;

            if (Data.Length < 8)
            {
                Error = "Message shorter than 8 bytes.";
                return false;
            }

            var numTags = BinaryPrimitives.ReadUInt32LittleEndian(Data[..4]);
            if (numTags == 0 || numTags > 1024)
            {
                Error = $"Invalid tag count {numTags}.";
                return false;
            }

            var n         = (Int32) numTags;
            var headerLen = 4L + 4L * (n - 1) + 4L * n;
            if (headerLen > Data.Length)
            {
                Error = "Message truncated in header.";
                return false;
            }

            var dataLen = Data.Length - (Int32) headerLen;
            var offsets = new Int32[n + 1];
            offsets[0]  = 0;
            offsets[n]  = dataLen;

            for (var i = 1; i < n; i++)
            {
                var off = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(4 + 4 * (i - 1), 4));
                if ((off & 3) != 0 || off > (UInt32) dataLen || (Int32) off < offsets[i - 1])
                {
                    Error = $"Invalid offset {off} at index {i}.";
                    return false;
                }
                offsets[i] = (Int32) off;
            }

            var tagBase = 4 + 4 * (n - 1);
            UInt32 prevTag = 0;

            for (var i = 0; i < n; i++)
            {
                var tag = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(tagBase + 4 * i, 4));
                if (i > 0 && tag <= prevTag)
                {
                    Error = $"Tags not strictly ascending: 0x{tag:X8} after 0x{prevTag:X8}.";
                    return false;
                }
                prevTag = tag;

                var start = (Int32) headerLen + offsets[i];
                var len   = offsets[i + 1] - offsets[i];
                Tags[tag] = Data.Slice(start, len).ToArray();
            }

            return true;
        }

        public static async Task<Byte[]> ExchangeUdpAsync(IPAddress Address, Int32 Port, Byte[] RequestPacket, TimeSpan Timeout, CancellationToken CancellationToken = default)
        {
            using var udp = new UdpClient(Address.AddressFamily);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            cts.CancelAfter(Timeout);

            var endpoint = new IPEndPoint(Address, Port);
            await udp.SendAsync(RequestPacket, endpoint, cts.Token).ConfigureAwait(false);
            var received = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
            return received.Buffer;
        }

        public static async Task<Byte[]> ExchangeTcpAsync(IPAddress Address, Int32 Port, Byte[] RequestPacket, TimeSpan Timeout, CancellationToken CancellationToken = default)
        {
            using var tcp = new TcpClient(Address.AddressFamily);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            cts.CancelAfter(Timeout);

            await tcp.ConnectAsync(Address, Port, cts.Token).ConfigureAwait(false);
            using var stream = tcp.GetStream();
            await stream.WriteAsync(RequestPacket, cts.Token).ConfigureAwait(false);
            await stream.FlushAsync(cts.Token).ConfigureAwait(false);

            var header = new Byte[RawRoughtimeConstants.HeaderSize];
            await ReadExactAsync(stream, header, cts.Token).ConfigureAwait(false);

            var declaredLen = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
            if (declaredLen > 65536)
                throw new InvalidDataException($"TCP response too large ({declaredLen} B).");

            var full = new Byte[RawRoughtimeConstants.HeaderSize + declaredLen];
            header.CopyTo(full, 0);
            await ReadExactAsync(stream, full.AsMemory(RawRoughtimeConstants.HeaderSize, (Int32) declaredLen), cts.Token).ConfigureAwait(false);
            return full;
        }

        public static async Task ReadExactAsync(Stream Stream, Memory<Byte> Buffer, CancellationToken CancellationToken)
        {
            var offset = 0;
            while (offset < Buffer.Length)
            {
                var read = await Stream.ReadAsync(Buffer[offset..], CancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new EndOfStreamException($"Stream closed after {offset}/{Buffer.Length} bytes.");
                offset += read;
            }
        }

    }


    /// <summary>
    /// Independent RFC 10049 cryptography &amp; Merkle tree implementation (SHA-512/256 + Ed25519,
    /// Ed448, ML-DSA-44/65/87, hybrids and SLH-DSA-SHA2-128s).
    /// </summary>
    public static class RawRoughtimeCrypto
    {

        public static Byte[] Hash(ReadOnlySpan<Byte> Data)
        {
            Span<Byte> full = stackalloc Byte[64];
            SHA512.HashData(Data, full);
            return full[..RawRoughtimeConstants.HashSize].ToArray();
        }

        public static Byte[] ServerId(ReadOnlySpan<Byte> LongTermPublicKey)
        {
            var buf = new Byte[1 + LongTermPublicKey.Length];
            buf[0]  = 0xFF;
            LongTermPublicKey.CopyTo(buf.AsSpan(1));
            return Hash(buf);
        }

        public static Byte[] HashLeaf(ReadOnlySpan<Byte> FullRequestPacket)
        {
            var buf = new Byte[1 + FullRequestPacket.Length];
            buf[0]  = 0x00;
            FullRequestPacket.CopyTo(buf.AsSpan(1));
            return Hash(buf);
        }

        public static Byte[] HashNode(ReadOnlySpan<Byte> Left, ReadOnlySpan<Byte> Right)
        {
            Span<Byte> buf = stackalloc Byte[65];
            buf[0] = 0x01;
            Left.CopyTo(buf.Slice(1, 32));
            Right.CopyTo(buf.Slice(33, 32));
            return Hash(buf);
        }

        public static Byte[] ChainedNonce(ReadOnlySpan<Byte> PrevResponsePacket, ReadOnlySpan<Byte> Rand)
        {
            var buf = new Byte[PrevResponsePacket.Length + Rand.Length];
            PrevResponsePacket.CopyTo(buf);
            Rand.CopyTo(buf.AsSpan(PrevResponsePacket.Length));
            return Hash(buf);
        }

        public static Boolean VerifyMerklePath(ReadOnlySpan<Byte> RequestPacket, UInt32 Indx, ReadOnlySpan<Byte> Path, ReadOnlySpan<Byte> ExpectedRoot)
        {
            if (ExpectedRoot.Length != 32 || (Path.Length % 32) != 0)
                return false;

            var steps = Path.Length / 32;
            if (steps > 32)
                return false;

            var h   = HashLeaf(RequestPacket);
            var idx = Indx;

            for (var i = 0; i < steps; i++)
            {
                var sibling = Path.Slice(i * 32, 32);
                h = (idx & 1) == 0 ? HashNode(h, sibling) : HashNode(sibling, h);
                idx >>= 1;
            }

            if (idx != 0)
                return false;

            return CryptographicOperations.FixedTimeEquals(h, ExpectedRoot);
        }

        public static (Byte[] PublicKey, Byte[] PrivateKey) GenerateKeyPair(UInt32 VersionId)
        {
            var rng = new SecureRandom();
            switch (VersionId)
            {
                case RawRoughtimeConstants.VerV1_Ed25519:
                {
                    var sk = new Ed25519PrivateKeyParameters(rng);
                    return (sk.GeneratePublicKey().GetEncoded(), sk.GetEncoded());
                }
                case RawRoughtimeConstants.VerEd448:
                {
                    var sk = new Ed448PrivateKeyParameters(rng);
                    return (sk.GeneratePublicKey().GetEncoded(), sk.GetEncoded());
                }
                case RawRoughtimeConstants.VerMLDsa44:
                    return GenerateMLDsa(MLDsaParameters.ml_dsa_44, rng);
                case RawRoughtimeConstants.VerMLDsa65:
                    return GenerateMLDsa(MLDsaParameters.ml_dsa_65, rng);
                case RawRoughtimeConstants.VerMLDsa87:
                    return GenerateMLDsa(MLDsaParameters.ml_dsa_87, rng);
                case RawRoughtimeConstants.VerHybridEd25519:
                {
                    var c = GenerateKeyPair(RawRoughtimeConstants.VerV1_Ed25519);
                    var p = GenerateKeyPair(RawRoughtimeConstants.VerMLDsa65);
                    return ([ .. c.PublicKey, .. p.PublicKey ], [ .. c.PrivateKey, .. p.PrivateKey ]);
                }
                case RawRoughtimeConstants.VerHybridEd448:
                {
                    var c = GenerateKeyPair(RawRoughtimeConstants.VerEd448);
                    var p = GenerateKeyPair(RawRoughtimeConstants.VerMLDsa87);
                    return ([ .. c.PublicKey, .. p.PublicKey ], [ .. c.PrivateKey, .. p.PrivateKey ]);
                }
                case RawRoughtimeConstants.VerSlhDsaSha2_128s:
                {
                    var gen = new SlhDsaKeyPairGenerator();
                    gen.Init(new SlhDsaKeyGenerationParameters(rng, SlhDsaParameters.slh_dsa_sha2_128s));
                    var kp = gen.GenerateKeyPair();
                    return (((SlhDsaPublicKeyParameters) kp.Public).GetEncoded(),
                            ((SlhDsaPrivateKeyParameters) kp.Private).GetEncoded());
                }
                default:
                    throw new ArgumentOutOfRangeException(nameof(VersionId), $"Unknown version 0x{VersionId:X8}");
            }
        }

        private static (Byte[] PublicKey, Byte[] PrivateKey) GenerateMLDsa(MLDsaParameters Params, SecureRandom Rng)
        {
            var gen = new MLDsaKeyPairGenerator();
            gen.Init(new MLDsaKeyGenerationParameters(Rng, Params));
            var kp = gen.GenerateKeyPair();
            return (((MLDsaPublicKeyParameters) kp.Public).GetEncoded(),
                    ((MLDsaPrivateKeyParameters) kp.Private).GetEncoded());
        }

        public static (Byte[] DelegationContext, Byte[] ResponseContext) ContextsFor(UInt32 VersionId, Boolean UseAppendixBCasing = false)
            => VersionId == RawRoughtimeConstants.VerV1_Ed25519
                   ? UseAppendixBCasing
                         ? (RawRoughtimeConstants.AppendixBDelegationContext, RawRoughtimeConstants.AppendixBResponseContext)
                         : (RawRoughtimeConstants.RfcDelegationContext,       RawRoughtimeConstants.RfcResponseContext)
                   : (Encoding.ASCII.GetBytes($"Roughtime 0x{VersionId:X8} delegation signature\0"),
                      Encoding.ASCII.GetBytes($"Roughtime 0x{VersionId:X8} response signature\0"));

        public static (Int32 PublicKeySize, Int32 SignatureSize) SizesFor(UInt32 VersionId)
            => VersionId switch
               {
                   RawRoughtimeConstants.VerV1_Ed25519      => (32,           64),
                   RawRoughtimeConstants.VerEd448           => (57,           114),
                   RawRoughtimeConstants.VerMLDsa44         => (1312,         2420),
                   RawRoughtimeConstants.VerMLDsa65         => (1952,         3309),
                   RawRoughtimeConstants.VerMLDsa87         => (2592,         4627),
                   RawRoughtimeConstants.VerHybridEd25519   => (32 + 1952,    64 + 3309),
                   RawRoughtimeConstants.VerHybridEd448     => (57 + 2592,    114 + 4627),
                   RawRoughtimeConstants.VerSlhDsaSha2_128s => (32,           7856),
                   _ => throw new ArgumentOutOfRangeException(nameof(VersionId))
               };

        public static Byte[] Sign(UInt32 VersionId, ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
        {
            switch (VersionId)
            {
                case RawRoughtimeConstants.VerV1_Ed25519:
                {
                    var signer = new Ed25519Signer();
                    signer.Init(true, new Ed25519PrivateKeyParameters(PrivateKey));
                    signer.BlockUpdate(Context);
                    signer.BlockUpdate(Payload);
                    return signer.GenerateSignature();
                }
                case RawRoughtimeConstants.VerEd448:
                {
                    var signer = new Ed448Signer([]);
                    signer.Init(true, new Ed448PrivateKeyParameters(PrivateKey));
                    signer.BlockUpdate(Context);
                    signer.BlockUpdate(Payload);
                    return signer.GenerateSignature();
                }
                case RawRoughtimeConstants.VerMLDsa44:
                    return SignMLDsa(MLDsaParameters.ml_dsa_44, PrivateKey, Context, Payload);
                case RawRoughtimeConstants.VerMLDsa65:
                    return SignMLDsa(MLDsaParameters.ml_dsa_65, PrivateKey, Context, Payload);
                case RawRoughtimeConstants.VerMLDsa87:
                    return SignMLDsa(MLDsaParameters.ml_dsa_87, PrivateKey, Context, Payload);
                case RawRoughtimeConstants.VerHybridEd25519:
                {
                    var s1 = Sign(RawRoughtimeConstants.VerV1_Ed25519, PrivateKey[..32], Context, Payload);
                    var s2 = Sign(RawRoughtimeConstants.VerMLDsa65,    PrivateKey[32..], Context, Payload);
                    return [ .. s1, .. s2 ];
                }
                case RawRoughtimeConstants.VerHybridEd448:
                {
                    var s1 = Sign(RawRoughtimeConstants.VerEd448,   PrivateKey[..57], Context, Payload);
                    var s2 = Sign(RawRoughtimeConstants.VerMLDsa87, PrivateKey[57..], Context, Payload);
                    return [ .. s1, .. s2 ];
                }
                case RawRoughtimeConstants.VerSlhDsaSha2_128s:
                {
                    var signer = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: true);
                    signer.Init(true, SlhDsaPrivateKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, PrivateKey.ToArray()));
                    signer.BlockUpdate(Context);
                    signer.BlockUpdate(Payload);
                    return signer.GenerateSignature();
                }
                default:
                    throw new ArgumentOutOfRangeException(nameof(VersionId));
            }
        }

        private static Byte[] SignMLDsa(MLDsaParameters Params, ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
        {
            var signer = new MLDsaSigner(Params, deterministic: true);
            signer.Init(true, MLDsaPrivateKeyParameters.FromEncoding(Params, PrivateKey.ToArray()));
            signer.BlockUpdate(Context);
            signer.BlockUpdate(Payload);
            return signer.GenerateSignature();
        }

        public static Boolean Verify(UInt32 VersionId, ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
        {
            try
            {
                switch (VersionId)
                {
                    case RawRoughtimeConstants.VerV1_Ed25519:
                    {
                        var verifier = new Ed25519Signer();
                        verifier.Init(false, new Ed25519PublicKeyParameters(PublicKey));
                        verifier.BlockUpdate(Context);
                        verifier.BlockUpdate(Payload);
                        return verifier.VerifySignature(Signature.ToArray());
                    }
                    case RawRoughtimeConstants.VerEd448:
                    {
                        var verifier = new Ed448Signer([]);
                        verifier.Init(false, new Ed448PublicKeyParameters(PublicKey));
                        verifier.BlockUpdate(Context);
                        verifier.BlockUpdate(Payload);
                        return verifier.VerifySignature(Signature.ToArray());
                    }
                    case RawRoughtimeConstants.VerMLDsa44:
                        return VerifyMLDsa(MLDsaParameters.ml_dsa_44, PublicKey, Context, Payload, Signature);
                    case RawRoughtimeConstants.VerMLDsa65:
                        return VerifyMLDsa(MLDsaParameters.ml_dsa_65, PublicKey, Context, Payload, Signature);
                    case RawRoughtimeConstants.VerMLDsa87:
                        return VerifyMLDsa(MLDsaParameters.ml_dsa_87, PublicKey, Context, Payload, Signature);
                    case RawRoughtimeConstants.VerHybridEd25519:
                        return Verify(RawRoughtimeConstants.VerV1_Ed25519, PublicKey[..32], Context, Payload, Signature[..64]) &&
                               Verify(RawRoughtimeConstants.VerMLDsa65,    PublicKey[32..], Context, Payload, Signature[64..]);
                    case RawRoughtimeConstants.VerHybridEd448:
                        return Verify(RawRoughtimeConstants.VerEd448,   PublicKey[..57], Context, Payload, Signature[..114]) &&
                               Verify(RawRoughtimeConstants.VerMLDsa87, PublicKey[57..], Context, Payload, Signature[114..]);
                    case RawRoughtimeConstants.VerSlhDsaSha2_128s:
                    {
                        var verifier = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: true);
                        verifier.Init(false, SlhDsaPublicKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, PublicKey.ToArray()));
                        verifier.BlockUpdate(Context);
                        verifier.BlockUpdate(Payload);
                        return verifier.VerifySignature(Signature.ToArray());
                    }
                    default:
                        return false;
                }
            }
            catch
            {
                return false;
            }
        }

        private static Boolean VerifyMLDsa(MLDsaParameters Params, ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
        {
            var verifier = new MLDsaSigner(Params, deterministic: true);
            verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(Params, PublicKey.ToArray()));
            verifier.BlockUpdate(Context);
            verifier.BlockUpdate(Payload);
            return verifier.VerifySignature(Signature.ToArray());
        }

    }


    /// <summary>
    /// Deliberate adversarial mutations that <see cref="ScriptedRoughtimeServer"/> can inject into
    /// RFC 10049 responses to test client validation thoroughly.
    /// </summary>
    public enum RoughtimeFault
    {
        None,
        WrongResponseType,
        WrongEchoedNonce,
        UnofferedVersionInSrep,
        NegotiatedVerMissingFromVers,
        RadiusZero,
        MidpointBeforeMint,
        MidpointAfterMaxt,
        CorruptDelegationSignature,
        CorruptResponseSignature,
        CorruptMerkleRoot,
        NonZeroUnusedIndxBits,
        NonZeroAlignmentPadByte,
        ExtraUnknownGreaseTag,
        AppendixBCapitalTContext
    }


    /// <summary>
    /// Independent UDP + TCP scripted Roughtime server for testing Norn's <c>RoughtimeClient</c>
    /// against both compliant responses and targeted RFC 10049 violations.
    /// </summary>
    public sealed class ScriptedRoughtimeServer : IAsyncDisposable
    {

        private readonly UInt32                    versionId;
        private readonly Byte[]                    rootPub;
        private readonly Byte[]                    rootPriv;
        private readonly Byte[]                    onlinePub;
        private readonly Byte[]                    onlinePriv;
        private readonly TimeSpan                  clockOffset;
        private readonly RoughtimeFault            fault;
        private readonly Socket?                   udpSocket;
        private readonly Socket?                   tcpSocket;
        private readonly CancellationTokenSource   cts = new ();
        private readonly Task?                     udpTask;
        private readonly Task?                     tcpTask;

        public UInt32  VersionId  => versionId;
        public Byte[]  PublicKey  => (Byte[]) rootPub.Clone();
        public Int32   UdpPort    { get; }
        public Int32   TcpPort    { get; }


        public ScriptedRoughtimeServer(UInt32          VersionId    = RawRoughtimeConstants.VerV1_Ed25519,
                                       RoughtimeFault  Fault        = RoughtimeFault.None,
                                       TimeSpan?       ClockOffset  = null,
                                       Boolean         EnableUdp    = true,
                                       Boolean         EnableTcp    = true)
        {

            versionId   = VersionId;
            fault       = Fault;
            clockOffset = ClockOffset ?? TimeSpan.Zero;

            (rootPub,   rootPriv)   = RawRoughtimeCrypto.GenerateKeyPair(VersionId);
            (onlinePub, onlinePriv) = RawRoughtimeCrypto.GenerateKeyPair(VersionId);

            if (EnableUdp)
            {
                udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                udpSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                UdpPort = ((IPEndPoint) udpSocket.LocalEndPoint!).Port;
                udpTask = Task.Run(() => RunUdpAsync(udpSocket, cts.Token));
            }

            if (EnableTcp)
            {
                tcpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                tcpSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                tcpSocket.Listen(32);
                TcpPort = ((IPEndPoint) tcpSocket.LocalEndPoint!).Port;
                tcpTask = Task.Run(() => RunTcpAsync(tcpSocket, cts.Token));
            }

        }


        private async Task RunUdpAsync(Socket Sock, CancellationToken Ct)
        {
            var buf = new Byte[65536];
            while (!Ct.IsCancellationRequested)
            {
                try
                {
                    var res = await Sock.ReceiveFromAsync(buf, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), Ct).ConfigureAwait(false);
                    var req = buf.AsSpan(0, res.ReceivedBytes).ToArray();
                    var rep = BuildResponse(req);
                    if (rep is not null)
                        await Sock.SendToAsync(rep, SocketFlags.None, res.RemoteEndPoint, Ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException)    { break; }
                catch (SocketException)            { if (Ct.IsCancellationRequested) break; }
            }
        }

        private async Task RunTcpAsync(Socket Listener, CancellationToken Ct)
        {
            while (!Ct.IsCancellationRequested)
            {
                try
                {
                    var client = await Listener.AcceptAsync(Ct).ConfigureAwait(false);
                    _ = Task.Run(() => HandleTcpClientAsync(client, Ct), Ct);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException)    { break; }
                catch (SocketException)            { if (Ct.IsCancellationRequested) break; }
            }
        }

        private async Task HandleTcpClientAsync(Socket Client, CancellationToken Ct)
        {
            using (Client)
            using (var stream = new NetworkStream(Client, ownsSocket: false))
            {
                try
                {
                    var header = new Byte[RawRoughtimeConstants.HeaderSize];
                    await RawRoughtimeWire.ReadExactAsync(stream, header, Ct).ConfigureAwait(false);
                    var len = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
                    if (len > 65536) return;
                    var req = new Byte[RawRoughtimeConstants.HeaderSize + len];
                    header.CopyTo(req, 0);
                    await RawRoughtimeWire.ReadExactAsync(stream, req.AsMemory(RawRoughtimeConstants.HeaderSize, (Int32) len), Ct).ConfigureAwait(false);

                    var rep = BuildResponse(req);
                    if (rep is not null)
                    {
                        await stream.WriteAsync(rep, Ct).ConfigureAwait(false);
                        await stream.FlushAsync(Ct).ConfigureAwait(false);
                    }
                }
                catch { }
            }
        }

        public Byte[]? BuildResponse(Byte[] RequestPacket)
        {
            if (!RawRoughtimeWire.TryUnwrapPacket(RequestPacket, out var reqBody, out _))
                return null;
            if (!RawRoughtimeWire.TryParseMessage(reqBody, out var reqTags, out _))
                return null;
            if (!reqTags.TryGetValue(RawRoughtimeConstants.TagNONC, out var nonce) || nonce.Length != 32)
                return null;

            var nowUnix = (UInt64) Math.Max(10000L, (DateTimeOffset.UtcNow + clockOffset).ToUnixTimeSeconds());
            var mint    = nowUnix - 3600;
            var maxt    = nowUnix + 3600;
            var midp    = fault switch
                          {
                              RoughtimeFault.MidpointBeforeMint => mint - 10,
                              RoughtimeFault.MidpointAfterMaxt  => maxt + 10,
                              _                                 => nowUnix
                          };

            var radi = fault == RoughtimeFault.RadiusZero ? 0U : 3U;
            var ver  = fault == RoughtimeFault.UnofferedVersionInSrep ? 0x00000099U : versionId;
            var vers = fault == RoughtimeFault.NegotiatedVerMissingFromVers
                           ? RawRoughtimeWire.UInt32ListLe(versionId + 1)
                           : RawRoughtimeWire.UInt32ListLe(ver);

            var root = RawRoughtimeCrypto.HashLeaf(RequestPacket);
            if (fault == RoughtimeFault.CorruptMerkleRoot)
                root[0] ^= 0xFF;

            var (deleCtx, respCtx) = RawRoughtimeCrypto.ContextsFor(
                                         versionId,
                                         UseAppendixBCasing: fault == RoughtimeFault.AppendixBCapitalTContext
                                     );

            var padByte  = fault == RoughtimeFault.NonZeroAlignmentPadByte ? (Byte) 0x01 : (Byte) 0x00;
            var pubkWire = RawRoughtimeWire.Pad4(onlinePub, padByte);

            var deleBytes = RawRoughtimeWire.EncodeMessage([
                                (RawRoughtimeConstants.TagPUBK, pubkWire),
                                (RawRoughtimeConstants.TagMINT, RawRoughtimeWire.UInt64Le(mint)),
                                (RawRoughtimeConstants.TagMAXT, RawRoughtimeWire.UInt64Le(maxt))
                            ]);

            var deleSigRaw = RawRoughtimeCrypto.Sign(versionId, rootPriv, deleCtx, deleBytes);
            if (fault == RoughtimeFault.CorruptDelegationSignature)
                deleSigRaw[0] ^= 0x55;
            var deleSigWire = RawRoughtimeWire.Pad4(deleSigRaw, padByte);

            var certBytes = RawRoughtimeWire.EncodeMessage([
                                (RawRoughtimeConstants.TagSIG,  deleSigWire),
                                (RawRoughtimeConstants.TagDELE, deleBytes)
                            ]);

            var srepBytes = RawRoughtimeWire.EncodeMessage([
                                (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32Le(ver)),
                                (RawRoughtimeConstants.TagRADI, RawRoughtimeWire.UInt32Le(radi)),
                                (RawRoughtimeConstants.TagMIDP, RawRoughtimeWire.UInt64Le(midp)),
                                (RawRoughtimeConstants.TagVERS, vers),
                                (RawRoughtimeConstants.TagROOT, root)
                            ]);

            var respSigRaw = RawRoughtimeCrypto.Sign(versionId, onlinePriv, respCtx, srepBytes);
            if (fault == RoughtimeFault.CorruptResponseSignature)
                respSigRaw[0] ^= 0xAA;
            var respSigWire = RawRoughtimeWire.Pad4(respSigRaw, padByte);

            var echoedNonce = (Byte[]) nonce.Clone();
            if (fault == RoughtimeFault.WrongEchoedNonce)
                echoedNonce[0] ^= 0x01;

            var respType = fault == RoughtimeFault.WrongResponseType ? 0U : 1U;
            var indx     = fault == RoughtimeFault.NonZeroUnusedIndxBits ? 1U : 0U;

            var topEntries = new List<(UInt32 Tag, Byte[] Value)>
            {
                (RawRoughtimeConstants.TagSIG,  respSigWire),
                (RawRoughtimeConstants.TagNONC, echoedNonce),
                (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(respType)),
                (RawRoughtimeConstants.TagPATH, []),
                (RawRoughtimeConstants.TagSREP, srepBytes),
                (RawRoughtimeConstants.TagCERT, certBytes),
                (RawRoughtimeConstants.TagINDX, RawRoughtimeWire.UInt32Le(indx))
            };

            if (fault == RoughtimeFault.ExtraUnknownGreaseTag)
                topEntries.Add((0x58585858U, [ 0xDE, 0xAD, 0xBE, 0xEF ])); // "XXXX" grease tag

            return RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage(topEntries));
        }

        public async ValueTask DisposeAsync()
        {
            await cts.CancelAsync().ConfigureAwait(false);
            try { udpSocket?.Close(); udpSocket?.Dispose(); } catch { }
            try { tcpSocket?.Close(); tcpSocket?.Dispose(); } catch { }
            try { if (udpTask is not null) await udpTask.ConfigureAwait(false); } catch { }
            try { if (tcpTask is not null) await tcpTask.ConfigureAwait(false); } catch { }
            cts.Dispose();
        }

    }

}
