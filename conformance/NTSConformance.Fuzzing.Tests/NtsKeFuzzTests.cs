using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fuzzing;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTS.NTSKERecords;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// The parsers of NTS-KE and what is carried in its records, and the framings of NTP over a
    /// stream: over TLS and over SSH.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Fuzz)]
    public class NtsKeFuzzTests
    {

        #region Corpus

        private static readonly TlvLayout Records = new (Start:               0,
                                                         LengthCountsHeader:  false,
                                                         PaddedToFour:        false,
                                                         Types:               [ 0x8000, 0x8001, 0x8002, 0x8003, 0x8004, 0x0004, 0x0005, 0x0006, 0x0007,
                                                                                0x0400, 0x4001, 0x4E00, 0x4E01, 0xCE02 ]);

        private static readonly Byte[] PublicKeyRecord
            = new RawNtsPublicKey(1,
                                  Bytes.Concat([ 0x04 ], FuzzCorpus.Octets(0x10, 64)),
                                  "secp256r1",
                                  "SHA-256withECDSA",
                                  DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
                                  DateTimeOffset.FromUnixTimeSeconds(1_900_000_000)).Encode();

        private static readonly Byte[][] Messages = [

            RawNtsKeCodec.ClientRequest(),

            RawNtsKeCodec.Encode([
                RawNtsKeRecord.NextProtocolNegotiation(RawNtsKeNextProtocols.Ntpv5Draft, RawNtsKeNextProtocols.Ntpv4),
                RawNtsKeRecord.AeadAlgorithmNegotiation(30, 15),
                RawNtsKeRecord.CompliantAes128GcmSivExporterContext(),
                RawNtsKeRecord.SshKeyBinding(RawSshKeyBinding.RequestBody(1, 2)),
                new (false, RawNtsKeRecordTypes.NornRequestPublicKey, []),
                RawNtsKeRecord.EndOfMessage()
            ]),

            RawNtsKeCodec.Encode([
                RawNtsKeRecord.NextProtocolNegotiation(RawNtsKeNextProtocols.Ntpv4),
                RawNtsKeRecord.AeadAlgorithmNegotiation(15),
                RawNtsKeRecord.NewCookieForNtpv4(FuzzCorpus.Cookie()),
                RawNtsKeRecord.NewCookieForNtpv4(FuzzCorpus.Cookie()),
                RawNtsKeRecord.EndOfMessage()
            ]),

            RawNtsKeCodec.Encode([
                RawNtsKeRecord.NextProtocolNegotiation(RawNtsKeNextProtocols.Ntpv4),
                RawNtsKeRecord.AeadAlgorithmNegotiation(15),
                RawNtsKeRecord.Ntpv4ServerNegotiation("time.example.org"),
                RawNtsKeRecord.Ntpv4PortNegotiation(123),
                new (false, RawNtsKeRecordTypes.NornPublicKey, PublicKeyRecord),
                RawNtsKeRecord.NewCookieForNtpv4(FuzzCorpus.Cookie()),
                RawNtsKeRecord.EndOfMessage()
            ])

        ];

        #endregion


        #region AMessage_IsReadAsTheReferenceReadsIt_OrRefused()

        [Test]
        public void AMessage_IsReadAsTheReferenceReadsIt_OrRefused()
        {

            var valid      = 0;

            var statistics = FuzzRun.Check(Messages, 60_000, input => {

                var wellFormed = RawNtsKeCodec.TryDecode(input, out var reference, out _);

                if (!NTSKE_Record.TryParse(input, out var parsed, out var errorResponse))
                {

                    Must.Hold(!String.IsNullOrEmpty(errorResponse), "A message is refused without a reason.");

                    // The reference stops at End of Message, and what is wrong may come after it.
                    Must.Hold(!wellFormed || reference!.Sum(record => 4 + record.Body.Length) < input.Length,
                              $"A well-formed message is refused: {errorResponse}");

                    return FuzzVerdict.Refused;

                }

                Must.Hold(wellFormed, "A malformed message is accepted.");

                var records = parsed.ToArray();

                Must.Hold(records.Length >= reference!.Count, "Records are missing.");

                for (var i = 0; i < reference.Count; i++)
                {
                    Must.Equal      (records[i].IsCritical,     reference[i].IsCritical, $"the critical bit of record {i}");
                    Must.Equal      ((UInt16) records[i].Type,  reference[i].RecordType, $"the type of record {i}");
                    Must.BeTheOctets(records[i].Body,           reference[i].Body,       $"the body of record {i}");
                }

                Must.BeTheOctets(records.ToByteArray(), input, "the message written again");

                foreach (var acceptNTPv5 in new[] { false, true })
                {

                    if (!NTSKERecordValidator.ValidateServerResponse(records, out var validationError, out var category, AcceptNTPv5: acceptNTPv5))
                    {
                        Must.Hold(!String.IsNullOrEmpty(validationError) && category != NTSKEErrorCategory.None, "A response is refused without a reason.");
                        continue;
                    }

                    valid++;

                    Int32 Count(UInt16 type) => records.Count(record => (UInt16) record.Type == type);

                    Must.Equal(Count(RawNtsKeRecordTypes.EndOfMessage),              1, "End of Message records");
                    Must.Equal(Count(RawNtsKeRecordTypes.NextProtocolNegotiation),   1, "Next Protocol Negotiation records");
                    Must.Equal(Count(RawNtsKeRecordTypes.AeadAlgorithmNegotiation),  1, "AEAD Algorithm Negotiation records");
                    Must.Equal(Count(RawNtsKeRecordTypes.Error),                     0, "Error records");
                    Must.Equal(Count(RawNtsKeRecordTypes.Warning),                   0, "Warning records");
                    Must.Hold (Count(RawNtsKeRecordTypes.NewCookieForNtpv4) >= 1,       "A response without a cookie is valid.");
                    Must.Hold (records[^1].Type == NTSKE_RecordTypes.EndOfMessage,      "A response that goes on after End of Message is valid.");

                    // And then the client asks it for everything it says.
                    var response = new NTSKE_Response(records, new Byte[32], new Byte[32]);

                    _ = response.AEADAlgorithm;
                    _ = response.NextProtocol;
                    _ = response.Cookies.        Count();
                    _ = response.PublicKeys.     Count();
                    _ = response.NTPv4Servers.   Count();
                    _ = response.NTPv4Ports.     Count();
                    _ = response.WarningMessages.Count();
                    _ = response.ToString();

                }

                return FuzzVerdict.Accepted;

            }, Records);

            TestContext.Out.WriteLine($"{statistics}, {valid} valid responses");

            Assert.Multiple(() => {
                Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20));
                Assert.That(valid,               Is.GreaterThan(statistics.Inputs / 100), "valid responses");
            });

        }

        #endregion

        #region TheReader_EndsAtEndOfMessage_HoweverTheOctetsArrive()

        /// <summary>
        /// A stream delivers in whatever pieces it likes. What the reader makes of a message must not
        /// depend on them, and it must not collect more than it was allowed.
        /// </summary>
        [Test]
        public void TheReader_EndsAtEndOfMessage_HoweverTheOctetsArrive()
        {

            const Int32 maxSize    = 1024;

            var         pieces     = new Random(FuzzRun.Seed);

            var         statistics = FuzzRun.Check(Messages, 20_000, input => {

                // Where the first End of Message ends, if it is there whole.
                var expected = 0;

                for (var offset = 0; expected == 0 && offset + 4 <= input.Length;)
                {

                    var next = offset + 4 + ((input[offset + 2] << 8) | input[offset + 3]);

                    if (next > input.Length)
                        break;

                    if ((input[offset] & 0x7F) == 0 && input[offset + 1] == 0)
                        expected = next;

                    offset = next;

                }

                var (message, errorMessage) = NTSKEMessageReader.ReadAsync(new PiecewiseStream(input, pieces),
                                                                           TimeSpan.FromMinutes(5),
                                                                           maxSize).GetAwaiter().GetResult();

                if (message is null)
                {
                    Must.Hold(!String.IsNullOrEmpty(errorMessage),            "The reader gives neither a message nor a reason.");
                    Must.Hold(expected == 0 || input.Length > maxSize,        $"A whole message is refused: {errorMessage}");
                    return FuzzVerdict.Refused;
                }

                Must.Hold       (expected > 0,              "The reader gives a message that never ended.");
                Must.Hold       (message.Length <= maxSize, $"The reader gives {message.Length} octets, and was allowed {maxSize}.");
                Must.BeTheOctets(message, input.AsSpan(0, expected), "the message");

                return FuzzVerdict.Accepted;

            }, Records);

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20));

        }

        #endregion

        #region APublicKey_IsReadAsTheReferenceReadsIt_OrRefused()

        [Test]
        public void APublicKey_IsReadAsTheReferenceReadsIt_OrRefused()
        {

            var statistics = FuzzRun.Check([ PublicKeyRecord ], 40_000, input => {

                if (!PublicKey.TryParse(input, out var publicKey, out var errorResponse))
                {
                    Must.Hold(publicKey is null && !String.IsNullOrEmpty(errorResponse), "A refused key comes with a reason, and without the key.");
                    return FuzzVerdict.Refused;
                }

                Must.Hold       (RawNtsPublicKey.TryParse(input, out var reference, out var error), $"A malformed key is accepted: {error}");
                Must.Equal      (publicKey.Id,                  reference!.Id,                 "the id");
                Must.BeTheOctets(publicKey.Value,               reference.Point,               "the point");
                Must.Equal      (publicKey.EllipticCurve,       reference.EllipticCurve,       "the curve");
                Must.Equal      (publicKey.SignatureAlgorithm,  reference.SignatureAlgorithm,  "the algorithm");
                Must.Equal      (publicKey.NotBefore,           reference.NotBefore,           "notBefore");
                Must.Equal      (publicKey.NotAfter,            reference.NotAfter,            "notAfter");

                _ = publicKey.ToString();

                return FuzzVerdict.Accepted;

            });

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 50, statistics.Inputs * 19 / 20));

        }

        #endregion

        #region AnSshKeyBinding_IsReadAsTheReferenceReadsIt_OrRefused()

        [Test]
        public void AnSshKeyBinding_IsReadAsTheReferenceReadsIt_OrRefused()
        {

            var layout     = Records with { Types = [ RawSshKeyBinding.MethodSshExporter, RawSshKeyBinding.MethodTransportedSecret, 0x0003 ] };
            var selections = 0;

            var statistics = FuzzRun.Check([ RawSshKeyBinding.RequestBody(1, 2),
                                             Bytes.Concat(RawSshKeyBinding.Entry(3, [ 1, 2, 3 ]), RawSshKeyBinding.RequestBody(1)),
                                             RawSshKeyBinding.ResponseBody(1, FuzzCorpus.Octets(0x10, 32)),
                                             RawSshKeyBinding.ResponseBody(2, FuzzCorpus.Octets(0x10, 32)) ], 40_000, input => {

                var record = new SSHKeyBinding(true, input);

                if (record.TryGetSelection(out var method, out var methodData, out var selectionError))
                {
                    selections++;
                    Must.BeTheOctets(RawSshKeyBinding.ResponseBody((UInt16) method, methodData), input, "the selection");
                    Must.Equal      (methodData.Length, 32,                                             "the octets of the method");
                }
                else
                    Must.Hold(!String.IsNullOrEmpty(selectionError), "A selection is refused without a reason.");

                var wellFormed = RawSshKeyBinding.TryReadRequestBody(input, out var entries, out var error);

                if (!record.TryGetOffer(out var offer, out var offerError))
                {

                    Must.Hold(!String.IsNullOrEmpty(offerError), "An offer is refused without a reason.");
                    Must.Hold(!wellFormed || entries!.Any(entry => entry.MethodId is 1 or 2 && entry.Data.Length > 0),
                              $"A well-formed offer is refused: {offerError}");

                    return FuzzVerdict.Refused;

                }

                Must.Hold (wellFormed, $"A malformed offer is accepted: {error}");
                Must.Equal(offer.Count, entries!.Count, "the number of methods");

                for (var i = 0; i < offer.Count; i++)
                {
                    Must.Equal      (offer[i].Method,  entries[i].MethodId,  $"method {i}");
                    Must.BeTheOctets(offer[i].Data,    entries[i].Data,      $"the data of method {i}");
                }

                return FuzzVerdict.Accepted;

            }, layout, MaxLength: 65535);

            TestContext.Out.WriteLine($"{statistics}, {selections} selections");

            Assert.Multiple(() => {
                Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20));
                Assert.That(selections,          Is.GreaterThan(statistics.Inputs / 100), "selections");
            });

        }

        #endregion

        #region NtpOverAStream_IsFramedTheSame_HoweverTheOctetsArrive()

        /// <summary>
        /// NTP over TLS and NTP over SSH: every message read from the stream is the octets behind its
        /// length, and the first that is none ends it.
        /// </summary>
        [Test]
        public void NtpOverAStream_IsFramedTheSame_HoweverTheOctetsArrive()
        {

            var pieces      = new Random(FuzzRun.Seed);

            static Byte[] Framed(Byte[] message)
                => Bytes.Concat([ (Byte) (message.Length >> 8), (Byte) message.Length ], message);

            var statistics  = FuzzRun.Check([ Bytes.Concat(Framed(FuzzCorpus.V5Requests[0]), FuzzCorpus.V4Requests[0], Framed(FuzzCorpus.V5Requests[2])),
                                              Bytes.Concat(Framed(FuzzCorpus.V4Requests[0]), Framed(FuzzCorpus.V4Requests[2])) ], 20_000, input => {

                var accepted = false;

                #region Over TLS: a bare NTPv4 header, or a length and an NTPv5 message

                var overTLS  = new PiecewiseStream(input, pieces);

                for (var offset = 0; ;)
                {

                    var (status, message, framed) = NTPOverTLSProtocol.ReadMessage(overTLS);

                    if (status != NTPOverTLSReadStatus.Message)
                    {
                        Must.Hold(message is null, "A message is handed out that is none.");
                        Must.Equal(status == NTPOverTLSReadStatus.EndOfStream, offset == input.Length, "whether the stream ended between two messages");
                        break;
                    }

                    Must.Equal(framed, (input[offset] & 0x38) == 0, "whether the message has a length");

                    var length = framed ? (input[offset] << 8) | input[offset + 1] : 48;

                    offset += framed ? 2 : 0;

                    Must.Hold       (length is >= 48 and <= 2047,            $"A message of {length} octets is accepted.");
                    Must.BeTheOctets(message, input.AsSpan(offset, length),  "the message over TLS");

                    offset   += length;
                    accepted  = true;

                }

                #endregion

                #region Over SSH: a length and a message

                var overSSH  = new PiecewiseStream(input, pieces);

                for (var offset = 0; ;)
                {

                    var (status, message) = NTPOverSSH.ReadMessageAsync(overSSH, 1280, default).GetAwaiter().GetResult();

                    if (status != NTPOverSSHReadStatus.Message)
                    {
                        Must.Hold(message is null, "A message is handed out that is none.");
                        Must.Equal(status == NTPOverSSHReadStatus.EndOfStream, offset == input.Length, "whether the stream ended between two messages");
                        break;
                    }

                    var length = (input[offset] << 8) | input[offset + 1];

                    Must.Hold       (length is >= 48 and <= 1280,                $"A message of {length} octets is accepted.");
                    Must.BeTheOctets(message, input.AsSpan(offset + 2, length),  "the message over SSH");

                    offset   += 2 + length;
                    accepted  = true;

                }

                #endregion

                return accepted ? FuzzVerdict.Accepted : FuzzVerdict.Refused;

            });

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 99 / 100));

        }

        #endregion


        #region (private) PiecewiseStream

        /// <summary>
        /// A stream that gives what it has in pieces of its own choosing, often of a single octet.
        /// </summary>
        private sealed class PiecewiseStream(Byte[] Octets, Random Pieces) : Stream
        {

            private Int32 position;

            public override Int32 Read(Span<Byte> Buffer)
            {

                var count = Math.Min(Math.Min(Buffer.Length, Octets.Length - position),
                                     Pieces.Next(3) == 0 ? 1 : 1 + Pieces.Next(400));

                Octets.AsSpan(position, count).CopyTo(Buffer);
                position += count;

                return count;

            }

            public override Int32 Read(Byte[] Buffer, Int32 Offset, Int32 Count)
                => Read(Buffer.AsSpan(Offset, Count));

            public override Task<Int32> ReadAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
                => Task.FromResult(Read(Buffer.AsSpan(Offset, Count)));

            public override ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default)
                => ValueTask.FromResult(Read(Buffer.Span));

            public override Boolean  CanRead    => true;
            public override Boolean  CanSeek    => false;
            public override Boolean  CanWrite   => false;
            public override Int64    Length     => throw new NotSupportedException();
            public override Int64    Position   { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override void     Flush()                                        { }
            public override Int64    Seek(Int64 Offset, SeekOrigin Origin)          => throw new NotSupportedException();
            public override void     SetLength(Int64 Value)                         => throw new NotSupportedException();
            public override void     Write(Byte[] Buffer, Int32 Offset, Int32 Count) => throw new NotSupportedException();

        }

        #endregion

    }

}
