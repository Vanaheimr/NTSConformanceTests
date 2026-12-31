using System.Security.Cryptography;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fuzzing;
using NTSConformance.Core.RawRoughtime;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// Differential and crash-resistance fuzzing for Norn's RFC 10049 Roughtime packet parser,
    /// message parser, client validator and server request handler against the independent
    /// <see cref="RawRoughtimeWire"/> reference codec.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Fuzz)]
    public class RoughtimeFuzzTests
    {

        private static readonly RoughtimeKeyPair  ServerKey      = RoughtimeSuites.Ed25519.GenerateKeyPair();
        private static readonly Byte[]            SampleNonce    = FuzzCorpus.Octets(0x42, 32);
        private static readonly Byte[]            SampleUdpReq   = RoughtimeClient.BuildRequestPacket(ServerKey.Suite, ServerKey.PublicKey, SampleNonce, RoughtimeTransport.Udp);
        private static readonly Byte[]            SampleTcpReq   = RoughtimeClient.BuildRequestPacket(ServerKey.Suite, ServerKey.PublicKey, SampleNonce, RoughtimeTransport.Tcp);

        private static Byte[][] BuildSeeds()
        {
            using var srv = new RoughtimeServer([ ServerKey ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback);
            var resp      = srv.HandleRequestPacket(SampleTcpReq, RoughtimeTransport.Tcp)!;
            return [ SampleTcpReq, SampleUdpReq, resp ];
        }


        [Test]
        public void PacketParser_AgreesWithIndependentReference_AndNeverThrows()
        {

            var seeds = BuildSeeds();

            FuzzRun.Check(seeds, 30_000, input => {

                Dictionary<UInt32, Byte[]> refTags = new ();
                var refOk = RawRoughtimeWire.TryUnwrapPacket(input, out var refBody, out _) &&
                            RawRoughtimeWire.TryParseMessage(refBody, out refTags, out _);

                if (!RoughtimePacket.TryParse(input, out var nornMsg, out var nornErr))
                {
                    Must.Hold(!String.IsNullOrEmpty(nornErr), "RoughtimePacket.TryParse refused without an error message.");
                    Must.Hold(!refOk, $"RoughtimePacket.TryParse refused a packet accepted by RawRoughtimeWire: {nornErr}");
                    return FuzzVerdict.Refused;
                }

                Must.Hold(refOk, "RoughtimePacket.TryParse accepted a packet rejected by RawRoughtimeWire.");
                Must.Equal(nornMsg.Count, refTags.Count, "parsed tag count");

                foreach (var (tag, refVal) in refTags)
                {
                    Must.Hold(nornMsg.TryGetBytes(tag, out var nornVal), $"missing tag 0x{tag:X8}");
                    Must.BeTheOctets(nornVal!, refVal, $"value of tag 0x{tag:X8}");
                }

                return FuzzVerdict.Accepted;

            });

        }


        [Test]
        public void ServerHandler_AndClientValidator_NeverThrowOnMutatedPackets()
        {

            var seeds = BuildSeeds();
            using var server = new RoughtimeServer([ ServerKey ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback);
            var offered = new[] { RoughtimeVersions.V1_Ed25519 };

            FuzzRun.Check(seeds, 20_000, input => {

                // Server must never throw on arbitrary untrusted UDP or TCP frames.
                _ = server.HandleRequestPacket(input, RoughtimeTransport.Udp);
                _ = server.HandleRequestPacket(input, RoughtimeTransport.Tcp);

                // Client validator must never throw on arbitrary untrusted responses.
                var res = RoughtimeClient.ValidateResponsePacket(
                              input,
                              SampleTcpReq,
                              SampleNonce,
                              offered,
                              ServerKey.PublicKey,
                              "fuzz-server",
                              RoughtimeTransport.Tcp,
                              null,
                              null
                          );

                if (!res.Success)
                    Must.Hold(!String.IsNullOrEmpty(res.ErrorMessage), "ValidateResponsePacket failed without an error message.");

                return res.Success ? FuzzVerdict.Accepted : FuzzVerdict.Refused;

            });

        }

    }

}
