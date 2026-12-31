using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

using org.GraphDefined.Vanaheimr.Hermod;

using NTSConformance.Core.RawRoughtime;

namespace NTSConformance.Core.Evil
{

    /// <summary>
    /// One way an <see cref="EvilRoughtimeServer"/> deceives or faults RFC 10049 Roughtime clients.
    /// </summary>
    public sealed record EvilRoughtimeTrick(String          Name,
                                            EvilVerdict     Verdict,
                                            String          Reference,
                                            String          Description,
                                            RoughtimeFault  Fault           = RoughtimeFault.None,
                                            TimeSpan?       ClockOffset     = null,
                                            Boolean         Force1970Clock  = false);


    /// <summary>
    /// Catalogue of adversarial RFC 10049 Roughtime tricks for <see cref="EvilRoughtimeServer"/>
    /// and <c>evil-time-server --roughtime-trick</c>.
    /// </summary>
    public static class EvilRoughtimeTricks
    {

        public static IReadOnlyList<EvilRoughtimeTrick> All { get; } = [

            new ("honest",
                 EvilVerdict.Believe,
                 "RFC 10049",
                 "Control: truthful RFC 10049 server with valid signatures and current UTC."),

            new ("lie-ahead-1h",
                 EvilVerdict.CannotTell,
                 "RFC 10049 § 8.2, § 8.4.1",
                 "Valid signatures, but MIDP is 1 hour ahead of UTC (caught by multi-server chaining; produces a malfeasance proof).",
                 ClockOffset: TimeSpan.FromHours(1)),

            new ("lie-behind-1h",
                 EvilVerdict.CannotTell,
                 "RFC 10049 § 8.2, § 8.4.1",
                 "Valid signatures, but MIDP is 1 hour behind UTC (caught by multi-server chaining; produces a malfeasance proof).",
                 ClockOffset: TimeSpan.FromHours(-1)),

            new ("lie-1970",
                 EvilVerdict.CannotTell,
                 "RFC 10049 § 8.2, § 8.4.1",
                 "Valid signatures, but MIDP is stuck at 1970-01-02 (caught by multi-server chaining; produces a malfeasance proof).",
                 Force1970Clock: true),

            new ("wrong-type",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.3",
                 "Sets response TYPE=0 (request) instead of TYPE=1.",
                 Fault: RoughtimeFault.WrongResponseType),

            new ("wrong-nonce",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.2",
                 "Mutates the echoed NONC in the response so it does not match the request.",
                 Fault: RoughtimeFault.WrongEchoedNonce),

            new ("unoffered-version",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.5",
                 "Answers with an SREP.VER version number the client never offered.",
                 Fault: RoughtimeFault.UnofferedVersionInSrep),

            new ("ver-missing-from-vers",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.5",
                 "Omits the negotiated SREP.VER from the advertised SREP.VERS list.",
                 Fault: RoughtimeFault.NegotiatedVerMissingFromVers),

            new ("radius-zero",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.5",
                 "Sets SREP.RADI to 0, which RFC 10049 explicitly forbids.",
                 Fault: RoughtimeFault.RadiusZero),

            new ("midp-before-mint",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.6",
                 "Reports MIDP earlier than the delegated key's DELE.MINT validity start.",
                 Fault: RoughtimeFault.MidpointBeforeMint),

            new ("midp-after-maxt",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.6",
                 "Reports MIDP later than the delegated key's DELE.MAXT validity end.",
                 Fault: RoughtimeFault.MidpointAfterMaxt),

            new ("bad-delegation-sig",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.6",
                 "Corrupts CERT.SIG over DELE under the long-term root key.",
                 Fault: RoughtimeFault.CorruptDelegationSignature),

            new ("bad-response-sig",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.2.1",
                 "Corrupts top-level SIG over SREP under the delegated online key.",
                 Fault: RoughtimeFault.CorruptResponseSignature),

            new ("bad-merkle-root",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.3.1",
                 "Corrupts SREP.ROOT so the Merkle proof does not commit to the client's request.",
                 Fault: RoughtimeFault.CorruptMerkleRoot),

            new ("nonzero-indx-bits",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 5.3.1",
                 "Sets non-zero unused high bits in INDX for an empty PATH.",
                 Fault: RoughtimeFault.NonZeroUnusedIndxBits),

            new ("nonzero-alignment-pad",
                 EvilVerdict.MustRefuse,
                 "RFC 10049 § 4.2",
                 "Writes non-zero 4-byte alignment padding bytes (meaningful on unaligned suites like ed448 or ml-dsa-65).",
                 Fault: RoughtimeFault.NonZeroAlignmentPadByte),

            new ("grease-tag",
                 EvilVerdict.Believe,
                 "RFC 10049 § 7",
                 "Adds an unknown top-level grease tag (XXXX) that RFC 10049 clients MUST ignore.",
                 Fault: RoughtimeFault.ExtraUnknownGreaseTag),

            new ("capital-t-context",
                 EvilVerdict.Believe,
                 "RFC 10049 Appendix B",
                 "Signs v1 Ed25519 with Appendix B / draft-19 capital-T context ('RoughTime v1 ...').",
                 Fault: RoughtimeFault.AppendixBCapitalTContext)

        ];

        public static EvilRoughtimeTrick? Find(String Name)
            => All.FirstOrDefault(t => String.Equals(t.Name, Name, StringComparison.OrdinalIgnoreCase));

    }


    /// <summary>
    /// Independent adversarial RFC 10049 Roughtime server (UDP + TCP) for <c>evil-time-server</c>
    /// and conformance testing. Built entirely on <see cref="RawRoughtimeWire"/> and
    /// <see cref="RawRoughtimeCrypto"/> with zero shared Norn code.
    /// </summary>
    public sealed class EvilRoughtimeServer : IAsyncDisposable
    {

        private const Int32 MaxObservations = 4096;

        private readonly UInt32                   versionId;
        private readonly Byte[]                   rootPub;
        private readonly Byte[]                   rootPriv;
        private readonly Byte[]                   onlinePub;
        private readonly Byte[]                   onlinePriv;
        private readonly IPAddress                listenAddress;
        private readonly Socket?                  udpSocket;
        private readonly Socket?                  tcpSocket;
        private readonly CancellationTokenSource  cts          = new ();
        private readonly Task?                    udpTask;
        private readonly Task?                    tcpTask;
        private readonly Action<String>?          observer;
        private readonly ConcurrentQueue<String>  observations = new ();

        private Int32 requestsAnswered;

        public EvilRoughtimeTrick       Trick            { get; }
        public UInt32                   VersionId        => versionId;
        public String                   SuiteName        => RawRoughtimeConstants.SuiteNameFor(versionId);
        public Byte[]                   PublicKey        => (Byte[]) rootPub.Clone();
        public String                   PublicKeyBase64  => Convert.ToBase64String(rootPub);
        public IPPort?                  UdpPort          { get; }
        public IPPort?                  TcpPort          { get; }
        public Int32                    RequestsAnswered => Volatile.Read(ref requestsAnswered);
        public IReadOnlyList<String>    Observations     => [ .. observations ];


        public EvilRoughtimeServer(EvilRoughtimeTrick  Trick,
                                   IPAddress?          Address     = null,
                                   UInt16              Port        = 0,
                                   UInt32              VersionId   = RawRoughtimeConstants.VerV1_Ed25519,
                                   Boolean             EnableUdp   = true,
                                   Boolean             EnableTcp   = true,
                                   Action<String>?     Observer    = null)
        {

            if (!EnableUdp && !EnableTcp)
                throw new ArgumentException("At least one transport (UDP or TCP) must be enabled.");

            this.Trick          = Trick;
            this.versionId      = VersionId;
            this.listenAddress  = Address ?? IPAddress.Loopback;
            this.observer       = Observer;

            (rootPub,   rootPriv)   = RawRoughtimeCrypto.GenerateKeyPair(VersionId);
            (onlinePub, onlinePriv) = RawRoughtimeCrypto.GenerateKeyPair(VersionId);

            try
            {

                if (EnableUdp)
                {
                    udpSocket = new Socket(listenAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    udpSocket.Bind(new IPEndPoint(listenAddress, Port));
                    UdpPort = IPPort.Parse((UInt16) ((IPEndPoint) udpSocket.LocalEndPoint!).Port);
                    udpTask = Task.Run(() => RunUdpAsync(udpSocket, cts.Token));
                }

                if (EnableTcp)
                {
                    tcpSocket = new Socket(listenAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    tcpSocket.Bind(new IPEndPoint(listenAddress, Port));
                    tcpSocket.Listen(32);
                    TcpPort = IPPort.Parse((UInt16) ((IPEndPoint) tcpSocket.LocalEndPoint!).Port);
                    tcpTask = Task.Run(() => RunTcpAsync(tcpSocket, cts.Token));
                }

            }
            catch
            {
                cts.Cancel();
                try { udpSocket?.Dispose(); } catch { }
                try { tcpSocket?.Dispose(); } catch { }
                cts.Dispose();
                throw;
            }

        }


        /// <summary>
        /// Emit an RFC 10049 § 8.3 <c>application/roughtime-server+json</c> document pointing to
        /// this evil Roughtime server so clients can be pointed straight at it.
        /// </summary>
        public String ToServerListJson(String? HostName = null)
        {
            var host = HostName ?? listenAddress.ToString();
            var formattedHost = host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host;

            var addresses = new List<Object>();
            if (UdpPort is IPPort u)
                addresses.Add(new { protocol = "udp", address = $"{formattedHost}:{u}" });
            if (TcpPort is IPPort t)
                addresses.Add(new { protocol = "tcp", address = $"{formattedHost}:{t}" });

            return JsonSerializer.Serialize(new {
                servers = new[] {
                    new {
                        name          = $"evil-roughtime-{Trick.Name}",
                        version       = versionId,
                        publicKeyType = SuiteName,
                        publicKey     = PublicKeyBase64,
                        addresses
                    }
                }
            }, new JsonSerializerOptions { WriteIndented = true });
        }


        private void Note(String What)
        {
            if (observations.Count < MaxObservations)
                observations.Enqueue(What);
            observer?.Invoke(What);
        }


        private async Task RunUdpAsync(Socket Sock, CancellationToken Ct)
        {
            var buf       = new Byte[65536];
            var anyRemote = new IPEndPoint(Sock.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);

            while (!Ct.IsCancellationRequested)
            {
                try
                {
                    var res = await Sock.ReceiveFromAsync(buf, SocketFlags.None, anyRemote, Ct).ConfigureAwait(false);
                    var req = buf.AsSpan(0, res.ReceivedBytes).ToArray();
                    var rep = BuildResponse(req, "UDP", res.RemoteEndPoint.ToString() ?? "?");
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
                    var remote = Client.RemoteEndPoint?.ToString() ?? "?";
                    var header = new Byte[RawRoughtimeConstants.HeaderSize];
                    await RawRoughtimeWire.ReadExactAsync(stream, header, Ct).ConfigureAwait(false);

                    var len = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
                    if (len > 65536) return;

                    var req = new Byte[RawRoughtimeConstants.HeaderSize + len];
                    header.CopyTo(req, 0);
                    await RawRoughtimeWire.ReadExactAsync(stream, req.AsMemory(RawRoughtimeConstants.HeaderSize, (Int32) len), Ct).ConfigureAwait(false);

                    var rep = BuildResponse(req, "TCP", remote);
                    if (rep is not null)
                    {
                        await stream.WriteAsync(rep, Ct).ConfigureAwait(false);
                        await stream.FlushAsync(Ct).ConfigureAwait(false);
                    }
                }
                catch { }
            }
        }

        private Byte[]? BuildResponse(Byte[] RequestPacket, String Transport, String Remote)
        {
            if (!RawRoughtimeWire.TryUnwrapPacket(RequestPacket, out var reqBody, out _) ||
                !RawRoughtimeWire.TryParseMessage(reqBody, out var reqTags, out _) ||
                !reqTags.TryGetValue(RawRoughtimeConstants.TagNONC, out var nonce) ||
                nonce.Length != 32)
            {
                Note($"Roughtime {Transport} {Remote}: ignored malformed request ({RequestPacket.Length} B)");
                return null;
            }

            var fault   = Trick.Fault;
            var baseUtc = Trick.Force1970Clock
                              ? new DateTimeOffset(1970, 1, 2, 0, 0, 0, TimeSpan.Zero)
                              : DateTimeOffset.UtcNow + (Trick.ClockOffset ?? TimeSpan.Zero);

            var nowUnix = (UInt64) Math.Max(10000L, baseUtc.ToUnixTimeSeconds());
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
                topEntries.Add((0x58585858U, [ 0xDE, 0xAD, 0xBE, 0xEF ]));

            var response = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage(topEntries));
            Interlocked.Increment(ref requestsAnswered);
            Note($"Roughtime {Transport} {Remote}: answered {Trick.Name} ({SuiteName}, MIDP={midp}, RADI={radi}, {response.Length} B)");
            return response;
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
