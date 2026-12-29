using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Cryptography;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

using org.GraphDefined.Vanaheimr.Hermod;

using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtsKe;

namespace NTSConformance.Core.Evil;

/// <summary>
/// The two keys of an association, RFC 8915 § 5.1.
/// </summary>
public sealed record EvilKeys(Byte[] C2SKey, Byte[] S2CKey);


/// <summary>
/// An NTS server that deceives its clients: NTS-KE and NTPv4, plain and with NTS, correct in
/// everything but the one <see cref="EvilTrick"/> it plays.
/// </summary>
/// <remarks>
/// <para>
/// The scripted servers of this suite answer one client of one test with octets that test
/// wrote. This one is a server any client can be pointed at - Norn, chronyd, ntpd-rs, a device
/// on the desk - and it holds the keys: it can do what a scripted answer cannot, and seal a
/// lie. What becomes of the client then is for the client to show.
/// </para>
/// <para>
/// It is written with this suite's own codec. The TLS is BouncyCastle's, as the keys come out
/// of the TLS exporter (RFC 8446 § 7.5), which <see cref="System.Net.Security.SslStream"/>
/// does not have. The only AEAD algorithm is AEAD_AES_SIV_CMAC_256, which RFC 8915 § 5.1 has
/// every implementation support.
/// </para>
/// <para>
/// The NTP version is 4, as that is the one all clients speak. Without another address it
/// listens on the loopback alone: it is no server to leave where somebody may find it.
/// </para>
/// </remarks>
public sealed class EvilTimeServer : IAsyncDisposable
{

    #region Data

    /// <summary>
    /// AEAD_AES_SIV_CMAC_256.
    /// </summary>
    private const UInt16                          Aead                      = 15;

    /// <summary>
    /// RFC 8915 § 5.7: "the client SHOULD be able to hold eight".
    /// </summary>
    private const Int32                           CookiesPerKeyExchange     = 8;

    /// <summary>
    /// How many observations are kept, so that a server left running does not fill the memory.
    /// </summary>
    private const Int32                           MaxObservations           = 4096;

    /// <summary>
    /// Where even an endless key exchange ends: far beyond what any client may take, and
    /// before it hurts the machine.
    /// </summary>
    public  const Int64                           MaxKeyExchangeOctets      = 64 * 1024 * 1024;

    /// <summary>
    /// How long to wait for a client in a key exchange. No shorter than a client on a busy
    /// machine may be: it is not to be refused for anything but the trick.
    /// </summary>
    private static readonly TimeSpan              keyExchangeTimeout        = TimeSpan.FromSeconds(30);

    private readonly TcpListener                  tcp;
    private readonly UdpClient                    udp;
    private readonly TestCertificate              certificate;
    private readonly CancellationTokenSource      cts                       = new ();
    private readonly Task                         keyExchanges;
    private readonly Task                         timeRequests;
    private readonly ConcurrentQueue<String>      observations              = new ();
    private readonly ConcurrentDictionary<String, Int32>  cookiesSpent      = new ();
    private readonly Action<String>?              observer;

    // Seals the cookies, which are this server's own business (RFC 8915 § 6).
    private readonly RawAesSiv                    cookieKey                 = new (RandomNumberGenerator.GetBytes(32));

    private          Int32                        timeRequestsAnswered;
    private          Int32                        keyExchangesAnswered;
    private          Int32                        plantedCookiesReceived;
    private          Int64                        keyExchangeOctetsSent;

    #endregion

    #region Properties

    /// <summary>
    /// What it does.
    /// </summary>
    public EvilTrick              Trick                    { get; }

    /// <summary>
    /// The port of the key exchange, over TCP.
    /// </summary>
    public IPPort                 NTSKEPort                { get; }

    /// <summary>
    /// The port of the time requests, over UDP. The key exchange names it.
    /// </summary>
    public IPPort                 NTPPort                  { get; }

    /// <summary>
    /// The certificate authority the client is to trust, as PEM. Of a trick with the certificate
    /// it is still the right one: the certificate presented is not of it, or not valid.
    /// </summary>
    public String                 TrustAnchorPem           { get; }

    /// <summary>
    /// The cookie <c>planted-cookie</c> appends where the authenticator does not cover it.
    /// </summary>
    public Byte[]                 PlantedCookie            { get; } = RandomNumberGenerator.GetBytes(96);

    /// <summary>
    /// How many time requests it answered.
    /// </summary>
    public Int32                  TimeRequestsAnswered
        => Volatile.Read(ref timeRequestsAnswered);

    /// <summary>
    /// How many key exchanges it answered: a request read, and the records sent.
    /// </summary>
    public Int32                  KeyExchangesAnswered
        => Volatile.Read(ref keyExchangesAnswered);

    /// <summary>
    /// How many octets of records it could send in all key exchanges, before the client had
    /// enough of them.
    /// </summary>
    public Int64                  KeyExchangeOctetsSent
        => Interlocked.Read(ref keyExchangeOctetsSent);

    /// <summary>
    /// How often a client spent the <see cref="PlantedCookie"/>.
    /// </summary>
    public Int32                  PlantedCookiesReceived
        => Volatile.Read(ref plantedCookiesReceived);

    /// <summary>
    /// How many cookies came more than once, which RFC 8915 § 5.7 has a client avoid: whoever
    /// sees both requests knows that they are of the same client.
    /// </summary>
    public Int32                  CookiesSpentTwice
        => cookiesSpent.Values.Count(times => times > 1);

    /// <summary>
    /// What happened, in order, for people to read.
    /// </summary>
    public IReadOnlyList<String>  Observations
        => [ .. observations ];

    #endregion

    #region Constructor(s)

    /// <summary>
    /// Start an evil time server.
    /// </summary>
    /// <param name="Trick">What it does.</param>
    /// <param name="Address">The address to listen on, by default the loopback.</param>
    /// <param name="Names">The names and addresses clients know it by, for its certificate; by
    /// default "localhost" and the address.</param>
    /// <param name="NTSKEPort">The port of the key exchange, by default a free one.</param>
    /// <param name="NTPPort">The port of the time requests, by default a free one.</param>
    /// <param name="Observer">Is told what happens, as it happens.</param>
    public EvilTimeServer(EvilTrick             Trick,
                          IPAddress?            Address    = null,
                          IEnumerable<String>?  Names      = null,
                          UInt16                NTSKEPort  = 0,
                          UInt16                NTPPort    = 0,
                          Action<String>?       Observer   = null)
    {

        var address          = Address ?? IPAddress.Loopback;

        this.Trick           = Trick;
        this.observer        = Observer;

        (this.certificate,
         this.TrustAnchorPem) = CertificateFor(Trick.Certificate, [ .. Names ?? [ "localhost", address.ToString() ] ]);

        this.tcp             = new TcpListener(address, NTSKEPort);
        this.tcp.Start();

        try
        {
            this.udp         = new UdpClient(new IPEndPoint(address, NTPPort));
        }
        catch
        {
            this.tcp.Stop();
            throw;
        }

        this.NTSKEPort       = IPPort.Parse(((IPEndPoint) tcp.LocalEndpoint).Port);
        this.NTPPort         = IPPort.Parse(((IPEndPoint) udp.Client.LocalEndPoint!).Port);

        this.keyExchanges    = Task.Run(AcceptKeyExchanges);
        this.timeRequests    = Task.Run(AnswerTimeRequests);

    }

    #endregion


    #region (private static) CertificateFor(Kind, Names)

    /// <summary>
    /// The certificate to present, and the authority to trust. Always a chain, as a certificate
    /// that is its own trust anchor is one that some validate less strictly.
    /// </summary>
    private static (TestCertificate Certificate, String TrustAnchorPem) CertificateFor(EvilCertificate Kind, String[] Names)
    {

        (TestCertificate Leaf, String RootPem) Chain(String[] names, DateTime? notBefore = null, DateTime? notAfter = null)
        {

            var addresses       = names.Where (name => IPAddress.TryParse(name, out _)).ToArray();
            var (leaf, _, root) = TestCertificate.GenerateChain(names[0],
                                                                names.Except(addresses),
                                                                notBefore:    notBefore,
                                                                notAfter:     notAfter,
                                                                ipAddresses:  addresses);

            return (leaf, new TestCertificate(root, leaf.PrivateKey).ToPem());

        }

        return Kind switch {
                   EvilCertificate.Foreign      => (Chain(Names).Leaf, Chain(Names).RootPem),
                   EvilCertificate.Expired      =>  Chain(Names, DateTime.UtcNow.AddDays(-30), DateTime.UtcNow.AddDays(-1)),
                   EvilCertificate.AnotherName  =>  Chain([ "somebody-else.example" ]),
                   _                            =>  Chain(Names)
               };

    }

    #endregion

    #region (private) Observe(What)

    private void Observe(String What)
    {

        observations.Enqueue(What);

        while (observations.Count > MaxObservations)
            observations.TryDequeue(out _);

        observer?.Invoke(What);

    }

    #endregion


    #region NewCookie(Keys) / (private) TryOpenCookie(Cookie, out Keys)

    /// <summary>
    /// A cookie that carries the keys, sealed under a key of this server: 96 octets, so that
    /// this server needs to remember no client.
    /// </summary>
    public Byte[] NewCookie(EvilKeys Keys)
    {

        var nonce = RandomNumberGenerator.GetBytes(16);

        return Bytes.Concat(nonce, cookieKey.Encrypt([], nonce, Bytes.Concat(Keys.C2SKey, Keys.S2CKey)));

    }

    private Boolean TryOpenCookie(Byte[] Cookie, out EvilKeys? Keys)
    {

        Keys = null;

        if (Cookie.Length != 96 ||
            !cookieKey.TryDecrypt([], Cookie[..16], Cookie[16..], out var keys, out _) ||
            keys!.Length != 64)
        {
            return false;
        }

        Keys = new EvilKeys(keys[..32], keys[32..]);

        return true;

    }

    #endregion

    #region (private) AnswerTimeRequests()

    private async Task AnswerTimeRequests()
    {

        while (!cts.IsCancellationRequested)
        {

            UdpReceiveResult received;

            try
            {
                received = await udp.ReceiveAsync(cts.Token);
            }
            catch (SocketException)
            {
                // Windows reports an ICMP port unreachable for an earlier answer on the next receive.
                continue;
            }
            catch (Exception) when (cts.IsCancellationRequested)
            {
                return;
            }

            var receivedAt = DateTime.UtcNow;

            try
            {

                // An answer of its own task, as one that is held back must not hold back others.
                if (Read(received, receivedAt) is EvilExchange exchange)
                    _ = Send(exchange, received.RemoteEndPoint);

            }
            catch (Exception e)
            {
                Observe($"NTP     {received.RemoteEndPoint}: {e.GetType().Name}: {e.Message}");
            }

        }

    }


    private EvilExchange? Read(UdpReceiveResult Received, DateTime ReceivedAt)
    {

        var from = Received.RemoteEndPoint;

        // Lenient, as it is the client that is being tested here and not its requests; but one
        // that is not read is seen.
        if (!RawNtpReader.TryRead(Received.Buffer, out var request, out var error, RawNtpReadOptions.Lenient) ||
            request!.Mode    != RawNtpMode.Client ||
            request. Version != 4)
        {
            Observe($"NTP     {from}: no NTPv4 request, not answered. {error ?? request?.ToString()}");
            return null;
        }

        EvilKeys? keys = null;

        if (request.FirstFieldOfType(RawExtensionFieldTypes.NTSCookie)?.Value is Byte[] cookie)
        {

            if (cookie.AsSpan().StartsWith(PlantedCookie))
            {
                Interlocked.Increment(ref plantedCookiesReceived);
                Observe($"NTP     {from}: spent the planted cookie!");
                return null;
            }

            if (cookiesSpent.Count < MaxObservations)
                cookiesSpent.AddOrUpdate(Convert.ToHexString(cookie), 1, (_, times) => times + 1);

            if (!TryOpenCookie(cookie, out keys) ||
                request.UniqueIdentifier is null ||
                !RawNtsExtensionFields.TryVerifyAuthenticator(request, keys!.C2SKey, out _, out error))
            {
                Observe($"NTP     {from}: a request with NTS that is not authentic, not answered. {error}");
                return null;
            }

        }

        else if (Trick.NeedsNts)
        {
            Observe($"NTP     {from}: a request without NTS, and '{Trick}' needs it, not answered.");
            return null;
        }

        return new EvilExchange(this, request, keys, ReceivedAt, TimeRequestsAnswered);

    }


    private async Task Send(EvilExchange Exchange, IPEndPoint To)
    {

        try
        {

            var answers = Trick.Answer(Exchange).ToArray();

            Interlocked.Increment(ref timeRequestsAnswered);

            Observe($"NTP     {To}: request {Exchange.Number + 1} {(Exchange.Keys is null ? "without" : "with")} NTS, " +
                    $"answered with {answers.Length} datagram(s) of '{Trick}'.");

            foreach (var answer in answers)
            {

                if (answer.Delay is TimeSpan delay)
                    await Task.Delay(delay, cts.Token);

                await udp.SendAsync(answer.Octets, To, cts.Token);

            }

        }
        catch (Exception) when (cts.IsCancellationRequested)
        { }
        catch (Exception e)
        {
            Observe($"NTP     {To}: {e.GetType().Name}: {e.Message}");
        }

    }

    #endregion

    #region (private) AcceptKeyExchanges()

    private async Task AcceptKeyExchanges()
    {

        while (!cts.IsCancellationRequested)
        {

            TcpClient client;

            try
            {
                client = await tcp.AcceptTcpClientAsync(cts.Token);
            }
            catch (SocketException) when (!cts.IsCancellationRequested)
            {
                continue;
            }
            catch (Exception) when (cts.IsCancellationRequested)
            {
                return;
            }

            // A thread of its own: the TLS of BouncyCastle blocks.
            _ = Task.Factory.StartNew(() => AnswerKeyExchange(client),
                                      CancellationToken.None,
                                      TaskCreationOptions.LongRunning,
                                      TaskScheduler.Default);

        }

    }


    private void AnswerKeyExchange(TcpClient Client)
    {

        var from = "?";

        try
        {

            using (Client)
            using (cts.Token.Register(Client.Close))
            {

                from                       = Client.Client.RemoteEndPoint?.ToString() ?? from;
                Client.ReceiveTimeout      = (Int32) keyExchangeTimeout.TotalMilliseconds;
                Client.SendTimeout         = (Int32) keyExchangeTimeout.TotalMilliseconds;

                // Small, so that what was sent is what the client took, and not what waits here.
                Client.SendBufferSize      = 64 * 1024;

                var server                 = new TlsService(certificate, Trick.SelectsAlpn);
                var protocol               = new TlsServerProtocol(Client.GetStream());

                protocol.Accept(server);

                var request                = ReadRequest(protocol.Stream);

                if (request is null)
                {
                    Observe($"NTS-KE  {from}: completed the handshake and left without a request.");
                    return;
                }

                // Counted before it is sent, as a client that has the answer may look at once.
                Interlocked.Increment(ref keyExchangesAnswered);
                Observe($"NTS-KE  {from}: answered as '{Trick}' does.");

                foreach (var record in Trick.KeyExchange(Records(request, server.Keys!), request))
                {

                    var octets = record.ToByteArray();

                    protocol.Stream.Write(octets, 0, octets.Length);

                    if (Interlocked.Add(ref keyExchangeOctetsSent, octets.Length) > MaxKeyExchangeOctets)
                        break;

                }

                protocol.Stream.Flush();

                protocol.Close();

            }

        }
        catch (Exception) when (cts.IsCancellationRequested)
        { }
        catch (Exception e)
        {
            Observe($"NTS-KE  {from}: ended by {e.GetType().Name}: {e.Message}");
        }

    }


    /// <summary>
    /// The records of a correct answer to the request.
    /// </summary>
    private List<RawNtsKeRecord> Records(CapturedNtsKeRequest Request, EvilKeys Keys)
    {

        if (!Request.UInt16Body(RawNtsKeRecordTypes.NextProtocolNegotiation). Contains(RawNtsKeNextProtocols.Ntpv4) ||
            !Request.UInt16Body(RawNtsKeRecordTypes.AeadAlgorithmNegotiation).Contains(Aead))
        {
            Observe($"NTS-KE  a request without NTPv4 or without AEAD_AES_SIV_CMAC_256: {Request}");
        }

        return [
                   RawNtsKeRecord.NextProtocolNegotiation (RawNtsKeNextProtocols.Ntpv4),
                   RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                   .. Enumerable.Range(0, CookiesPerKeyExchange).Select(_ => RawNtsKeRecord.NewCookieForNtpv4(NewCookie(Keys))),
                   RawNtsKeRecord.Ntpv4PortNegotiation(NTPPort.ToUInt16()),
                   RawNtsKeRecord.EndOfMessage()
               ];

    }


    /// <summary>
    /// The client's request, up to its End of Message; null where it sent none.
    /// </summary>
    private static CapturedNtsKeRequest? ReadRequest(Stream Stream)
    {

        var received = new MemoryStream();
        var buffer   = new Byte[4096];

        while (received.Length < 64 * 1024)
        {

            var read = Stream.Read(buffer, 0, buffer.Length);

            if (read <= 0)
                break;

            received.Write(buffer, 0, read);

            if (RawNtsKeCodec.TryDecode(received.ToArray(), out var records, out _) &&
                records!.Any(record => record.RecordType == RawNtsKeRecordTypes.EndOfMessage))
            {
                return new CapturedNtsKeRequest(records, received.ToArray(), null, null);
            }

        }

        if (received.Length == 0)
            return null;

        throw new InvalidDataException($"{received.Length} octets and no End of Message.");

    }

    #endregion

    #region (class) TlsService

    /// <summary>
    /// The TLS of the key exchange: TLS 1.3 (RFC 8915 § 3), and the keys of § 5.1 from its exporter.
    /// </summary>
    private sealed class TlsService(TestCertificate Certificate, Boolean SelectsAlpn)

        : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))

    {

        private const String ExporterLabel = "EXPORTER-network-time-security";

        public EvilKeys? Keys { get; private set; }

        protected override ProtocolVersion[] GetSupportedVersions()
            => ProtocolVersion.TLSv13.Only();

        protected override IList<ProtocolName>? GetProtocolNames()
            => SelectsAlpn ? [ ProtocolName.Ntske_1 ] : null;

        public override TlsCredentials GetCredentials()
        {

            var crypto  = (BcTlsCrypto) Crypto;
            var chain   = new[] { Certificate.Certificate }.
                              Concat(Certificate.IntermediateCertificates ?? []).
                              Select(certificate => new CertificateEntry(new BcTlsCertificate(crypto, certificate.GetEncoded()), null)).
                              ToArray();

            return new DefaultTlsCredentialedSigner(
                       new TlsCryptoParameters(m_context),
                       new BcTlsECDsa13Signer(crypto, (ECPrivateKeyParameters) Certificate.PrivateKey, SignatureScheme.ecdsa_secp256r1_sha256),
                       new Certificate(TlsUtilities.EmptyBytes, chain),
                       SignatureScheme.GetSignatureAndHashAlgorithm(SignatureScheme.ecdsa_secp256r1_sha256)
                   );

        }

        public override void NotifyHandshakeComplete()
        {

            base.NotifyHandshakeComplete();

            // § 5.1: the Protocol ID of NTPv4, the algorithm, and 0 for C2S or 1 for S2C.
            Byte[] Key(Byte direction)
                => m_context.ExportKeyingMaterial(ExporterLabel, [ 0x00, 0x00, 0x00, (Byte) Aead, direction ], 32);

            Keys = new EvilKeys(Key(0x00), Key(0x01));

        }

    }

    #endregion


    #region DisposeAsync()

    public async ValueTask DisposeAsync()
    {

        await cts.CancelAsync();

        tcp.Stop();

        try
        {
            await Task.WhenAll(keyExchanges, timeRequests).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch
        { }

        udp.Dispose();
        tcp.Dispose();

    }

    #endregion

}
