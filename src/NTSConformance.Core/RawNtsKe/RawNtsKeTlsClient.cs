using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace NTSConformance.Core.RawNtsKe
{

    /// <summary>
    /// A key exchange with the keys it established.
    /// </summary>
    /// <param name="Alpn">The application protocol the server selected.</param>
    /// <param name="Certificates">What the server presented, its own first.</param>
    /// <param name="Records">The records of the response; null where none could be read.</param>
    /// <param name="C2SKey">The client-to-server key of AEAD_AES_SIV_CMAC_256 for NTPv4.</param>
    /// <param name="S2CKey">The server-to-client key of it.</param>
    /// <param name="Diagnosis">What went wrong, or null.</param>
    /// <param name="Connected">Whether a connection came about at all.</param>
    public sealed record RawNtsKeSession(String?                          Alpn,
                                         IReadOnlyList<X509Certificate2>  Certificates,
                                         List<RawNtsKeRecord>?            Records,
                                         Byte[]?                          C2SKey,
                                         Byte[]?                          S2CKey,
                                         String?                          Diagnosis,
                                         Boolean                          Connected);


    /// <summary>
    /// An NTS-KE client that comes away with keys: over BouncyCastle, whose TLS has the exporter of
    /// RFC 8446 § 7.5 that <see cref="RawNtsKeClient"/>'s has not.
    /// </summary>
    /// <remarks>
    /// It accepts every certificate and hands it over: whether it is a good one is for the caller to
    /// say, who then learns the rest as well.
    /// </remarks>
    public static class RawNtsKeTlsClient
    {

        /// <summary>
        /// RFC 8915 § 4: "clients SHOULD accept responses of at least 65536 octets".
        /// </summary>
        private const Int32 MaxResponse = 128 * 1024;


        public static Task<RawNtsKeSession> ExchangeAsync(System.Net.IPAddress  Address,
                                                          UInt16                Port,
                                                          String                ServerName,
                                                          Byte[]                Request,
                                                          TimeSpan              Timeout)

            // A thread of its own: the TLS of BouncyCastle blocks.
            => Task.Factory.StartNew(() => Exchange(Address, Port, ServerName, Request, Timeout),
                                     CancellationToken.None,
                                     TaskCreationOptions.LongRunning,
                                     TaskScheduler.Default);


        /// <summary>
        /// The same on the thread of the caller.
        /// </summary>
        public static RawNtsKeSession Exchange(System.Net.IPAddress  Address,
                                               UInt16                Port,
                                               String                ServerName,
                                               Byte[]                Request,
                                               TimeSpan              Timeout)
        {

            using var tcp = new TcpClient(Address.AddressFamily);

            try
            {
                if (!tcp.ConnectAsync(Address, Port).Wait(Timeout))
                    return new (null, [], null, null, null, $"no connection within {Timeout.TotalSeconds:0} s", false);
            }
            catch (Exception e)
            {
                return new (null, [], null, null, null, (e.InnerException ?? e).Message, false);
            }

            // One limit for all of it, and not one for every read.
            using var watchdog = new Timer(_ => tcp.Close(), null, Timeout, System.Threading.Timeout.InfiniteTimeSpan);

            var client         = new Client(ServerName);

            try
            {

                var protocol = new TlsClientProtocol(tcp.GetStream());

                protocol.Connect(client);
                protocol.Stream.Write(Request, 0, Request.Length);
                protocol.Stream.Flush();

                var received = new MemoryStream();
                var buffer   = new Byte[4096];

                while (received.Length < MaxResponse)
                {

                    Int32 read;

                    try
                    {
                        read = protocol.Stream.Read(buffer, 0, buffer.Length);
                    }
                    catch (TlsNoCloseNotifyException)
                    {
                        // What was received before stands; the records say themselves where they end.
                        break;
                    }

                    if (read <= 0)
                        break;

                    received.Write(buffer, 0, read);

                    if (RawNtsKeCodec.TryDecode(received.ToArray(), out var records, out _) &&
                        records!.Any(record => record.RecordType == RawNtsKeRecordTypes.EndOfMessage))
                    {

                        try { protocol.Close(); } catch { }

                        return new (client.Alpn, client.Certificates, records, client.C2SKey, client.S2CKey, null, true);

                    }

                }

                return new (client.Alpn,
                            client.Certificates,
                            null,
                            client.C2SKey,
                            client.S2CKey,
                            received.Length == 0
                                ? "the server closed the connection without a response"
                                : $"{received.Length} octets that are no complete response",
                            true);

            }
            catch (Exception e)
            {
                return new (client.Alpn, client.Certificates, null, client.C2SKey, client.S2CKey,
                            $"{(client.C2SKey is null ? "the TLS handshake failed" : "the exchange failed")}: {e.Message}", true);
            }

        }


        private sealed class Client(String ServerName) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
        {

            public String?                 Alpn          { get; private set; }
            public Byte[]?                 C2SKey        { get; private set; }
            public Byte[]?                 S2CKey        { get; private set; }
            public List<X509Certificate2>  Certificates  { get; } = [];

            protected override ProtocolVersion[] GetSupportedVersions()
                => ProtocolVersion.TLSv13.Only();

            protected override IList<ProtocolName> GetProtocolNames()
                => [ ProtocolName.Ntske_1 ];

            protected override IList<ServerName>? GetSniServerNames()

                // RFC 6066 § 3: no literal addresses.
                => System.Net.IPAddress.TryParse(ServerName, out _)
                       ? null
                       : [ new ServerName(NameType.host_name, System.Text.Encoding.ASCII.GetBytes(ServerName)) ];

            public override TlsAuthentication GetAuthentication()
                => new Authentication(this);

            public override void NotifyHandshakeComplete()
            {

                base.NotifyHandshakeComplete();

                Alpn = m_context.SecurityParameters.ApplicationProtocol?.GetUtf8Decoding();

                // RFC 8915 § 5.1: the Protocol ID of NTPv4, the algorithm, and 0 for C2S or 1 for S2C.
                Byte[] Key(Byte direction)
                    => m_context.ExportKeyingMaterial("EXPORTER-network-time-security", [ 0x00, 0x00, 0x00, 15, direction ], 32);

                C2SKey = Key(0x00);
                S2CKey = Key(0x01);

            }

            private sealed class Authentication(Client Client) : TlsAuthentication
            {

                public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
                {
                    for (var i = 0; i < serverCertificate.Certificate.Length; i++)
                        Client.Certificates.Add(X509CertificateLoader.LoadCertificate(serverCertificate.Certificate.GetCertificateAt(i).GetEncoded()));
                }

                public TlsCredentials? GetClientCredentials(Org.BouncyCastle.Tls.CertificateRequest certificateRequest)
                    => null;

            }

        }

    }

}
