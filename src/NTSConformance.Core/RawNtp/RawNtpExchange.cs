using System.Net;
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Hermod;

namespace NTSConformance.Core.RawNtp
{

    /// <summary>
    /// One plain UDP request/response against an NTP server, with no Norn code on the client side:
    /// the packet leaves exactly as written and comes back as raw octets to be read by this suite's
    /// own reader.
    /// </summary>
    public static class RawNtpExchange
    {

        /// <summary>
        /// Send a packet and read the reply.
        /// </summary>
        /// <param name="request">The packet to send, malformed or not.</param>
        /// <param name="host">The server's address — a literal, so no name resolution is involved.</param>
        /// <param name="port">The server's UDP port.</param>
        /// <param name="addressFamily">
        /// Which family to send from. It has to be stated rather than inferred, because reaching an
        /// IPv6 listener needs an IPv6 socket even when the address is loopback.
        /// </param>
        /// <param name="timeout">How long to wait for the reply.</param>
        /// <param name="localAddress">The address to send from — see <see cref="TryExchange"/>.</param>
        public static RawNtpPacket Exchange(RawNtpPacket        request,
                                            String              host,
                                            IPPort              port,
                                            AddressFamily?      addressFamily   = null,
                                            TimeSpan?           timeout         = null,
                                            IPAddress?          localAddress    = null,
                                            RawNtpReadOptions?  readOptions     = null)

            => TryExchange(request, host, port, addressFamily, timeout, localAddress, readOptions)
                   ?? throw new SocketException((Int32) SocketError.TimedOut);


        /// <summary>
        /// Send a packet and read the reply, or return null if none comes.
        /// </summary>
        /// <param name="request">The packet to send, malformed or not.</param>
        /// <param name="host">The server's address — a literal, so no name resolution is involved.</param>
        /// <param name="port">The server's UDP port.</param>
        /// <param name="addressFamily">Which family to send from, when no local address is given.</param>
        /// <param name="timeout">How long to wait for the reply.</param>
        /// <param name="localAddress">
        /// The address to send from, where it matters which: all of 127.0.0.0/8 is loopback, so a
        /// client bound to 127.0.0.2 reaches a server on 127.0.0.1 from an address of its own, which
        /// is how a test asks the same IPv4 listener as two different clients. Its family is the
        /// family sent from.
        /// </param>
        /// <remarks>
        /// Silence is a result rather than a failure here, because for some of what this suite
        /// checks silence is the correct behaviour: a rate-limited request is meant to be dropped,
        /// and RFC 8633 § 5.4's advice to be sparing with Kiss-o'-Death packets means most refusals
        /// arrive as nothing at all. Waiting for a reply that should never come is slow, so keep the
        /// timeout short when that is the expected outcome.
        /// </remarks>
        public static RawNtpPacket? TryExchange(RawNtpPacket        request,
                                                String              host,
                                                IPPort              port,
                                                AddressFamily?      addressFamily   = null,
                                                TimeSpan?           timeout         = null,
                                                IPAddress?          localAddress    = null,
                                                RawNtpReadOptions?  readOptions     = null)
        {

            var family    = localAddress?.AddressFamily ?? addressFamily ?? AddressFamily.InterNetwork;

            using var udp = localAddress is null
                                ? new UdpClient(family)
                                : new UdpClient(new IPEndPoint(localAddress, 0));

            udp.Client.ReceiveTimeout = (Int32) (timeout ?? TimeSpan.FromSeconds(5)).TotalMilliseconds;
            udp.Connect(host, port.ToUInt16());
            udp.Send(RawNtpWriter.Write(request));

            var remote    = new IPEndPoint(family == AddressFamily.InterNetworkV6
                                               ? IPAddress.IPv6Any
                                               : IPAddress.Any,
                                           0);

            Byte[] received;

            try
            {
                received = udp.Receive(ref remote);
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.TimedOut
                                                              or SocketError.ConnectionReset)
            {
                // ConnectionReset as well as TimedOut: on Windows a connected UDP socket surfaces an
                // ICMP port-unreachable as a receive error, which is the same "no answer" from this
                // side of the exchange.
                return null;
            }

            if (!RawNtpReader.TryRead(received, out var response, out var errorResponse, readOptions ?? RawNtpReadOptions.Strict))
                throw new InvalidOperationException($"the response could not be read: {errorResponse}\n{Bytes.Dump(received)}");

            return response!;

        }

    }

}
