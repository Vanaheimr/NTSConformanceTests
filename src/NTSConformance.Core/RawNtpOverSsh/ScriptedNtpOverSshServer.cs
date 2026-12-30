using System.Collections.Concurrent;
using System.Net.Sockets;

using NTSConformance.Core.RawNtp;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

namespace NTSConformance.Core.RawNtpOverSsh
{

    /// <summary>
    /// One message a client sent in a channel of NTP over SSH, as the scripted server read it.
    /// </summary>
    /// <param name="Octets">The message, without its length.</param>
    /// <param name="ReceivedAt">When the server had read it whole: its T2, on this machine's clock.</param>
    /// <param name="Channel">Which channel it came on, counted from 1 across the server's life.</param>
    /// <param name="Index">Which message of its channel it was, counted from 1.</param>
    public sealed record ReceivedNtpOverSshMessage(Byte[]    Octets,
                                                   DateTime  ReceivedAt,
                                                   Int32     Channel,
                                                   Int32     Index)
    {

        /// <summary>The version of NTP, from the first octet.</summary>
        public Int32 Version
            => (Octets[0] >> 3) & 0x7;

        /// <summary>The mode, from the first octet.</summary>
        public Int32 Mode
            => Octets[0] & 0x7;

    }


    /// <summary>
    /// What the scripted server does about one message: what it writes, as raw octets and in as many
    /// writes as the script says, and whether it ends the channel afterwards.
    /// </summary>
    public sealed record ScriptedNtpOverSshReply(IReadOnlyList<Byte[]>  Writes,
                                                 Boolean                EndChannel  = false,
                                                 UInt32                 ExitStatus  = 0)
    {

        /// <summary>Nothing, and the channel stays.</summary>
        public static ScriptedNtpOverSshReply Nothing { get; } = new ([]);

        /// <summary>The given messages, each behind its length in a write of its own.</summary>
        public static ScriptedNtpOverSshReply Messages(params Byte[][] messages)
            => new ([ .. messages.Select(RawNtpOverSsh.Frame) ]);

        /// <summary>The channel ended, with nothing written.</summary>
        public static ScriptedNtpOverSshReply End(UInt32 exitStatus = 0)
            => new ([], EndChannel: true, ExitStatus: exitStatus);

    }


    /// <summary>
    /// An SSH server, Hermod's, whose subsystem <c>ntp@open.charging.cloud</c> answers as a script
    /// says: what a correct server of section 10 sends, or what none would. The messages are read by
    /// the suite's own reading of section 10.3, so that what the client wrote is seen as written.
    /// </summary>
    public sealed class ScriptedNtpOverSshServer : IAsyncDisposable
    {

        private readonly SshServer                                   server;
        private readonly ConcurrentQueue<ReceivedNtpOverSshMessage>  messages;
        private readonly ConcurrentQueue<String>                     channelEnds;
        private readonly ConcurrentQueue<Exception>                  scriptErrors;


        private ScriptedNtpOverSshServer(SshServer                                   server,
                                         IPPort                                      port,
                                         ISshHostKey                                 hostKey,
                                         ISshHostKey                                 clientKey,
                                         ConcurrentQueue<ReceivedNtpOverSshMessage>  messages,
                                         ConcurrentQueue<String>                     channelEnds,
                                         ConcurrentQueue<Exception>                  scriptErrors)
        {
            this.server        = server;
            this.messages      = messages;
            this.channelEnds   = channelEnds;
            this.scriptErrors  = scriptErrors;
            Port               = port;
            HostKey            = hostKey.PublicKeyBlob;
            ClientKey          = clientKey;
        }


        public IPPort       Port       { get; }

        public Byte[]       HostKey    { get; }

        public ISshHostKey  ClientKey  { get; }

        /// <summary>Every message read, in the order read.</summary>
        public IReadOnlyList<ReceivedNtpOverSshMessage> Messages
            => [ .. messages ];

        /// <summary>How each channel's stream from the client ended: "EOF", "truncated", "too short", "closed".</summary>
        public IReadOnlyList<String> ChannelEnds
            => [ .. channelEnds ];

        /// <summary>What the script threw.</summary>
        public IReadOnlyList<Exception> ScriptErrors
            => [ .. scriptErrors ];


        /// <summary>
        /// Start a server whose subsystem answers by the script, and which offers the subsystem at
        /// all only where <paramref name="offerSubsystem"/> says so.
        /// </summary>
        public static async Task<ScriptedNtpOverSshServer> StartAsync(Func<ReceivedNtpOverSshMessage, ScriptedNtpOverSshReply>  script,
                                                                      Boolean                                                  offerSubsystem = true,
                                                                      Int32                                                    maxAttempts    = 5)
        {

            var hostKey       = SshHostKey.GenerateEd25519();
            var clientKey     = SshHostKey.GenerateEd25519();
            var messages      = new ConcurrentQueue<ReceivedNtpOverSshMessage>();
            var channelEnds   = new ConcurrentQueue<String>();
            var scriptErrors  = new ConcurrentQueue<Exception>();
            var channels      = 0;

            async ValueTask Serve(SshSubsystemContext context, CancellationToken cancellationToken)
            {

                var channel = Interlocked.Increment(ref channels);
                var index   = 0;
                var input   = context.Channel.Input;

                try
                {

                    while (true)
                    {

                        var length = new Byte[2];

                        if (await FillAsync(input, length, cancellationToken) is var got && got < 2)
                        {
                            channelEnds.Enqueue(got == 0 ? "EOF" : "truncated");
                            break;
                        }

                        var size = (length[0] << 8) | length[1];

                        if (size < RawNtpOverSsh.MinLength)
                        {
                            channelEnds.Enqueue("too short");
                            break;
                        }

                        var octets = new Byte[size];

                        if (await FillAsync(input, octets, cancellationToken) < size)
                        {
                            channelEnds.Enqueue("truncated");
                            break;
                        }

                        var received = new ReceivedNtpOverSshMessage(octets, DateTime.UtcNow, channel, ++index);
                        messages.Enqueue(received);

                        ScriptedNtpOverSshReply reply;

                        try
                        {
                            reply = script(received);
                        }
                        catch (Exception e)
                        {
                            scriptErrors.Enqueue(e);
                            reply = ScriptedNtpOverSshReply.Nothing;
                        }

                        foreach (var write in reply.Writes)
                            await context.Channel.SendDataAsync(write, cancellationToken);

                        if (reply.EndChannel)
                        {
                            channelEnds.Enqueue("ended by the script");
                            await context.Channel.SendExitStatusAsync(reply.ExitStatus, cancellationToken);
                            await context.Channel.SendEofAsync(cancellationToken);
                            return;
                        }

                    }

                }
                catch (OperationCanceledException)
                {
                    channelEnds.Enqueue("closed");
                }

            }

            for (var attempt = 1; ; attempt++)
            {

                IPPort port;

                using (var reservation = FreePort.ReserveTcp())
                    port = reservation.Port;

                var server = new SshServer(
                                 new SshServerOptions {
                                     HostKeys       = [ hostKey ],
                                     Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(clientKey.PublicKeyBlob),
                                     Subsystems     = (session, name, cancellationToken) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                                                                offerSubsystem && name == RawNtpOverSsh.SubsystemName
                                                                                                    ? Serve
                                                                                                    : null
                                                                                            )
                                 }
                             );

                try
                {
                    await server.StartAsync(new IPSocket(IPv4Address.Localhost, port));
                    return new ScriptedNtpOverSshServer(server, port, hostKey, clientKey, messages, channelEnds, scriptErrors);
                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse &&
                                                attempt < maxAttempts)
                {
                    await server.DisposeAsync();
                    await Task.Delay(TimeSpan.FromMilliseconds(50 * attempt));
                }

            }

        }


        public ValueTask<SSHClient> ConnectAsync(CancellationToken cancellationToken = default)
        {

            var hostKey = HostKey;

            return SSHClient.Connect("127.0.0.1",
                                     Port,
                                     new SSHClientOptions {
                                         Username       = User_Id.Parse("ntp"),
                                         Credentials    = [ ClientKey ],
                                         VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey)
                                     },
                                     cancellationToken);

        }


        private static async Task<Int32> FillAsync(Stream input, Byte[] buffer, CancellationToken cancellationToken)
        {

            var total = 0;

            while (total < buffer.Length)
            {
                var read = await input.ReadAsync(buffer.AsMemory(total), cancellationToken);
                if (read == 0)
                    break;
                total += read;
            }

            return total;

        }


        public ValueTask DisposeAsync()
            => server.DisposeAsync();

    }


    /// <summary>
    /// Answers of NTPv4 for the scripted server, built with the suite's codec.
    /// </summary>
    public static class RawNtpOverSshAnswers
    {

        /// <summary>
        /// A server's answer to the given NTPv4 request: stratum 1, its origin the request's transmit
        /// timestamp, and receive and transmit the time of reception moved by the given offset - so
        /// that a client computes about that offset. The reference timestamp is a second before,
        /// never zero, which Norn's client refuses.
        /// </summary>
        public static RawNtpPacket V4(RawNtpPacket  request,
                                      DateTime      receivedAt,
                                      TimeSpan      offset)
        {

            var serverTime = receivedAt + offset;

            var response = new RawNtpPacket {
                               LeapIndicator       = RawNtpLeapIndicator.NoWarning,
                               Version             = 4,
                               Mode                = RawNtpMode.Server,
                               Stratum             = 1,
                               Poll                = request.Poll,
                               Precision           = -20,
                               RootDelay           = RawNtpTimestamp.SecondsToShort(0.001),
                               RootDispersion      = RawNtpTimestamp.SecondsToShort(0.001),
                               ReferenceTimestamp  = RawNtpTimestamp.FromDateTime(serverTime.AddSeconds(-1)),
                               OriginTimestamp     = request.TransmitTimestamp,
                               ReceiveTimestamp    = RawNtpTimestamp.FromDateTime(serverTime),
                               TransmitTimestamp   = RawNtpTimestamp.FromDateTime(serverTime)
                           }.WithReferenceIdentifier("GPS");

            return response;

        }

    }

}
