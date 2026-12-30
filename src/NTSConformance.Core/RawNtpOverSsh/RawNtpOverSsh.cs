using System.Buffers.Binary;
using System.Threading.Channels;

using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

namespace NTSConformance.Core.RawNtpOverSsh
{

    /// <summary>
    /// NTP over SSH as section 10 of the white paper "NTS Key Establishment over SSH" specifies it,
    /// written from its text and sharing nothing with Norn but the SSH stack: the subsystem
    /// <c>ntp@open.charging.cloud</c>, and in its channel every NTP message behind a two-octet
    /// length in network byte order (section 10.3).
    /// </summary>
    /// <remarks>
    /// Like the rest of the suite's codec it writes what the specification forbids as readily as
    /// what it asks for: a length below 48, a length above what the server reads, a length that
    /// promises more than follows, and a message cut into many writes.
    /// </remarks>
    public static class RawNtpOverSsh
    {

        /// <summary>
        /// The subsystem of section 10.2.
        /// </summary>
        public const String SubsystemName = "ntp@open.charging.cloud";

        /// <summary>
        /// The shortest length section 10.3 allows: the 48 octets of the header of NTPv4 and NTPv5.
        /// </summary>
        public const Int32  MinLength     = 48;

        /// <summary>
        /// The least a server must read (section 10.3): the smallest MTU of IPv6.
        /// </summary>
        public const Int32  MinAccepted   = 1280;


        /// <summary>
        /// The message behind its length, as section 10.3 has it.
        /// </summary>
        public static Byte[] Frame(Byte[] message)
            => FrameWithLength((UInt16) message.Length, message);

        /// <summary>
        /// Any two octets of length in front of any body, so that the length can lie.
        /// </summary>
        public static Byte[] FrameWithLength(UInt16 length, Byte[] body)
        {

            var framed = new Byte[2 + body.Length];

            BinaryPrimitives.WriteUInt16BigEndian(framed, length);
            body.CopyTo(framed, 2);

            return framed;

        }


        /// <summary>
        /// Open the subsystem as section 10.2 says: a session channel, a subsystem request with
        /// want reply, and nothing written before the answer. Null where the server refused it.
        /// </summary>
        /// <remarks>
        /// Within a timeout, and in two steps, as <c>RawNtsKeOverSsh</c> opens its subsystem: a reply
        /// that never comes is a failure that names the step it hung in and the state of the
        /// connection, not a test that waits for ever.
        /// </remarks>
        /// <exception cref="TimeoutException">The channel was not confirmed, or the subsystem request not answered, in time.</exception>
        public static async Task<RawNtpOverSshChannel?> OpenAsync(SSHClient          sshClient,
                                                                  String             subsystemName      = SubsystemName,
                                                                  TimeSpan?          timeout            = null,
                                                                  CancellationToken  cancellationToken  = default)
        {

            var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(15);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(effectiveTimeout);

            var            watch    = System.Diagnostics.Stopwatch.StartNew();
            var            phase    = "opening the session channel";
            SshMuxChannel? channel  = null;

            try
            {

                channel = await sshClient.Multiplexer.OpenChannelAsync("session", CancellationToken: timeoutCts.Token);

                phase   = $"asking for the subsystem on channel {channel.LocalId}, confirmed after {watch.Elapsed.TotalMilliseconds:F0} ms";

                if (!await channel.SendRequestAsync("subsystem", true, SshSessionChannel.EncodeString(subsystemName), timeoutCts.Token))
                {
                    try { await channel.CloseAsync(CancellationToken.None); } catch { }
                    return null;
                }

                return new RawNtpOverSshChannel(channel);

            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {

                if (channel is not null)
                    try { await channel.CloseAsync(CancellationToken.None); } catch { }

                throw new TimeoutException($"the subsystem {subsystemName} was not opened within {effectiveTimeout} " +
                                           $"(while {phase}; {watch.Elapsed.TotalMilliseconds:F0} ms in; " +
                                           $"{RawNtsKe.RawNtsKeOverSsh.StateOf(sshClient)})");

            }

        }

    }


    /// <summary>
    /// What the reader of a channel found: a message, or how the stream ended.
    /// </summary>
    public enum RawNtpOverSshEnd
    {

        /// <summary>The server's EOF where a length would have begun.</summary>
        EndOfStream,

        /// <summary>The server's EOF within a length or a message.</summary>
        Truncated,

        /// <summary>A length below 48 from the server.</summary>
        TooShort

    }


    /// <summary>
    /// The suite's end of a channel of NTP over SSH: it sends what it is given, reads what comes back
    /// all the time, and notes the exit-status the server ends the channel with.
    /// </summary>
    public sealed class RawNtpOverSshChannel : IAsyncDisposable
    {

        private readonly SshMuxChannel                channel;
        private readonly Channel<Byte[]>              messages      = System.Threading.Channels.Channel.CreateUnbounded<Byte[]>();
        private readonly TaskCompletionSource<UInt32?> exitStatus   = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task                         reader;
        private readonly Task                         requests;


        public RawNtpOverSshChannel(SshMuxChannel channel)
        {
            this.channel  = channel;
            this.reader   = Task.Run(ReadAsync);
            this.requests = Task.Run(ReadRequestsAsync);
        }


        /// <summary>
        /// The channel of Hermod underneath, for what the tests do to it directly.
        /// </summary>
        public SshMuxChannel Channel
            => channel;

        /// <summary>
        /// How the server's stream ended, once it has.
        /// </summary>
        public RawNtpOverSshEnd? End { get; private set; }

        /// <summary>
        /// Every message the server sent, in the order they came, each without its length.
        /// </summary>
        public List<Byte[]> Received { get; } = [];


        /// <summary>
        /// Send octets as they are, in one write.
        /// </summary>
        public Task SendRawAsync(Byte[] octets, CancellationToken cancellationToken = default)
            => channel.SendDataAsync(octets, cancellationToken).AsTask();

        /// <summary>
        /// Send one message behind its length, in one write.
        /// </summary>
        public Task SendAsync(Byte[] message, CancellationToken cancellationToken = default)
            => SendRawAsync(RawNtpOverSsh.Frame(message), cancellationToken);

        /// <summary>
        /// The next message, or null when none came in time or the stream has ended.
        /// </summary>
        public async Task<Byte[]?> ReceiveAsync(TimeSpan? timeout = null, CancellationToken cancellationToken = default)
        {

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout ?? TimeSpan.FromSeconds(5));

            try
            {
                return await messages.Reader.ReadAsync(timeoutCts.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return null;
            }
            catch (ChannelClosedException)
            {
                return null;
            }

        }

        /// <summary>
        /// The exit-status the server ended the channel with, or null where it ended it without one,
        /// or did not end it in time.
        /// </summary>
        public async Task<UInt32?> ExitStatusAsync(TimeSpan? timeout = null)
        {
            var done = await Task.WhenAny(exitStatus.Task, Task.Delay(timeout ?? TimeSpan.FromSeconds(5)));
            return done == exitStatus.Task ? await exitStatus.Task : null;
        }

        /// <summary>
        /// Whether the server's stream ended within the timeout.
        /// </summary>
        public async Task<Boolean> EndedAsync(TimeSpan? timeout = null)
            => await Task.WhenAny(reader, Task.Delay(timeout ?? TimeSpan.FromSeconds(5))) == reader;

        /// <summary>
        /// End the channel from this side, with EOF alone: the server still answers what it has.
        /// </summary>
        public Task SendEofAsync()
            => channel.SendEofAsync().AsTask();


        private async Task ReadAsync()
        {

            var input = channel.Input;

            try
            {

                while (true)
                {

                    var length = new Byte[2];
                    var got    = await FillAsync(input, length);

                    if (got == 0) { End = RawNtpOverSshEnd.EndOfStream; break; }
                    if (got <  2) { End = RawNtpOverSshEnd.Truncated;   break; }

                    var size   = BinaryPrimitives.ReadUInt16BigEndian(length);

                    if (size < RawNtpOverSsh.MinLength) { End = RawNtpOverSshEnd.TooShort; break; }

                    var message = new Byte[size];

                    if (await FillAsync(input, message) < size) { End = RawNtpOverSshEnd.Truncated; break; }

                    lock (Received)
                        Received.Add(message);

                    messages.Writer.TryWrite(message);

                }

            }
            catch
            {
                End ??= RawNtpOverSshEnd.EndOfStream;
            }
            finally
            {
                messages.Writer.TryComplete();
            }

        }

        private async Task ReadRequestsAsync()
        {

            try
            {

                while (await channel.ReadRequestAsync() is SshChannelRequest request)
                {
                    if (request.Type == "exit-status" && request.Data.Length >= 4)
                    {
                        exitStatus.TrySetResult(BinaryPrimitives.ReadUInt32BigEndian(request.Data));
                        return;
                    }
                }

            }
            catch
            { }
            finally
            {
                exitStatus.TrySetResult(null);
            }

        }

        private static async Task<Int32> FillAsync(Stream input, Byte[] buffer)
        {

            var total = 0;

            while (total < buffer.Length)
            {
                var read = await input.ReadAsync(buffer.AsMemory(total));
                if (read == 0)
                    break;
                total += read;
            }

            return total;

        }


        public async ValueTask DisposeAsync()
        {
            try { await channel.CloseAsync(CancellationToken.None); } catch { }
            try { await Task.WhenAny(reader, Task.Delay(1000)); } catch { }
        }

    }

}
