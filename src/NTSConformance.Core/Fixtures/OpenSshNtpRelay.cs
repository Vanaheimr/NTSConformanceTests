using System.Text;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

namespace NTSConformance.Core.Fixtures
{

    /// <summary>
    /// NTP over SSH (section 10 of the white paper "NTS Key Establishment over SSH") served by
    /// software that knows nothing of it: OpenSSH's sshd, whose subsystem
    /// <c>ntp@open.charging.cloud</c> is <c>interop/ntp-over-ssh-relay/ntp-over-ssh-relay.py</c>,
    /// in front of a chronyd that answers on the loopback interface over UDP. All of it inside WSL,
    /// or natively on a Linux host; sshd and chronyd run as root, as they would in production.
    /// </summary>
    public sealed class OpenSshNtpServerFixture : IAsyncDisposable
    {

        /// <summary>
        /// The relay's file name, as the test projects copy it next to their assemblies.
        /// </summary>
        public const String RelayFileName = "ntp-over-ssh-relay.py";

        private readonly String workingDirectory;
        private readonly ISshHostKey clientKey;


        private OpenSshNtpServerFixture(String       vmAddress,
                                        IPPort       sshPort,
                                        IPPort       ntpPort,
                                        Byte[]       hostKey,
                                        ISshHostKey  clientKey,
                                        String       workingDirectory)
        {
            VmAddress              = vmAddress;
            SSHPort                = sshPort;
            NTPPort                = ntpPort;
            HostKey                = hostKey;
            this.clientKey         = clientKey;
            this.workingDirectory  = workingDirectory;
        }


        /// <summary>Where this test process reaches sshd.</summary>
        public String VmAddress { get; }

        /// <summary>sshd's port.</summary>
        public IPPort SSHPort   { get; }

        /// <summary>chronyd's port, on the loopback interface of WSL alone.</summary>
        public IPPort NTPPort   { get; }

        /// <summary>sshd's host key, as a client pins it.</summary>
        public Byte[] HostKey   { get; }


        /// <summary>
        /// Start chronyd and sshd. Null where WSL, sshd, chronyd or python3 is missing, or where
        /// either did not come up.
        /// </summary>
        /// <param name="relayScript">The relay, as this process sees it.</param>
        /// <param name="chronyd">The chronyd to serve the time: Debian's by default, or chrony-ntp5, which answers NTPv5 too.</param>
        /// <param name="workingDirectory">A directory inside WSL of this fixture's own.</param>
        /// <param name="relayOptions">Options for the relay's server role, such as <c>--idle 2</c>.</param>
        /// <param name="startupTimeout">How long chronyd and sshd may take to listen.</param>
        public static async Task<OpenSshNtpServerFixture?> StartAsync(String     relayScript,
                                                                      String?    chronyd           = null,
                                                                      String?    workingDirectory  = null,
                                                                      String     relayOptions      = "",
                                                                      TimeSpan?  startupTimeout    = null)
        {

            var daemon     = chronyd          ?? "/usr/sbin/chronyd";
            var directory  = workingDirectory ?? $"/tmp/ntp-over-ssh-openssh-{Guid.NewGuid():N}";

            if (!Wsl.IsAvailable || !Wsl.HasTool("sshd") || !Wsl.HasTool("python3") ||
                (chronyd is null && !Wsl.HasTool("chronyd")) ||
                Wsl.VmAddress is not String vmAddress)
                return null;

            var ntpPort    = Random.Shared.Next(20000, 30000);
            var sshPort    = Random.Shared.Next(30000, 40000);

            var hostKey    = SshHostKey.GenerateEd25519();
            var clientKey  = SshHostKey.GenerateEd25519();

            // The relay logs to a file: sshd runs a subsystem through the login shell, which takes
            // the redirection, and its stderr would otherwise go to the client as extended data.
            var subsystem  = $"/usr/bin/python3 {directory}/relay.py -v server 127.0.0.1 {ntpPort} {relayOptions} 2>>{directory}/relay.log";

            var setup = Wsl.Run(
                $"set -e; " +
                $"mkdir -p {directory} /run/sshd; chmod 700 {directory}; cd {directory}; " +
                // Without the carriage returns a checkout on Windows may have given it.
                $"tr -d '\\r' < '{Wsl.ToWslPath(relayScript)}' > relay.py; " +
                $"echo {Base64(OpenSshPrivateKey.Format(hostKey))} | base64 -d > host_key; chmod 600 host_key; " +
                $"echo '{new SshPublicKey(clientKey.PublicKeyBlob).ToAuthorizedKeyLine()}' > authorized_keys; " +
                $"printf '%s\\n' " +
                $"  'port {ntpPort}' " +
                $"  'bindaddress 127.0.0.1' " +
                $"  'local stratum 10' " +
                $"  'allow 127.0.0.1' " +
                $"  'cmdport 0' " +
                $"  'bindcmdaddress /' " +
                $"  'pidfile {directory}/chronyd.pid' " +
                $"  'driftfile {directory}/drift' " +
                $"  'user root' " +
                $"  > chrony.conf; " +
                $"printf '%s\\n' " +
                $"  'Port {sshPort}' " +
                $"  'ListenAddress 0.0.0.0' " +
                $"  'HostKey {directory}/host_key' " +
                $"  'PidFile {directory}/sshd.pid' " +
                $"  'AuthorizedKeysFile {directory}/authorized_keys' " +
                $"  'StrictModes no' " +
                $"  'UsePAM no' " +
                $"  'PasswordAuthentication no' " +
                $"  'KbdInteractiveAuthentication no' " +
                $"  'PermitRootLogin prohibit-password' " +
                $"  'Subsystem ntp@open.charging.cloud {subsystem}' " +
                $"  > sshd_config; " +
                $"{daemon} -x -f {directory}/chrony.conf -l {directory}/chronyd.log; " +
                $"/usr/sbin/sshd -f {directory}/sshd_config -E {directory}/sshd.log; " +
                $"echo SETUP_OK",
                TimeSpan.FromSeconds(60),
                asRoot: true);

            if (!setup.StdOut.Contains("SETUP_OK"))
            {
                Stop(directory);
                return null;
            }

            var deadline = DateTime.UtcNow + (startupTimeout ?? TimeSpan.FromSeconds(20));

            while (DateTime.UtcNow < deadline)
            {

                var listening = Wsl.Run($"ss -lnu 2>/dev/null | grep -c '127.0.0.1:{ntpPort} ' || true; " +
                                        $"ss -lnt 2>/dev/null | grep -c ':{sshPort} ' || true",
                                        TimeSpan.FromSeconds(15)).StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries);

                if (listening.Length == 2 && listening.All(count => Int32.TryParse(count.Trim(), out var n) && n >= 1))
                    return new OpenSshNtpServerFixture(vmAddress,
                                                       IPPort.Parse((UInt16) sshPort),
                                                       IPPort.Parse((UInt16) ntpPort),
                                                       hostKey.PublicKeyBlob,
                                                       clientKey,
                                                       directory);

                await Task.Delay(TimeSpan.FromMilliseconds(300));

            }

            Stop(directory);
            return null;

        }


        /// <summary>
        /// An SSH connection to sshd, as root with the key it was given, its host key pinned.
        /// </summary>
        public ValueTask<SSHClient> ConnectAsync(CancellationToken cancellationToken = default)
        {

            var hostKey = HostKey;

            return SSHClient.Connect(VmAddress,
                                     SSHPort,
                                     new SSHClientOptions {
                                         Username       = User_Id.Parse("root"),
                                         Credentials    = [ clientKey ],
                                         VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey)
                                     },
                                     cancellationToken);

        }


        /// <summary>What sshd, the relay and chronyd logged, for a failure message.</summary>
        public String Logs()
            => Wsl.Run($"cd {workingDirectory} && for log in sshd.log relay.log chronyd.log; do echo \"--- $log\"; tail -n 30 $log 2>/dev/null; done",
                       TimeSpan.FromSeconds(15),
                       asRoot: true).StdOut;


        private static void Stop(String directory)
            => Wsl.Run($"cd {directory} 2>/dev/null && for pid in sshd.pid chronyd.pid; do test -f $pid && kill $(cat $pid) 2>/dev/null; done; " +
                       $"sleep 0.5; rm -rf {directory}; true",
                       TimeSpan.FromSeconds(20),
                       asRoot: true);

        internal static String Base64(String text)
            => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));


        public ValueTask DisposeAsync()
        {
            Stop(workingDirectory);
            return ValueTask.CompletedTask;
        }

    }


    /// <summary>
    /// NTP over SSH asked by software that knows nothing of it: OpenSSH's ssh, run by the client
    /// role of <c>ntp-over-ssh-relay.py</c> inside WSL behind a UDP port on 127.0.0.1, which any NTP
    /// client can be pointed at. The channel goes to an SSH server of the test process's, such as
    /// Norn's, whose host key ssh pins in a known_hosts of its own.
    /// </summary>
    public sealed class OpenSshNtpClientRelay : IAsyncDisposable
    {

        private readonly String workingDirectory;
        private readonly System.Diagnostics.Process process;


        private OpenSshNtpClientRelay(IPPort port, String workingDirectory, System.Diagnostics.Process process)
        {
            Port                   = port;
            this.workingDirectory  = workingDirectory;
            this.process           = process;
        }


        /// <summary>The relay's UDP port, on 127.0.0.1 inside WSL.</summary>
        public IPPort Port { get; }


        /// <summary>
        /// Start the relay with ssh behind it. Null where WSL, ssh or python3 is missing, or where
        /// the relay did not come up.
        /// </summary>
        /// <param name="relayScript">The relay, as this process sees it.</param>
        /// <param name="sshHost">Where the SSH server is, as WSL reaches it.</param>
        /// <param name="sshPort">The SSH server's port.</param>
        /// <param name="hostKey">The SSH server's host key, which ssh accepts and no other.</param>
        /// <param name="clientKey">The key ssh logs in with.</param>
        /// <param name="user">The user ssh logs in as.</param>
        public static async Task<OpenSshNtpClientRelay?> StartAsync(String       relayScript,
                                                                    String       sshHost,
                                                                    IPPort       sshPort,
                                                                    Byte[]       hostKey,
                                                                    ISshHostKey  clientKey,
                                                                    String       user     = "ntp",
                                                                    TimeSpan?    timeout  = null)
        {

            if (!Wsl.IsAvailable || !Wsl.HasTool("ssh") || !Wsl.HasTool("python3"))
                return null;

            var directory  = $"/tmp/ntp-over-ssh-relay-{Guid.NewGuid():N}";
            var port       = Random.Shared.Next(40000, 50000);
            var knownHost  = $"[{sshHost}]:{sshPort} {new SshPublicKey(hostKey).ToAuthorizedKeyLine()}";

            var setup = Wsl.Run(
                $"set -e; mkdir -p {directory}; chmod 700 {directory}; cd {directory}; " +
                $"tr -d '\\r' < '{Wsl.ToWslPath(relayScript)}' > relay.py; " +
                $"echo {OpenSshNtpServerFixture.Base64(OpenSshPrivateKey.Format(clientKey))} | base64 -d > client_key; chmod 600 client_key; " +
                $"echo '{knownHost}' > known_hosts; " +
                $"echo SETUP_OK",
                TimeSpan.FromSeconds(30),
                asRoot: true);

            if (!setup.StdOut.Contains("SETUP_OK"))
                return null;

            // exec: the relay is the process the pid file names, and ssh its child.
            var started = Wsl.StartDetached($"cd {directory} && echo $$ > relay.pid && " +
                                            $"exec /usr/bin/python3 {directory}/relay.py -v client 127.0.0.1 {port} -- " +
                                            $"ssh -T -i {directory}/client_key " +
                                            $"-o UserKnownHostsFile={directory}/known_hosts -o StrictHostKeyChecking=yes " +
                                            $"-o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=10 " +
                                            $"-p {sshPort} -s {user}@{sshHost} ntp@open.charging.cloud " +
                                            $"2> {directory}/relay.log",
                                            asRoot: true);

            var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(15));

            while (DateTime.UtcNow < deadline)
            {

                var listening = Wsl.Run($"ss -lnu 2>/dev/null | grep -c '127.0.0.1:{port} ' || true", TimeSpan.FromSeconds(10));

                if (Int32.TryParse(listening.StdOut.Trim(), out var count) && count >= 1)
                    return new OpenSshNtpClientRelay(IPPort.Parse((UInt16) port), directory, started);

                await Task.Delay(TimeSpan.FromMilliseconds(300));

            }

            Stop(directory, started);
            return null;

        }


        /// <summary>What the relay and ssh wrote to stderr, for a failure message.</summary>
        public String Log()
            => Wsl.Run($"cat {workingDirectory}/relay.log 2>/dev/null; true", TimeSpan.FromSeconds(15), asRoot: true).StdOut;


        /// <summary>Whether the relay, and with it ssh, still runs.</summary>
        public Boolean IsRunning
            => Wsl.Run($"kill -0 $(cat {workingDirectory}/relay.pid) 2>/dev/null && echo RUNNING; true",
                       TimeSpan.FromSeconds(10),
                       asRoot: true).StdOut.Contains("RUNNING");


        private static void Stop(String directory, System.Diagnostics.Process process)
        {

            Wsl.Run($"test -f {directory}/relay.pid && kill $(cat {directory}/relay.pid) 2>/dev/null; sleep 0.5; rm -rf {directory}; true",
                    TimeSpan.FromSeconds(20),
                    asRoot: true);

            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            process.Dispose();

        }


        public ValueTask DisposeAsync()
        {
            Stop(workingDirectory, process);
            return ValueTask.CompletedTask;
        }

    }

}
