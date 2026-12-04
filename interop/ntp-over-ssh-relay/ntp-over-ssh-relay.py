#!/usr/bin/env python3
#
# NTP over SSH for OpenSSH and any NTP server or client that speaks UDP.
#
# Section 10 of the white paper "NTS Key Establishment over SSH" carries NTPv4 and NTPv5
# messages in the channel of the SSH subsystem ntp@open.charging.cloud, each behind a
# two-octet length in network byte order (10.3), and has the server treat every message as
# the UDP datagram it would have been (10.4). This relay is that, between an SSH channel on
# stdin and stdout and a UDP socket, so that neither OpenSSH nor the NTP software has to
# change. Python 3 and its standard library, nothing else.
#
# server: sshd runs it as the subsystem, in sshd_config:
#
#     Subsystem ntp@open.charging.cloud /usr/bin/python3 /usr/local/lib/ntp-over-ssh-relay.py server 127.0.0.1 123
#
#   Every message the client writes goes to the NTP server as one datagram, from a socket of
#   the channel's own; every datagram the NTP server sends back to that socket comes out as
#   one message. The NTP server sees the relay's address, not the client's: a rate limit of
#   its own counts all SSH clients as one.
#
# client: a UDP port on this machine that asks a server over SSH, for an NTP client that
#   knows only UDP (chronyd, ntpd):
#
#     ntp-over-ssh-relay.py client 127.0.0.1 11123 -- ssh -T -s ntp@server ntp@open.charging.cloud
#
#   and "server 127.0.0.1 port 11123" in chrony.conf. Every datagram that arrives at the port
#   goes over the channel as one message; every message that comes back is sent to where the
#   last datagram came from.
#
# Exit status, as section 10.5 has it for the server: 0 when the stream ended where a length
# would have begun (or the channel was idle for --idle seconds), 1 after a protocol error -
# a length below 48, or a stream that ends within a length or a message. sshd hands it to
# the client as the channel's exit-status. In the client role the relay exits with ssh's.

import argparse
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

MIN_LENGTH = 48      # the header of NTPv4 and NTPv5 (10.3)
MAX_LENGTH = 65535   # what two octets of length can say; at least 1,280 must be read (10.3)


def log(verbose, text):
    if verbose:
        sys.stderr.write("ntp-over-ssh-relay: " + text + "\n")
        sys.stderr.flush()


def read_exactly(fd, count, timeout=None):
    """Up to count octets from fd; fewer only where the stream ends. None on a timeout before the first octet."""
    data = b""
    while len(data) < count:
        if timeout is not None and not data:
            ready, _, _ = select.select([fd], [], [], timeout)
            if not ready:
                return None
        chunk = os.read(fd, count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def read_message(fd, timeout=None):
    """('message', octets), ('end', None), ('idle', None) or ('error', why)."""
    length = read_exactly(fd, 2, timeout)
    if length is None:
        return "idle", None
    if len(length) == 0:
        return "end", None
    if len(length) < 2:
        return "error", "the stream ended within a length"
    size = struct.unpack("!H", length)[0]
    if size < MIN_LENGTH:
        return "error", "a length of %d, below %d" % (size, MIN_LENGTH)
    message = read_exactly(fd, size)
    if len(message) < size:
        return "error", "the stream ended within a message of %d octets" % size
    return "message", message


def frame(message):
    return struct.pack("!H", len(message)) + message


class Output:
    """One writer at a time, every message in one write."""

    def __init__(self, stream):
        self.stream = stream
        self.lock = threading.Lock()

    def write(self, message):
        with self.lock:
            self.stream.write(frame(message))
            self.stream.flush()


def serve(args):
    """The subsystem: stdin and stdout are the channel, the NTP server is at host and port."""

    address = socket.getaddrinfo(args.host, args.port, type=socket.SOCK_DGRAM)[0]
    udp = socket.socket(address[0], socket.SOCK_DGRAM)
    udp.connect(address[4])                      # its answers alone, from where it was asked

    output = Output(sys.stdout.buffer)
    pending = threading.Condition()
    state = {"outstanding": 0}

    def answers():
        while True:
            try:
                datagram = udp.recv(MAX_LENGTH)
            except ConnectionRefusedError:      # the ICMP of a server that is not there
                continue
            except OSError:
                return
            if not MIN_LENGTH <= len(datagram) <= MAX_LENGTH:
                continue
            try:
                output.write(datagram)
            except (BrokenPipeError, OSError):
                os._exit(0)
            with pending:
                state["outstanding"] = max(0, state["outstanding"] - 1)
                pending.notify_all()

    threading.Thread(target=answers, daemon=True).start()

    stdin = sys.stdin.fileno()

    while True:

        status, message = read_message(stdin, args.idle)

        if status == "message":
            with pending:
                state["outstanding"] += 1
            try:
                udp.send(message)
            except OSError as e:
                log(args.verbose, "not sent: %s" % e)
            continue

        if status == "error":
            log(args.verbose, message)
            sys.stdout.flush()
            os._exit(1)

        # The client's EOF: what is still being answered is answered first (10.5).
        if status == "end":
            deadline = time.monotonic() + args.linger
            with pending:
                while state["outstanding"] > 0 and time.monotonic() < deadline:
                    pending.wait(max(0.0, deadline - time.monotonic()))

        log(args.verbose, "idle for %s s" % args.idle if status == "idle" else "the client is done")
        sys.stdout.flush()
        os._exit(0)


def client(args):
    """A UDP port here, and an SSH command whose stdin and stdout are the channel."""

    if not args.command:
        sys.exit("client: give the SSH command after --")

    address = socket.getaddrinfo(args.host, args.port, type=socket.SOCK_DGRAM)[0]
    udp = socket.socket(address[0], socket.SOCK_DGRAM)
    udp.bind(address[4])

    ssh = subprocess.Popen(args.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    output = Output(ssh.stdin)
    asker = {"address": None}

    def requests():
        while True:
            try:
                datagram, sender = udp.recvfrom(MAX_LENGTH)
            except OSError:
                return
            if not MIN_LENGTH <= len(datagram) <= MAX_LENGTH:
                continue
            asker["address"] = sender
            try:
                output.write(datagram)
            except (BrokenPipeError, OSError):
                return

    threading.Thread(target=requests, daemon=True).start()

    channel = ssh.stdout.fileno()

    while True:
        status, message = read_message(channel)
        if status != "message":
            if status == "error":
                log(args.verbose, "from the server: " + message)
            break
        if asker["address"] is not None:
            udp.sendto(message, asker["address"])

    code = ssh.wait()
    log(args.verbose, "ssh exited with %d" % code)
    os._exit(1 if status == "error" and code == 0 else code)


def main():

    parser = argparse.ArgumentParser(description="NTP over SSH (subsystem ntp@open.charging.cloud) for OpenSSH and UDP")
    parser.add_argument("-v", "--verbose", action="store_true", help="say on stderr what happens")
    roles = parser.add_subparsers(dest="role", required=True)

    server = roles.add_parser("server", help="run by sshd as the subsystem; relays to an NTP server over UDP")
    server.add_argument("host", help="the NTP server, usually 127.0.0.1")
    server.add_argument("port", type=int, nargs="?", default=123)
    server.add_argument("--idle", type=float, default=1200.0,
                        help="end a channel idle for this many seconds with exit-status 0 (10.5: at least 1200)")
    server.add_argument("--linger", type=float, default=2.0,
                        help="after the client's EOF, wait this long at most for the answers still due")

    relay = roles.add_parser("client", help="a UDP port that relays over an SSH command")
    relay.add_argument("host", help="the address to listen on, usually 127.0.0.1")
    relay.add_argument("port", type=int)
    relay.add_argument("command", nargs=argparse.REMAINDER,
                       help="-- and the SSH command, e.g. ssh -T -s ntp@server ntp@open.charging.cloud")

    args = parser.parse_args()

    if args.role == "client" and args.command[:1] == ["--"]:
        args.command = args.command[1:]

    serve(args) if args.role == "server" else client(args)


if __name__ == "__main__":
    main()
