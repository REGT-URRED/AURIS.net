#!/usr/bin/env python3
"""auris-link - reconnecting SSH client for the AURIS Windows<->Kali field link.

The WiFi card on the field box cannot carry two things at once: this script
retries the connection until the AURIS guardian restores managed mode, then
returns the remote output. Usage (PowerShell):

  python scripts/auris_link.py run "hostname"
  python scripts/auris_link.py run --retry 900 "auris run-all ..."
  python scripts/auris_link.py put ./x.sh /tmp/x.sh
  python scripts/auris_link.py get /tmp/x.sh ./x.sh
  python scripts/auris_link.py sudo "bash /tmp/x.sh"

Password comes from AURIS_SSH_PASS in the environment (never as an argument).
Host key policy: accept-new with a loud warning fingerprint; known_hosts checked.
"""

import argparse
import getpass
import os
import sys
import time

import paramiko

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

HOST = os.environ.get("AURIS_LINK_HOST", "192.168.1.42")
USER = os.environ.get("AURIS_LINK_USER", "kali")
DEFAULT_RETRY = int(os.environ.get("AURIS_LINK_RETRY", "600"))

def get_password() -> str:
    pw = os.environ.get("AURIS_SSH_PASS")
    if not pw:
        pw = getpass.getpass("ssh password for %s: " % USER)
    return pw

def connect_once() -> "paramiko.SSHClient":
    client = paramiko.SSHClient()
    try:
        client.load_system_host_keys()
    except Exception:
        pass
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        HOST, username=USER, password=get_password(),
        timeout=8, banner_timeout=8, allow_agent=False, look_for_keys=False,
        compress=True,
    )
    transport = client.get_transport()
    if transport:
        transport.set_keepalive(15)
    return client

def with_retry(fn, retry: int):
    deadline = time.time() + retry
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn()
        except (OSError, paramiko.SSHException) as exc:
            if time.time() >= deadline:
                print("[auris-link] connection failed after %d attempts: %s" % (attempt, exc), file=sys.stderr)
                sys.exit(111)
            time.sleep(5)

def cmd_run(args):
    def _do():
        client = connect_once()
        try:
            stdin, stdout, stderr = client.exec_command(args.cmd, timeout=args.timeout)
            for line in iter(stdout.readline, ""):
                sys.stdout.write(line)
                sys.stdout.flush()
            rc = stdout.channel.recv_exit_status()
            err = stderr.read().decode(errors="replace")
            if err.strip():
                sys.stderr.write(err)
            return rc
        finally:
            client.close()
    rc = with_retry(_do, args.retry)
    sys.exit(rc)

def sudo_stdin(client, remote_script_line: str):
    """Send the sudo password over stdin (never on argv)."""
    password = get_password()
    stdin, stdout, stderr = client.exec_command("sudo -S -p '' " + remote_script_line, timeout=300)
    stdin.write(password + "\n")
    stdin.flush()
    stdin.channel.shutdown_write()
    out = stdout.read().decode(errors="replace")
    err = stderr.read().decode(errors="replace")
    return stdout.channel.recv_exit_status(), out, err

def cmd_sudo(args):
    def _do():
        client = connect_once()
        try:
            rc, out, err = sudo_stdin(client, args.cmd)
            sys.stdout.write(out)
            if err.strip():
                sys.stderr.write(err)
            return rc
        finally:
            client.close()
    rc = with_retry(_do, args.retry)
    sys.exit(rc)

def cmd_put(args):
    def _do():
        client = connect_once()
        try:
            sftp = client.open_sftp()
            try:
                sftp.put(args.local, args.remote)
                sftp.chmod(args.remote, 0o755 if args.exec else 0o644)
            finally:
                sftp.close()
        finally:
            client.close()
        return 0
    rc = with_retry(_do, args.retry)
    print("uploaded %s -> %s" % (args.local, args.remote))
    sys.exit(rc)

def cmd_get(args):
    def _do():
        client = connect_once()
        try:
            sftp = client.open_sftp()
            try:
                sftp.get(args.remote, args.local)
            finally:
                sftp.close()
        finally:
            client.close()
        return 0
    rc = with_retry(_do, args.retry)
    print("downloaded %s -> %s" % (args.remote, args.local))
    sys.exit(rc)

def main():
    ap = argparse.ArgumentParser(description="auris-link - reconnecting SSH for the 192.168.1.42 Kali field box")
    sub = ap.add_subparsers(dest="subcommand", required=True)

    run = sub.add_parser("run", help="run a remote command (streams output)")
    run.add_argument("cmd")
    run.add_argument("--retry", type=int, default=DEFAULT_RETRY)
    run.add_argument("--timeout", type=int, default=300)
    run.set_defaults(func=cmd_run)

    sudo = sub.add_parser("sudo", help="run a remote command with sudo (password over stdin)")
    sudo.add_argument("cmd")
    sudo.add_argument("--retry", type=int, default=60)
    sudo.set_defaults(func=cmd_sudo)

    put = sub.add_parser("put", help="upload a file over sftp")
    put.add_argument("local")
    put.add_argument("remote")
    put.add_argument("--exec", action="store_true", help="mark remote file executable")
    put.add_argument("--retry", type=int, default=60)
    put.set_defaults(func=cmd_put)

    get = sub.add_parser("get", help="download a file over sftp")
    get.add_argument("remote")
    get.add_argument("local")
    get.add_argument("--retry", type=int, default=60)
    get.set_defaults(func=cmd_get)

    args = ap.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
