#!/usr/bin/env python3
"""Positive and negative loopback controls. Never contacts an external host."""
from pathlib import Path
import errno
import os
import plistlib
import socket
import subprocess
import sys
import tempfile

source = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_len = sizeof(address);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(atoi(argv[1]));
    int outgoing = socket(AF_INET, SOCK_STREAM, 0);
    int out_error = outgoing < 0 ? errno : 0;
    if (outgoing >= 0 && connect(outgoing, (struct sockaddr *)&address, sizeof(address)) < 0) out_error = errno;
    if (outgoing >= 0) close(outgoing);
    address.sin_port = 0;
    int incoming = socket(AF_INET, SOCK_STREAM, 0);
    int in_error = incoming < 0 ? errno : 0;
    if (incoming >= 0 && (bind(incoming, (struct sockaddr *)&address, sizeof(address)) < 0 || listen(incoming, 1) < 0))
        in_error = errno;
    if (incoming >= 0) close(incoming);
    printf("%d %d\n", out_error, in_error);
    return 0;
}
"""
project = Path(__file__).resolve().parents[1]
app = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else project / "out/DiscoLume.app"
subprocess.run([project / "Scripts/verify.sh", app], check=True)
entitlements = subprocess.check_output(["codesign", "-d", "--entitlements", "-", "--xml", app], stderr=subprocess.DEVNULL)
with tempfile.TemporaryDirectory() as directory, socket.socket() as server:
    base = Path(directory)
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = str(server.getsockname()[1])
    probe = base / "Probe"
    (base / "probe.c").write_text(source)
    (base / "entitlements.plist").write_bytes(entitlements)
    # Only the sibling test process contains socket calls, never the shipped executable.
    plist = {"CFBundleIdentifier": "dev.distu.discolume.nettest", "CFBundleName": "Network Policy Probe"}
    (base / "Info.plist").write_bytes(plistlib.dumps(plist))
    subprocess.run(["xcrun", "clang", base / "probe.c", "-o", probe, "-sectcreate", "__TEXT", "__info_plist",
                    base / "Info.plist"], check=True)

    def result():
        output = subprocess.check_output([probe, port], timeout=8, text=True)
        return tuple(map(int, output.strip().split()))

    if result() != (0, 0):
        raise SystemExit("A amostra de controle não conseguiu conectar e escutar.")
    subprocess.run(["codesign", "-f", "-s", "-", "--identifier", plist["CFBundleIdentifier"], "--options", "runtime",
                    "--entitlements", base / "entitlements.plist", probe], check=True)
    outbound, inbound = result()
    denied = {errno.EPERM, errno.EACCES}
    if outbound not in denied or inbound not in denied:
        raise SystemExit(f"Esperava bloqueio pelo sistema. Recebido: saída={outbound}, entrada={inbound}")
    print(f"Controle conectado e escutando. Mesmas permissões do app: saída e entrada negadas ({outbound}, {inbound}).")
