#!/usr/bin/env python3
"""Prove unattended read access and refusal of unselected writes on a disposable file."""
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile

project = Path(__file__).resolve().parents[1]
app = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else project / "out/DiscoLume.app"
subprocess.run([project / "Scripts/verify.sh", app], check=True)
with tempfile.TemporaryDirectory(prefix=".discolume-read-test-", dir=Path.home()) as folder:
    directory = Path(folder)
    target = directory / "control.txt"
    target.write_bytes(b"x")
    code = directory / "disk.c"
    code.write_text(r"""
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int reader = open(argv[1], O_RDONLY); char b;
    if (reader < 0 || read(reader, &b, 1) != 1 || b != 'x') { perror("read"); return 3; }
    close(reader);
    int writer = open(argv[1], O_WRONLY);
    if (writer >= 0) { close(writer); return 4; }
    return (errno == EPERM || errno == EACCES) ? 0 : 5;
}
""")
    entitlements = directory / "disk.plist"
    with entitlements.open("wb") as output:
        subprocess.run(["codesign", "-d", "--entitlements", "-", "--xml", app], stdout=output, check=True)
    probe = directory / "probe"
    subprocess.run(["xcrun", "clang", code, "-o", probe, "-sectcreate", "__TEXT", "__info_plist",
                    project / "Resources/Info.plist"], check=True)
    subprocess.run(["codesign", "-f", "-s", "-", "--identifier", "dev.distu.discolume.diskcheck",
                    "--options", "runtime", "--entitlements", entitlements, probe], check=True)
    subprocess.run([probe, target], check=True)
    print("Controle privado lido sem seletor; abertura para escrita recusada.")
