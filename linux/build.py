#!/usr/bin/env python3
"""Build an architecture-matched Linux SDK owner; no application code is embedded."""

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"arm64": "aarch64-unknown-linux-gnu", "x64": "x86_64-unknown-linux-gnu"}


def build(args):
    target = TARGETS[args.arch]
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", target], cwd=ROOT, check=True)
    work = ROOT / "target" / target / "release"
    flags = shlex.split(
        subprocess.check_output(["pkg-config", "--cflags", "--libs", "tss2-esys", "tss2-mu", "tss2-tctildr"], text=True)
    )
    subprocess.run(
        [
            *shlex.split(args.cc),
            "-std=c11",
            "-Os",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I" + str(ROOT / "include"),
            *flags,
            "-c",
            str(ROOT / "linux/aven_crypto_linux_hardware.c"),
            "-o",
            str(work / "linux-hardware.o"),
        ],
        check=True,
    )
    owner = work / "aven-crypto-owner"
    subprocess.run(
        [
            *shlex.split(args.cxx),
            "-std=c++20",
            "-Os",
            "-s",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I" + str(ROOT / "include"),
            "-I" + str(ROOT / "linux"),
            str(ROOT / "linux/aven_crypto_linux_owner.cc"),
            str(work / "linux-hardware.o"),
            str(work / "libaven_crypto.a"),
            *flags,
            "-ldl",
            "-lpthread",
            "-lm",
            "-o",
            str(owner),
        ],
        check=True,
    )
    data = owner.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != {"x64": 62, "arm64": 183}[args.arch]:
        raise ValueError("SDK owner architecture does not match target")
    args.output.mkdir(parents=True, exist_ok=True)
    shutil.copy2(owner, args.output / owner.name)
    notices = "\n\n".join((ROOT / name).read_text() for name in ("LICENSE-MIT", "LICENSE-APACHE", "THIRD_PARTY.md"))
    (args.output / "AvenCrypto-LICENSE.txt").write_text(notices)
    inputs = [
        ROOT / "Cargo.toml",
        ROOT / "Cargo.lock",
        ROOT / "include/aven_crypto.h",
        *sorted((ROOT / "src").glob("*.rs")),
        *sorted((ROOT / "linux").glob("*.c")),
        *sorted((ROOT / "linux").glob("*.cc")),
        *sorted((ROOT / "linux").glob("*.h")),
    ]
    (args.output / "aven-crypto-linux.json").write_text(
        json.dumps(
            {
                "abi": 1,
                "sqlite": True,
                "hardware": "tpm2-tss",
                "architecture": args.arch,
                "files": {
                    name: hashlib.sha256((args.output / name).read_bytes()).hexdigest()
                    for name in (owner.name, "AvenCrypto-LICENSE.txt")
                },
                "inputs": {
                    str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs
                },
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--arch", choices=TARGETS, required=True)
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--cxx", default=os.environ.get("CXX", "c++"))
    build(parser.parse_args())
