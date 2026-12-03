"""Real FUSE lifecycle with a fixture-only swtpm owner and synthetic credentials."""

import os
import select
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


def exercise(helper):
    processes = []
    with tempfile.TemporaryDirectory(prefix="aven-crypto-") as temporary:
        work = Path(temporary)
        os.chmod(work, 0o700)
        (work / "tpm").mkdir(mode=0o700)
        socket = str(work / "tpm.sock")
        simulator = subprocess.Popen(
            [
                "swtpm",
                "socket",
                "--tpm2",
                "--tpmstate",
                "dir=" + str(work / "tpm"),
                "--server",
                "type=unixio,path=" + socket,
                "--ctrl",
                "type=unixio,path=" + socket + ".ctrl",
                "--flags",
                "not-need-init,startup-clear",
            ],
            stderr=subprocess.DEVNULL,
        )
        app = work / "app"
        app.mkdir(mode=0o700)
        control, mount, kit = app / "vault", app / "mount", work / "recovery.key"
        control.mkdir(mode=0o700)
        vault = str(uuid.uuid4()).upper()
        identity = "Synthetic vault 2\n" + vault + "\n"
        environment = dict(os.environ, AVEN_TEST_TPM="swtpm:path=" + socket)

        def line(process):
            if not select.select([process.stdout], [], [], 130)[0]:
                raise AssertionError("owner timed out")
            answer = process.stdout.readline().decode().strip()
            if not answer:
                raise AssertionError("owner exited: " + process.stderr.read().decode())
            return answer

        def launch(mode, password="fixture-password", recovery=kit):
            process = subprocess.Popen(
                [str(helper), mode, str(control), str(mount), vault, identity, str(recovery), str(app)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=environment,
                bufsize=0,
            )
            processes.append(process)
            raw = password.encode()
            process.stdin.write(len(raw).to_bytes(2, "big") + raw)
            return process, line(process)

        def seal(process):
            process.stdin.write(b"BS")
            assert line(process) == "SEALED"
            assert process.wait(timeout=15) == 0

        try:
            time.sleep(0.5)
            initial_control, initial_mount = control, mount
            for name, destination in (
                ("inside", app / "key"),
                ("existing", work / "occupied"),
                ("symlink", work / "link"),
            ):
                control, mount = app / name, app / (name + "-mount")
                control.mkdir(mode=0o700)
                if name == "existing":
                    destination.write_bytes(b"do not overwrite")
                elif name == "symlink":
                    destination.symlink_to(work / "occupied")
                refused, answer = launch("create", recovery=destination)
                assert answer == "ERROR 17", (name, answer)
                assert refused.wait(timeout=15) != 0
                assert not (control / "data/gocryptfs.conf").exists()
            assert (work / "occupied").read_bytes() == b"do not overwrite"
            control, mount = initial_control, initial_mount
            process, answer = launch("create")
            assert answer == "READY", answer
            assert kit.stat().st_size == 90
            assert kit.stat().st_mode & 0o777 == 0o600
            payload = mount / "payload"
            marker = b"synthetic-private-payload-891123"
            payload.write_bytes(marker)
            for path in control.rglob("*"):
                if path.is_file():
                    assert marker not in path.read_bytes(), path
            duplicate, answer = launch("open")
            assert answer == "ERROR 3", answer
            assert duplicate.wait(timeout=15) != 0
            assert payload.read_bytes() == marker
            with payload.open("rb") as held:
                process.stdin.write(b"BS")
                assert line(process) == "BUSY"
                assert held.read() == marker
            assert line(process) == "SEALED"
            assert process.wait(timeout=15) == 0
            assert mount.stat().st_mode & 0o777 == 0
            wrong, answer = launch("open", "wrong-password")
            assert answer == "ERROR 12", answer
            wrong.wait(timeout=15)
            limited, answer = launch("open")
            assert answer == "ERROR 20", answer
            limited.wait(timeout=15)
            time.sleep(2)
            process, answer = launch("open")
            assert answer == "READY", answer
            assert payload.read_bytes() == marker
            # EOF seals without a UI command; no force/lazy-unmount success.
            process.stdin.close()
            assert process.wait(timeout=15) == 0
            process, answer = launch("open")
            assert answer == "READY", answer
            process.kill()
            process.wait(timeout=15)
            time.sleep(0.2)
            process, answer = launch("open")
            assert answer == "READY", answer
            assert payload.read_bytes() == marker
            seal(process)
            process, answer = launch("recover", "replacement-password")
            assert answer == "READY", answer
            assert payload.read_bytes() == marker
            seal(process)
            process, answer = launch("open", "replacement-password")
            assert answer == "READY", answer
            seal(process)
            # Refuse modified native ownership evidence without touching data.
            native = control / "native"
            original = native.read_bytes()
            native.write_bytes(original.replace(b"AVLNX002", b"AVLNX999"))
            process, answer = launch("open", "replacement-password")
            assert answer == "ERROR 18", answer
            process.wait(timeout=15)
            native.write_bytes(original)
            process, answer = launch("open", "replacement-password")
            assert answer == "READY", answer
            seal(process)
            print("PASS: encrypted payload, kit, busy seal, lease, password/cooldown, EOF, crash, recovery, tamper")
        finally:
            for process in processes:
                if process.poll() is None:
                    process.stdin.close()
                    process.wait(timeout=15)
            simulator.terminate()
            simulator.wait(timeout=10)
            if mount.exists():
                mount.chmod(0o700)


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve())
