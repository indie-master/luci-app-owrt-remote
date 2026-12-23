#!/usr/bin/env python3
"""Deploy a locally signed HUB and catalogue with one private operation log."""
import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile


def report(command, verbose=False, output=None, log_directory="/var/tmp"):
    output = output or sys.stdout
    tty = output.isatty()
    fd, log = tempfile.mkstemp(prefix="ro-deploy-release.", suffix=".log", dir=log_directory)
    checkpoint = None
    catalogue = False
    last = ''
    proc = None
    previous_handlers = {}
    def emit(line):
        print(line, file=output, flush=True)

    def progress(message):
        if not verbose:
            if tty:
                print("\r\033[2K" + message, end="", file=output, flush=True)
            else:
                emit(message)

    def forward(signum, _frame):
        if proc is not None and proc.poll() is None:
            proc.send_signal(signum)

    emit("ROUTER ORCHESTRATOR · Signed release")
    emit("────────────────────────────────────────")
    progress("1/4 · Проверка исходников, подписи и HUB")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as transcript:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="utf-8", errors="replace",
                                    bufsize=1, start_new_session=True)
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous_handlers[signum] = signal.signal(signum, forward)
            with proc.stdout:
                for line in proc.stdout:
                    if line.strip():
                        last = line.strip()
                    transcript.write(line)
                    transcript.flush()
                    if verbose:
                        emit(line.rstrip("\n"))
                    if line.startswith("Checkpoint "):
                        checkpoint = line.strip().split(" ", 1)[1]
                    if line.startswith("Preflight passed:"):
                        progress("2/4 · Резервирование и обновление HUB")
                    if line.startswith(("v126 HUB ready.", "HUB already committed.")):
                        progress("3/4 · Активация подписанного каталога")
                    if re.fullmatch(r"Catalogue [1-9][0-9]{0,8} verified through local and public HUB\. Agents unchanged\.\n?", line):
                        catalogue = True
                        progress("4/4 · Локальный и публичный HUB проверены")
            code = proc.wait()
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait()
        if tty and not verbose:
            print("\r\033[2K", end="", file=output, flush=True)
        emit("────────────────────────────────────────")
        emit("Журнал          " + log)
        if checkpoint:
            emit("Checkpoint      " + checkpoint)
    if code == 0 and catalogue:
        emit("HUB / каталог   PASS")
        emit("Роутеры          UNCHANGED")
        emit("HOLD             UNCHANGED")
        return 0
    emit("Результат        FAIL · подробности в журнале")
    if last and not verbose:
        emit(last)
    return code or 1


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--revision", required=True)
    cli.add_argument("--release", type=Path, required=True)
    cli.add_argument("--installation", type=Path)
    cli.add_argument("--expect-hold-disabled", action="store_true")
    cli.add_argument("--verbose", action="store_true")
    args = cli.parse_args()
    if os.geteuid() != 0:
        cli.error("Run as root on the approved HUB host")
    os.umask(0o077)
    command = [sys.executable, "-B", str(Path(__file__).resolve().with_name("upgrade_belt_hub.py")),
               "--revision", args.revision, "--release", str(args.release), "--activate-catalogue"]
    if args.installation:
        command += ["--installation", str(args.installation)]
    if args.expect_hold_disabled:
        command.append("--expect-hold-disabled")
    return report(command, args.verbose)


if __name__ == "__main__":
    sys.exit(main())
