"""Runs the p384cli driver: one request per line in, one answer per line out."""

import subprocess


def run(binary, lines):
    """Sends the lines, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout.splitlines()


def run_bytes(binary, data):
    """Sends raw bytes, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input=data, capture_output=True)
    return proc.returncode, proc.stdout.decode().splitlines()


def answers(binary, lines):
    """Answers to well-formed requests: one line each, and exit status 0."""
    status, out = run(binary, lines)
    if status != 0:
        raise SystemExit(f"FAIL: the driver exited with status {status} on well-formed input")
    if len(out) != len(lines):
        raise SystemExit(f"FAIL: {len(lines)} requests but {len(out)} answers")
    return out
