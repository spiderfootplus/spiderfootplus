"""Record a real console session as an asciicast (v2). Windows only.

Makes assets/demo/scan.cast; render.py turns it into scan.gif. Needs
`pip install pywinpty pyte Pillow` and a release build. The demo:

    python -I scripts/demo/record.py scan.cast WORKDIR target/release demo.txt 116 34
    python -I scripts/demo/render.py scan.cast scan.gif --fps 8 --hold 6

demo.txt holds `spiderfootplus scan spiderfootplus.com -p passive`,
`#pause 3`, `#clear`, `spiderfootplus dossier last`, `#pause 4`, one a line.
Scan only the project's own site. Check the cast for your user name and
home path before committing it.

A cmd.exe runs in a Windows pseudo-console. The commands in the script file
are typed into it, one key at a time, and everything the console shows is
written down with its time. Nothing in the recording is made up: the typing
is done by this script, the output is whatever the programs printed.

usage: record.py OUT.cast WORKDIR BIN_DIR SCRIPT.txt [COLS ROWS]

SCRIPT.txt: one command per line. A line `#pause 1.5` waits; a line
`#clear` clears the screen.
"""
import json
import os
import queue
import re
import sys
import threading
import time

import pyte
from winpty import PtyProcess

PROMPT = "$ "
# The window title cmd sets (it is not part of what the screen shows).
TITLE = re.compile(r"\x1b\]0;[^\x07\x1b]*(?:\x07|\x1b\\)")


def main():
    out_path, workdir, bin_dir, script_path = sys.argv[1:5]
    cols = int(sys.argv[5]) if len(sys.argv) > 5 else 100
    rows = int(sys.argv[6]) if len(sys.argv) > 6 else 30
    with open(script_path, encoding="utf-8") as f:
        steps = [line.rstrip("\n") for line in f if line.strip()]

    # A plain environment: the system's own variables, the folder with the
    # binary first on PATH, a database in the working folder, and nothing
    # else that names this machine's settings.
    keep = ("SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE", "OS", "HOMEDRIVE", "HOMEPATH")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    system = os.path.join(os.environ["SystemRoot"], "System32")
    env["PATH"] = os.pathsep.join([bin_dir, system, os.environ["SystemRoot"]])
    env["PROMPT"] = "$$$S"
    env["SPIDERFOOTPLUS_DATABASE"] = "demo.db"
    env["TERM"] = "xterm-256color"
    env["COLORTERM"] = "truecolor"

    proc = PtyProcess.spawn("cmd.exe /D /Q /K", dimensions=(rows, cols), cwd=workdir, env=env)
    chunks = queue.Queue()

    def reader():
        while True:
            try:
                data = proc.read(4096)
            except EOFError:
                break
            if not data:
                if not proc.isalive():
                    break
                continue
            chunks.put((time.monotonic(), data))

    threading.Thread(target=reader, daemon=True).start()

    screen = pyte.Screen(cols, rows)
    stream = pyte.Stream(screen)
    events = []
    state = {"recording": False, "t0": 0.0, "last": time.monotonic()}

    def pump(wait):
        """Take what the console printed in the next `wait` seconds."""
        end = time.monotonic() + wait
        while True:
            left = end - time.monotonic()
            try:
                at, data = chunks.get(timeout=max(left, 0.01))
            except queue.Empty:
                if time.monotonic() >= end:
                    return
                continue
            stream.feed(data)
            state["last"] = at
            shown = TITLE.sub("", data)
            if state["recording"] and shown:
                events.append([round(at - state["t0"], 4), "o", shown])
            if time.monotonic() >= end:
                return

    def at_prompt():
        line = screen.display[screen.cursor.y].rstrip()
        return line == PROMPT.rstrip() and screen.cursor.x == len(PROMPT)

    def wait_for_prompt(limit):
        start = time.monotonic()
        while time.monotonic() - start < limit:
            pump(0.15)
            if at_prompt() and time.monotonic() - state["last"] > 0.4:
                return True
        return False

    def type_line(text):
        for ch in text:
            proc.write(ch)
            pump(0.055 if ch != " " else 0.09)
        pump(0.35)
        proc.write("\r")

    # Settle, clear the banner cmd prints, and start the recording there.
    wait_for_prompt(15)
    # UTF-8, so the dashes and dots the programs print arrive as they are.
    proc.write("chcp 65001 >nul\r")
    wait_for_prompt(15)
    proc.write("cls\r")
    wait_for_prompt(15)
    state["recording"] = True
    state["t0"] = time.monotonic()
    # The recording opens on the cleared screen as it is: the prompt, where
    # the console put it.
    events.append([0.0, "o", "\x1b[2J\x1b[%d;1H%s" % (screen.cursor.y + 1, PROMPT)])
    pump(0.8)

    ok = True
    for step in steps:
        if step.startswith("#pause"):
            pump(float(step.split()[1]))
            continue
        if step.startswith("#clear"):
            proc.write("cls\r")
            wait_for_prompt(10)
            continue
        type_line(step)
        if not wait_for_prompt(600):
            print(f"timed out waiting for: {step}", file=sys.stderr)
            ok = False
            break
        pump(1.6)
    pump(1.5)

    try:
        proc.write("exit\r")
    except Exception:
        pass

    header = {
        "version": 2,
        "width": cols,
        "height": rows,
        "timestamp": int(time.time()),
        "env": {"TERM": "xterm-256color", "SHELL": "cmd.exe"},
    }
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(header) + "\n")
        for e in events:
            f.write(json.dumps(e) + "\n")
    total = events[-1][0] if events else 0
    print(f"{len(events)} events, {total:.1f} s, ok={ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
