#!/usr/bin/env python3
"""Generate clangd flags for src/main.c from the configured Pico SDK build."""

import json
import os
from pathlib import Path
import shlex
import subprocess


def main():
    root = Path(__file__).resolve().parent
    build = root / "build"
    subprocess.run(
        [
            "cmake",
            "-S",
            str(root),
            "-B",
            str(build),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        ],
        check=True,
    )

    entries = json.loads((build / "compile_commands.json").read_text())
    entry = next(e for e in entries if Path(e["file"]) == root / "src/main.c")
    args = entry.get("arguments") or shlex.split(entry["command"])
    compiler = args[0]
    target = subprocess.check_output([compiler, "-dumpmachine"], text=True).strip()
    flags = ["--target=" + target]
    machine = []
    args = iter(args[1:])
    for arg in args:
        if arg in ("-I", "-isystem", "-iquote", "-include"):
            path = Path(next(args))
            if not path.is_absolute():
                path = Path(entry["directory"]) / path
            flags.extend([arg, str(path)])
        elif arg.startswith(("-D", "-I", "-std=", "-m")):
            flags.append(arg)
            if arg.startswith("-m"):
                machine.append(arg)
        elif arg in ("-o", "-MF", "-MT", "-MQ"):
            next(args)

    # clangd also needs the cross compiler's C library headers.
    result = subprocess.run(
        [compiler, *machine, "-E", "-v", "-x", "c", "-"],
        input="",
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "LC_ALL": "C"},
    )
    collecting = False
    for line in result.stderr.splitlines():
        if line == "#include <...> search starts here:":
            collecting = True
        elif line == "End of search list.":
            collecting = False
        elif collecting:
            flags.extend(["-isystem", line.strip()])

    output = root / "compile_flags.txt"
    output.write_text("\n".join(flags) + "\n")
    print(f"Generated {output}")


if __name__ == "__main__":
    main()
