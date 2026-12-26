#!/usr/bin/env python3
"""Cherry - package the complete source + built binary into cherry.zip."""
import os, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "cherry.zip")

INCLUDE_DIRS = ["include", "src", "gui", "native-rs", "tests", "samples"]
INCLUDE_FILES = [
    "README.md", "Makefile", "CMakeLists.txt",
    "build_windows.bat", "build_windows_mingw.sh",
]
INCLUDE_BIN = ["cherry"]           # built Linux ELF (cherry.exe built on Windows)

SKIP_EXT = {".o"}                  # skip object files

def add_file(zf, path, arcname):
    if os.path.splitext(path)[1] in SKIP_EXT:
        return
    zf.write(path, arcname)
    print("  +", arcname)

def main():
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for d in INCLUDE_DIRS:
            base = os.path.join(ROOT, d)
            if not os.path.isdir(base):
                continue
            for dirpath, _, files in os.walk(base):
                for f in files:
                    p = os.path.join(dirpath, f)
                    arc = os.path.relpath(p, ROOT)
                    add_file(zf, p, arc)
        for f in INCLUDE_FILES:
            p = os.path.join(ROOT, f)
            if os.path.isfile(p):
                add_file(zf, p, f)
        for f in INCLUDE_BIN:
            p = os.path.join(ROOT, f)
            if os.path.isfile(p):
                add_file(zf, p, f)
    print("\nCreated:", os.path.abspath(OUT))

if __name__ == "__main__":
    main()
