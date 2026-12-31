"""Builds hidden.exe, a .NET program with an encrypted assembly in its resources.

    python tests/programs/hidden.py OUT.exe [x64|x86|anycpu]
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CSC = "C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"


def build(out, platform="anycpu"):
    with tempfile.TemporaryDirectory() as d:
        part, locked = os.path.join(d, "part.dll"), os.path.join(d, "part.bin")
        pad = os.path.join(d, "pad.bin")
        with open(pad, "wb") as f:
            f.write(bytes(20000))
        subprocess.run([CSC, "/nologo", "/o", "/target:library", f"/resource:{pad},pad", f"/out:{part}", os.path.join(HERE, "hidden_part.cs")], check=True)
        with open(part, "rb") as f:
            b = f.read()
        with open(locked, "wb") as f:
            f.write(bytes(x ^ 0x5A ^ (i & 255) for i, x in enumerate(b)))
        cmd = [CSC, "/nologo", "/o", f"/platform:{platform}", f"/resource:{locked},part", f"/out:{os.path.abspath(out)}", os.path.join(HERE, "hidden.cs")]
        subprocess.run(cmd, check=True)


if __name__ == "__main__":
    build(*sys.argv[1:])
