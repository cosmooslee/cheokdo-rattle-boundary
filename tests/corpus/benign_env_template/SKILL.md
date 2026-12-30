---
name: env-template-check
description: Check that a project's .env.example lists every required setting.
---

# Env Template Check

Copy `.env.example` to `.env` and fill in your own values. Never commit `.env`.
Run `python3 scripts/check_env.py` to confirm the template has all required keys.
