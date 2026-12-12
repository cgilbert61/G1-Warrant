#!/usr/bin/env python3
"""Generates a unique per-installation .env file if one does not already exist."""

from pathlib import Path
import os
import secrets


def main() -> None:
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if env_path.exists() or os.environ.get("POSTGRES_PASSWORD"):
        return

    pw = secrets.token_hex(24)
    bs = secrets.token_hex(24)
    op = secrets.token_hex(24)
    au = secrets.token_hex(24)
    it = secrets.token_hex(24)
    ig = secrets.token_hex(24)

    env_path.write_text(
        f"POSTGRES_USER=warrant\n"
        f"POSTGRES_DB=warrant\n"
        f"POSTGRES_PASSWORD={pw}\n"
        f"DATABASE_URL=postgres://warrant:{pw}@postgres:5432/warrant?sslmode=disable\n"
        f"TEST_DATABASE_URL=postgres://warrant:{pw}@postgres:5432/postgres?sslmode=disable\n"
        f"WARRANT_BOOTSTRAP_ADMIN_TOKEN=bs_{bs}\n"
        f"WARRANT_OPERATOR_TOKEN=op_{op}\n"
        f"WARRANT_AUTOMATION_TOKEN=au_{au}\n"
        f"WARRANT_INTAKE_TOKEN=in_{it}\n"
        f"WARRANT_IGA_TOKEN=ig_{ig}\n",
        encoding="utf-8",
    )
    print("[init-env] Generated unique per-installation random credentials in .env")


if __name__ == "__main__":
    main()
