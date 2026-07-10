#!/usr/bin/env python3
"""Simple SIEM - entry point."""

import argparse

import uvicorn

from siem import config
from siem.database import init_db


def main() -> None:
    parser = argparse.ArgumentParser(description="Simple SIEM - Security Event Manager")
    parser.add_argument("--host", default=config.HOST, help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=config.PORT, help="Port (default: 8080)")
    parser.add_argument("--init-only", action="store_true", help="Initialize database and exit")
    args = parser.parse_args()

    init_db()

    if args.init_only:
        print(f"Database initialized at {config.DB_PATH}")
        return

    print(f"Starting Simple SIEM on http://{args.host}:{args.port}")
    print("Press Ctrl+C to stop")
    uvicorn.run("siem.api:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
