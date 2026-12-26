#!/usr/bin/env python3
"""Shadow313 NEXUS OpenAPI TypeScript client generator.

Usage:
  python3 scripts/generate-ts-client.py

Requirements:
  pip install requests
  npm install -g @openapitools/openapi-generator-cli
"""

import json
import subprocess
from pathlib import Path

import requests

API_BASE = "http://localhost:8000"
OUTPUT_DIR = "shadow313_sdk/ts-client"


def generate():
    print("Fetching OpenAPI spec from Shadow313 API...")
    try:
        response = requests.get(
            f"{API_BASE}/api/openapi.json",
            timeout=5,
            allow_redirects=False,
        )
        if 300 <= response.status_code < 400:
            raise RuntimeError("OpenAPI endpoint redirects are not allowed")
        response.raise_for_status()
        spec = response.json()

        spec_path = Path("/tmp/shadow313-openapi.json")
        spec_path.write_text(json.dumps(spec, indent=2))
        print(f"  Spec: {len(spec.get('paths', {}))} endpoints")

        Path(OUTPUT_DIR).mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            [
                "openapi-generator-cli",
                "generate",
                "-i",
                str(spec_path),
                "-g",
                "typescript-fetch",
                "-o",
                OUTPUT_DIR,
                "--additional-properties=supportsES6=true,npmName=shadow313-client",
            ],
            capture_output=True,
            text=True,
        )

        if result.returncode == 0:
            print(f"  TypeScript client generated: {OUTPUT_DIR}/")
        else:
            print(f"  Error: {result.stderr[:200]}")
            print("  Tip: Install with: npm install -g @openapitools/openapi-generator-cli")
    except Exception as exc:
        print(f"  Error: {exc}")
        print("  Make sure Shadow313 API is running: shadow313 serve")


if __name__ == "__main__":
    generate()
