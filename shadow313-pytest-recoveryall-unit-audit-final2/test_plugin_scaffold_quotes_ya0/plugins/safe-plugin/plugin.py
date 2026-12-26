
#!/usr/bin/env python3
"""
safe-plugin — Shadow313 Plugin
Hook: recon.post
"""
import json
import sys


def main():
    context = json.load(sys.stdin)
    result = {"plugin": "safe-plugin", "status": "ok", "data": {}}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
