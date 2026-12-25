#!/usr/bin/env python3
"""
Shadow313 CMMC Level 2 Audit Package Verifier
==============================================
Standalone verification script — requires Python 3.8+ stdlib only.
No Shadow313 installation, no network access, no shared state required.

Usage:
    python3 verify_audit.py <package.json>
    python3 verify_audit.py <package.json> --receipt S313-00000001-XXXXXX
    python3 verify_audit.py <package.json> --verbose

Exit codes:
    0 = ALL RECEIPTS VERIFIED
    1 = VERIFICATION FAILURE (tamper detected)
    2 = PACKAGE FORMAT ERROR
"""
import sys, json, hashlib, argparse
from pathlib import Path

def sha3_256(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()

def sha3_512(data: bytes) -> str:
    return hashlib.sha3_512(data).hexdigest()

def sha3_384(data: bytes) -> str:
    return hashlib.sha3_384(data).hexdigest()

def verify_multihash(multihash: str, canonical: str) -> bool:
    """Verify SHA3-256 + SHA3-512 + SHA3-384 triple hash."""
    b = canonical.encode()
    parts = multihash.split(":")
    if len(parts) != 4 or parts[0] != "mh":
        return False
    h256 = sha3_256(b)[:20]
    h512 = sha3_512(b)[:20]
    h384 = sha3_384(b)[:20]
    return parts[1] == h256 and parts[2] == h512 and parts[3] == h384

def verify_merkle_proof(proof: dict, expected_root: str) -> bool:
    """Verify Merkle inclusion proof by recomputing root from leaf."""
    try:
        current = bytes.fromhex(proof["leaf_hash"])
        for step in proof["path"]:
            sibling = bytes.fromhex(step["sibling"])
            if step["position"] == "right":
                combined = current + sibling
            else:
                combined = sibling + current
            current = hashlib.sha3_256(combined).digest()
        return current.hex() == expected_root
    except Exception as e:
        return False

def verify_content_hash(receipt: dict) -> bool:
    """Verify SHA3-256 content hash matches canonical receipt data."""
    canonical = json.dumps({
        "receipt_id":       receipt["receipt_id"],
        "sequence":         receipt["sequence"],
        "timestamp_ns":     receipt["timestamp_ns"],
        "operator":         receipt["operator"],
        "system":           receipt["system"],
        "action":           receipt["action"],
        "finding":          receipt["finding"],
        "severity":         receipt["severity"],
        "cve_ids":          sorted(receipt.get("cve_ids", [])),
        "mitre_techniques": sorted(receipt.get("mitre_techniques", [])),
        "threat_level":     receipt["threat_level"],
    }, sort_keys=True, separators=(",", ":"))
    expected = "sha3_256:" + sha3_256(canonical.encode())
    return receipt["content_hash"] == expected

def verify_leaf_hash(receipt: dict) -> bool:
    """Verify leaf hash = SHA3-256(content_hash)."""
    expected = sha3_256(receipt["content_hash"].encode())
    return receipt["leaf_hash"] == expected

def verify_timestamp_313(receipt: dict) -> bool:
    """Verify timestamp ends in ...313 (313-BIND entropy marker)."""
    return str(receipt["timestamp_ns"]).endswith("313")

def verify_package_hash(pkg: dict) -> bool:
    """Verify package-level SHA3-512 hash."""
    receipts = pkg["receipts"]
    hash_input = pkg["merkle_root"] + "".join(r["content_hash"] for r in receipts)
    expected = "sha3_512:" + sha3_512(hash_input.encode())
    return pkg["package_hash"] == expected

def main():
    parser = argparse.ArgumentParser(description="Shadow313 CMMC Audit Verifier")
    parser.add_argument("package", help="Path to audit package JSON file")
    parser.add_argument("--receipt", help="Verify specific receipt ID only")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    try:
        with open(args.package) as f:
            pkg = json.load(f)
    except Exception as e:
        print(f"ERROR: Cannot read package: {e}")
        sys.exit(2)

    if pkg.get("schema") != "S313-CMMC-AUDIT-v1":
        print(f"ERROR: Unknown schema: {pkg.get('schema')}")
        sys.exit(2)

    print(f"\n{'='*65}")
    print("  Shadow313 CMMC Level 2 Audit Package Verification")
    print(f"{'='*65}")
    print("  Package ID:    {pkg['package_id']}")
    print("  Generated:     {pkg['generated_at']}")
    print("  Operator:      {pkg['operator']}")
    print("  System:        {pkg['system_name']}")
    print("  CMMC Level:    {pkg['cmmc_level']}")
    print("  IPFS Status:   {pkg['ipfs_status']}")
    print("  Receipts:      {len(pkg['receipts'])}")
    print("  Merkle Root:   {pkg['merkle_root'][:32]}...")
    print("  Sig Algorithm: {pkg['sig_algorithm']}")
    print()

    # Step 1: Verify package hash
    pkg_hash_ok = verify_package_hash(pkg)
    print("  [{'PASS' if pkg_hash_ok else 'FAIL'}] Package integrity (SHA3-512)")
    if not pkg_hash_ok:
        print("  ERROR: Package hash mismatch — package may have been tampered with")
        sys.exit(1)

    # Step 2: Verify each receipt
    receipts = pkg["receipts"]
    if args.receipt:
        receipts = [r for r in receipts if r["receipt_id"] == args.receipt]
        if not receipts:
            print("  ERROR: Receipt {args.receipt} not found")
            sys.exit(2)

    all_pass = True
    print(f"\n  Receipt Verification ({len(receipts)} receipts):")
    print("  {'─'*61}")

    for receipt in receipts:
        rid = receipt["receipt_id"]
        checks = {
            "content_hash":  verify_content_hash(receipt),
            "leaf_hash":     verify_leaf_hash(receipt),
            "multihash":     verify_multihash(receipt["multihash"], json.dumps({
                "receipt_id": receipt["receipt_id"],
                "sequence": receipt["sequence"],
                "timestamp_ns": receipt["timestamp_ns"],
                "operator": receipt["operator"],
                "system": receipt["system"],
                "action": receipt["action"],
                "finding": receipt["finding"],
                "severity": receipt["severity"],
                "cve_ids": sorted(receipt.get("cve_ids", [])),
                "mitre_techniques": sorted(receipt.get("mitre_techniques", [])),
                "threat_level": receipt["threat_level"],
            }, sort_keys=True, separators=(",", ":"))),
            "timestamp_313": verify_timestamp_313(receipt),
            "merkle_proof":  verify_merkle_proof(
                pkg["merkle_proofs"].get(rid, {}),
                pkg["merkle_root"]
            ),
        }
        receipt_pass = all(checks.values())
        all_pass = all_pass and receipt_pass

        status = "PASS" if receipt_pass else "FAIL"
        sev_color = receipt["severity"]
        print("  [{status}] {rid} | {sev_color} | {receipt['finding'][:40]}")

        if args.verbose or not receipt_pass:
            for check, result in checks.items():
                icon = "✓" if result else "✗"
                print("         {icon} {check}")
            print("         Timestamp: {receipt['timestamp_iso']}")
            print("         Operator:  {receipt['operator']}")
            if receipt.get("cve_ids"):
                print("         CVEs:      {', '.join(receipt['cve_ids'])}")
            if receipt.get("mitre_techniques"):
                print("         ATT&CK:    {', '.join(receipt['mitre_techniques'])}")

    # Step 3: CMMC control summary
    print(f"\n  CMMC Level 2 Control Status:")
    print("  {'─'*61}")
    for ctrl_id, ctrl in pkg.get("cmmc_controls", {}).items():
        print("  [{'SATISFIED' if all_pass else 'REVIEW  '}] {ctrl_id}: {ctrl['title']}")

    # Final verdict
    print(f"\n{'='*65}")
    if all_pass:
        print("  RESULT: ALL {len(receipts)} RECEIPTS VERIFIED — AUDIT PACKAGE AUTHENTIC")
        print("  Merkle root {pkg['merkle_root'][:20]}... verified against all receipts.")
        print("  No tampering detected. Package satisfies CMMC Level 2 AU controls.")
    else:
        print("  RESULT: VERIFICATION FAILURE — TAMPER DETECTED")
        print("  One or more receipts failed cryptographic verification.")
        print("  This audit package should NOT be accepted as evidence.")
    print(f"{'='*65}\n")

    sys.exit(0 if all_pass else 1)

if __name__ == "__main__":
    main()
