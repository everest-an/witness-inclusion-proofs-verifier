import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verifier_everest import ProofError, verify  # noqa: E402

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_vectors")


def display(h):
    return h[::-1].hex()


def run():
    failures = 0
    for name, expect_accept in (("valid.json", True), ("invalid.json", False)):
        with open(os.path.join(HERE, name), encoding="utf-8") as f:
            vectors = json.load(f)
        passed = 0
        for v in vectors:
            proof = bytes.fromhex(v["proof"])
            try:
                result = verify(proof, v["segwit_active"])
                accepted = True
            except ProofError as e:
                accepted = False
                err = e.code
            if expect_accept:
                if not accepted:
                    failures += 1
                    print("VALID-FAIL (rejected %s): %s" % (err, v["comment"]))
                    continue
                got = {
                    "block_hash": display(result["block_hash"]),
                    "has_witness_commitment": result["has_witness_commitment"],
                    "coinbase_txid": display(result["coinbase_txid"]),
                    "entries": [{"position": p, "wtxid": display(w)} for p, w in result["entries"]],
                }
                if got != v["expected"]:
                    failures += 1
                    print("VALID-MISMATCH: %s" % v["comment"])
                    print("  got:      ", json.dumps(got, ensure_ascii=False)[:400])
                    print("  expected: ", json.dumps(v["expected"], ensure_ascii=False)[:400])
                    continue
                passed += 1
            else:
                if accepted:
                    failures += 1
                    print("INVALID-ACCEPTED: %s" % v["comment"])
                    continue
                passed += 1
        print("%s: %d/%d passed" % (name, passed, len(vectors)))
    print("TOTAL failures:", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run())
