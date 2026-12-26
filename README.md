# Witness Transaction Inclusion Proofs - independent verifier

An independent Python verifier for the BIP draft
[Witness Transaction Inclusion Proofs](https://github.com/jeanpablojp/bips/blob/witness-inclusion-proofs/bip-witness-inclusion-proofs.md),
written from the specification alone (the reference implementation was not consulted).

- `verify.py` implements `verify(proof: bytes, segwit_active: bool)` per the draft.
- `run_vectors.py` runs the draft's test vectors: 35/35 valid proofs accepted, 73/73 invalid proofs rejected.
- `test_vectors/` is the author's vector set (CC0-1.0, see its LICENSE file).

Python 3.9+ standard library only.
