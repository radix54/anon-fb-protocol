`golden-v1.json` is one feedback item built from fixed inputs through every
step of the protocol, for suite 1: ML-KEM-1024, HKDF-SHA3-256, AES-256-GCM and
LSAG over edwards25519. `TestGoldenVector` rebuilds it step by step and
compares every intermediate value. Fields are hex, except `Message`, `Signer`
and `LSAGSeed`.

The inputs are the Evaluator's key file (`Seed`), the 32-byte ML-KEM
encapsulation randomness (`Random`), the round id, the message, the round key
`KEph`, and a ring of 10 members (R_MIN) whose secret keys are the scalars 2 to
11. The signer holds 7 (`SignerSecret`) at position `Signer` of the canonical
ring. All of them are for tests only.

How the vector was made and checked:

- Go built it once, with `crypto/mlkem/mlkemtest.Encapsulate1024` for ss and
  c0, and Kyber's `anon.Sign` reading a BLAKE2xb stream keyed by `LSAGSeed` for
  the signature.
- Python's `cryptography` 51.0.1, `hashlib` and `hmac` checked everything but
  the signature, independently of Go: H(pk_E) from the seed, the header, the
  envelope layout, the decapsulation of c0 to ss, the AES-GCM decryption of ct
  under the header to the padded message, the receipt d and the staging digest
  e.
- The test checks the signature by verifying it, which yields `Tag`, and by
  signing again: the new signature must carry the same tag.

The vector is fixed. A failing test means the code now produces other bytes.
