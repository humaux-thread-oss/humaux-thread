# Startup adapter profile

ADR-0142 H3 and ADR-0096 R3 use a separate supplement after the ordinary input for the same kickoff. A trusted launcher passes the existing ordinary Context/Brief bytes, its establishment status, and the authorized H1 `StartupRead` reference bytes, receipt and clipping marker to `package.compose_active`. It checks the current kickoff, authorization and delivery eligibility before sending. If Mandatory cannot fit, the existing `cannot_establish` result takes priority and there is no supplement. The adapter appends bytes after the entire ordinary input and leaves its snapshot, prefix hash, Mandatory and Pinned regions intact.

The installed profile uses a newline-delimited data frame around structured JSON. It escapes markup delimiters and Unicode line breaks in retrieved text. The host supplies its pinned tokenizer identity and a synchronous literal-text counter for this exact frame, including any additional framing the host will send. A counter can also return a proved upper bound for that encoding. The reference-host test uses one UTF-8 byte per token by construction. Provider surfaces need their own counter and actual input witness under ADR-0142 H6. Without a verified count, composition returns the ordinary input with `budget_unknown`.

The shared `policy.json` caps the item count and token count. The adapter also applies the authorized kickoff's remaining budget. It keeps eligible references in their incoming order, skips whole entries that exceed the budget and reports the omissions. A transport-level selection limit is reported by H1 and carried into the delivery receipt. The adapter reports the original and delivered digests without copying contextual text into the receipt.

## Test publication and activation

The format is canonical UTF-8 JSON with a signed manifest and a detached Ed25519 signature encoded as base64. The manifest declares the format, adapter identity, ordered release version, server contract SHA-256, signing public key fingerprint and framing profile. The signature covers the canonical manifest with a format-specific domain separator. The host supplies the trusted public key and contract hash independently of the artifact. For this reference profile, the expected hash is the SHA-256 of the canonical MCP contract lock file from the independently verified server build. The shipped profile selects a built-in framing implementation and carries no executable payload.

On macOS or Linux with Python 3.10+ and OpenSSL 3, a test publication can generate versions 1 and 2 and a temporary public key with:

```sh
python3 clients/startup_adapter/package.py publish-test --adapter reference-host \
  --version 1 2 --contract "$EXPECTED_CONTRACT_SHA256" --out "$SCRATCH/releases"
```

Run `install` for version 1 and `upgrade` for version 2 with `--artifact` pointing to the published JSON. For each command, pass `--state` in the host-owned state directory, the approved public `--trust-key` and the independently pinned `--contract`. `rollback` takes the same trust and state arguments and revalidates the previously active artifact under the current contract. The atomic state replacement covers both active and previous versions. Each successful transition prints the before and after manifests and artifact hashes. `inspect` revalidates and prints the active witness.

Publication generates a fresh test signing key internally and takes no private key input. To run the deterministic contract assertions and see the test-artifact install, upgrade and rollback witnesses:

```sh
python3 -B -m unittest discover -v -s clients/startup_adapter
```
