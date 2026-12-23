# Post-Quantum Cryptography in Kapsaro

This document explains the post-quantum cryptography (PQC) that Kapsaro uses to prepare for future quantum computers. It covers the threats it addresses, where it applies, which algorithms Kapsaro adopted, and what their security rests on. Wire formats and verification rules are in the [Security Design](security_design_en.md), and the key migration procedure is in the [User Guide](user_guide_en.md#migrating-to-hybrid-keys).

## Contents

- [1. What Post-Quantum Cryptography Is](#what-is-pqc)
- [2. Where It Applies](#where-pqc-applies)
- [3. Adopted Algorithms](#algorithms)
- [4. Security](#security)
- [5. Conditions for Protection](#protection-conditions)
- [6. Operations](#operations)
- [7. References](#references)

<a id="what-is-pqc"></a>

## 1. What Post-Quantum Cryptography Is

### 1.1 How Quantum Computers Affect Public-Key Cryptography

Widely used public-key cryptography relies on the hardness of the elliptic-curve discrete logarithm problem or integer factorization. The traditional algorithms Kapsaro has used, X25519 for key agreement and Ed25519 for signatures, rest on the elliptic-curve discrete logarithm problem. A sufficiently large quantum computer could solve these problems with Shor's algorithm and derive private keys from public keys.

The effect on symmetric encryption and hash functions is limited. Grover's algorithm speeds up brute-force key search on a quantum computer, but 256-bit keys keep ample strength. XChaCha20-Poly1305, HKDF-SHA256, and HMAC-SHA256, which Kapsaro uses for content encryption and key derivation, all combine with 256-bit secret keys and remain unchanged. For how this relates to standards that require SHA-384 or stronger hash functions, see [4.6 Why SHA-256 Remains](#sha-256).

Post-quantum cryptography is public-key cryptography based on mathematical problems that quantum computers are not believed to solve efficiently. In August 2024, NIST standardized ML-KEM (FIPS 203) for key encapsulation and ML-DSA (FIPS 204) for signatures. Both rest on module-lattice problems.

### 1.2 Two Threats Kapsaro Addresses

The first threat is collecting ciphertext now and decrypting it later ("harvest now, decrypt later"). Kapsaro's encrypted files stay in Git history for a long time, so an attacker who copies a repository today can try to decrypt it once quantum computers become practical. Each file's content key is encrypted separately for each recipient (a wrap), and extracting the content key from any one wrap exposes the whole file. Protection against this attack has to be in place before quantum computers appear.

The second threat is signature forgery. An attacker with a quantum computer can derive a member's signing private key from the member's public key, then impersonate that member to create encrypted files or public key documents. Forgery requires a quantum computer at the time of the attack, so signatures collected today give the attacker no advantage. Changing the signature scheme, however, requires everyone to generate new keys and re-approve one another's keys. Because that takes time, Kapsaro introduces post-quantum signatures before such computers appear.

### 1.3 Hybrid Schemes

Kapsaro does not use post-quantum algorithms on their own; it combines them with traditional algorithms in hybrid schemes. ML-KEM and ML-DSA have a shorter track record than X25519 and Ed25519, and mathematical weaknesses or implementation defects may yet be found. A hybrid scheme stays secure as long as either component is secure. Even if the post-quantum component proves weak, the scheme keeps at least the strength of X25519 or Ed25519 against classical attacks.

<a id="where-pqc-applies"></a>

## 2. Where It Applies

| Target | Scheme | Resistance to quantum computers |
|--------|--------|---------------------------------|
| Per-recipient encryption of the content key (wrap) | X-Wing (ML-KEM-768 and X25519) | Yes |
| Encrypted-file signatures, public key self-signatures, and local trust store signatures | ML-DSA-65 and Ed25519 composite signature | Yes |
| Encryption of file content and KV entries, key derivation, and MACs | XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256 | No change needed because they combine with 256-bit keys ([4.6](#sha-256)) |
| SSH attestation of public keys | Signature by the user's SSH key (Ed25519) | No |
| SSH signature-based private key protection | Key derived from a signature by the user's SSH key (Ed25519) | No; password-based protection is unaffected |
| Key ID (`kid`) | First 160 bits of SHA-256 | About $2^{80}$ for a second-preimage search; about $2^{80}$ for a collision search even without a quantum computer |

Content key encryption and signatures protect the data stored and shared in Git. These two parts use post-quantum cryptography.

The remaining three stay traditional:

- SSH attestation: A signature over the public key statement, made with the user's SSH key. An attacker with a quantum computer can derive the SSH private key from an SSH public key published on GitHub or elsewhere and forge an attested public key document. That document has a new `kid`, so readers accept it only after approving it. The countermeasure is to check a new `kid` with its owner through a channel other than the repository before approving it.
- SSH signature-based private key protection: When the private key file in the local keystore (`private.json`) is protected with an SSH key, its strength depends on that SSH key. The file is not stored in Git, so an attacker must first obtain it from the user's machine.
- Key ID: Approvals are recorded per `kid`. Anyone who can create another public key with the same `kid` can substitute it for an approved key. A quantum computer reduces this search to about $2^{80}$ operations, which is weaker than the composite signature. If the attacker creates both of two public keys with the same `kid` (a collision search), about $2^{80}$ operations suffice even without a quantum computer. This method cannot produce a key with the same `kid` as another member's approved key.

SSH attestation and SSH signature-based private key protection use signatures by the user's SSH key, so they depend on the SSH specifications. Post-quantum support for these two is future work.

<a id="algorithms"></a>

## 3. Adopted Algorithms

### 3.1 Key Encapsulation: X-Wing (MLKEM768-X25519)

Kapsaro encrypts each file's content key to every recipient's public key with HPKE (RFC 9180). It uses X-Wing as the HPKE key encapsulation mechanism (KEM).

| Item | Value |
|------|-------|
| Construction | Hybrid KEM combining ML-KEM-768 (FIPS 203) and X25519 |
| Specification | draft-ietf-hpke-pq (as an HPKE KEM), draft-irtf-cfrg-concrete-hybrid-kems (MLKEM768-X25519, the same construction as X-Wing) |
| HPKE identifiers | `kem_id = 25722` (`0x647A`); suite `hpke-25722-1-3` (HKDF-SHA256 KDF, ChaCha20-Poly1305 AEAD) |
| Public key | 1216 bytes |
| Private key | 32-byte seed; the decapsulation key is expanded from the seed when needed and never stored |
| Encapsulated key (wrap `enc`) | 1120 bytes, compared with 32 bytes for X25519 |

Because X-Wing is defined as an HPKE KEM, Kapsaro uses the RFC 9180 key schedule unchanged and does not design its own way of combining the two algorithms.

### 3.2 Signatures: ML-DSA-65 and Ed25519 Composite Signature

Kapsaro signs with id-MLDSA65-Ed25519-SHA512, the composite signature defined in RFC 10073. ML-DSA-65 (FIPS 204) and Ed25519 (RFC 8032) sign the same input, and the composite signature is the concatenation of the two signatures. It is valid only when both signatures verify.

| Item | Value |
|------|-------|
| Construction | Composite of ML-DSA-65 and Ed25519; the signed data is pre-hashed with SHA-512 |
| Specification | RFC 10073, FIPS 204, RFC 8032 |
| Signature identifier | `signature.alg = mldsa65-ed25519-sha512` (`eddsa-ed25519` for Ed25519 signatures) |
| Public key | 1984 bytes (1952-byte ML-DSA-65 key and 32-byte Ed25519 key) |
| Private key | 64 bytes (a 32-byte seed for each component) |
| Signature | 3373 bytes (3309-byte ML-DSA-65 signature and 64-byte Ed25519 signature) |

The ML-DSA component uses hedged signing, which mixes in randomness and is the default in FIPS 204. The randomness comes from the operating system's cryptographically secure random number generator. As a result, the composite signature differs every time, even for the same content.

### 3.3 Key Combinations

Each Kapsaro key holds one encryption key (KEM key) and one signing key. By default, `key new`, `init`, and `join` create hybrid post-quantum keys with an X-Wing KEM key and a composite signing key. With `--no-pqc`, they create a traditional key with X25519 and Ed25519. You cannot make only one of the two traditional. The only way to change a key's type is to generate a new key.

Kapsaro does not choose a scheme per operation. The wrap scheme follows the recipient's KEM key type, and the signature scheme follows the signer's signing key type.

### 3.4 Size Impact

Each encrypted file embeds the signer's full public key. With a hybrid post-quantum key, the public key document is about 9.5 KB, and each file grows by about 11 KB for file-enc and about 15 KB for kv-enc compared with a traditional key. This increase does not depend on the number of recipients. In addition, each recipient's wrap is about 1.8 KB.

<a id="security"></a>

## 4. Security

### 4.1 Security Levels

| Scheme | Security basis | Strength |
|--------|----------------|----------|
| X-Wing | ML-KEM-768: module-lattice problem (Module-LWE); X25519: elliptic-curve discrete logarithm problem | ML-KEM-768 is NIST category 3, and X25519 gives 128 bits against classical computation. Secure if either component is secure |
| Composite signature | ML-DSA-65: module-lattice problems; Ed25519: elliptic-curve discrete logarithm problem; pre-hashing relies on SHA-512 collision resistance | ML-DSA-65 is NIST category 3, and Ed25519 gives 128 bits against classical computation. Unforgeable if either component is secure |

NIST category 3 means that an attack requires at least as much computation as a key search on AES-192. SHA-512 collision resistance is equivalent to 256 bits, above the 192 bits that category 3 requires.

### 4.2 Why Hybrid

Using ML-KEM or ML-DSA alone would make security depend only on a new algorithm and on implementations that have not been independently audited. With a hybrid scheme, a weakness or implementation defect in the post-quantum component still leaves the strength of X25519 or Ed25519 against classical attacks. An attacker who breaks X25519 or Ed25519 with a quantum computer must also break ML-KEM or ML-DSA.

### 4.3 Rejected Alternatives

| Alternative | Reason for rejection |
|-------------|----------------------|
| ML-KEM alone, ML-DSA alone | Security would depend only on a new algorithm and on implementations that have not been independently audited |
| ML-DSA-44 and Ed25519 composite signature | NIST category 2 leaves a smaller margin against future cryptanalysis. Keys are the root of trust, and replacing them requires everyone to approve new keys and rewrite encrypted files, so Kapsaro takes the same category 3 margin as ML-KEM-768 |
| SLH-DSA | Its security relies only on hash functions, but signatures are 7.8 KB or larger and signing is slow |
| Separate Ed25519 and ML-DSA signature fields | Resistance to stripping one signature would need its own proof, and a standardized combination (RFC 10073) exists |

### 4.4 Resistance to Downgrade Attacks

An attacker cannot downgrade an encrypted file to a traditional scheme by editing it.

- Wrap scheme: Wraps are covered by the signature and by a MAC keyed from the content key. Changing a wrap's scheme to X25519 makes verification fail. The wrap scheme must also match the recipient's KEM key type, and a mismatched wrap is rejected.
- Signature scheme: `signature.alg` must match the signer's signing key type, and a mismatched signature is rejected without verification. The signing key type is bound to the `kid`, so signing with a different key type requires approval of a new `kid`.
- Component extraction: Kapsaro does not accept an Ed25519 component extracted from a composite signature as a separate signature. The Ed25519 component signs a dedicated input that begins with the RFC 10073 prefix. The extracted signature does verify on its own over that input, but no input that Kapsaro signs with Ed25519 alone begins with the prefix.

### 4.5 Implementation and Standards Maturity

The post-quantum components are less mature than the traditional ones, in both implementations and standards. The composite signature and the hybrid KEM also compensate for this.

| Component | Status |
|-----------|--------|
| ML-KEM and X-Wing implementations | Kapsaro uses the Rust hpke crate 0.15.2, which provides X-Wing and ML-KEM through x-wing 0.1.1 and ml-kem 0.3.4. x-wing and ml-kem have not been independently audited, and hpke has had no paid audit |
| X-Wing specifications | draft-ietf-hpke-pq, the X-Wing draft, and the concrete hybrid KEMs draft are not yet RFCs. If the final versions change definitions or identifiers, Kapsaro adds new identifiers and keeps the meaning of existing ones |
| ML-DSA implementation | Kapsaro uses RustCrypto ml-dsa 0.1.2, which has not reached 1.0 or been independently audited. The three defects reported so far were all fixed before 0.1.0 |
| Composite signature implementation | No Rust implementation of RFC 10073 was found, so Kapsaro implements the combination itself and tests it against the test vectors in the RFC 10073 appendix |
| Composite signature and ML-DSA standards | RFC 10073 (November 2026, Standards Track), FIPS 204 (August 2024) |

The decapsulation in x-wing 0.1.1 accepts a ciphertext whose X25519 component yields an all-zero shared secret. Confidentiality holds because the X-Wing combiner also takes the ML-KEM shared secret. The final specification is expected to settle this case, and Kapsaro will update its implementation to match.

A defect in the ML-DSA implementation still leaves the Ed25519 verification in the composite signature. Even if a defect accepts an invalid ML-DSA signature, verification fails unless the Ed25519 signature is also forged. If the ML-DSA private key leaks, the Ed25519 private key is unaffected because it comes from a separate seed.

<a id="sha-256"></a>

### 4.6 Why SHA-256 Remains

Some standards for the transition to post-quantum cryptography require SHA-384 or stronger hash functions. For example, the NSA's CNSA 2.0 requires SHA-384 or SHA-512 together with AES-256. Such standards set one high level for every use, so that a hash function keeps enough strength whatever it is used for.

The strength a hash function needs depends on how it is used.

- When the hash value itself serves, without a key, as an identifier or as a digest of signed data, collision resistance is required. SHA-256 provides collision resistance equivalent to 128 bits against classical computation. The quantum collision-search algorithm (BHT) needs about $2^{85}$ operations in theory, but also a quantum memory of the same scale. NIST uses collision search on SHA-256 as the benchmark for category 2, so this use falls short of category 3.
- When a hash function is combined with a secret key, as in HKDF and HMAC, security rests on the output being unpredictable to anyone without the key (pseudorandomness), not on collision resistance. The generic attack left is key search, and a 256-bit key still requires about $2^{128}$ operations even with Grover's algorithm on a quantum computer.

Kapsaro uses SHA-256 in HKDF-SHA256 for HPKE and its other key derivations, in HMAC-SHA256 for the key-possession proof and similar MACs, and in the key ID (`kid`). HKDF-SHA256 and HMAC-SHA256 combine SHA-256 with secret keys, so SHA-256 keeps enough strength there. The composite signature's pre-hash, which needs collision resistance, uses SHA-512 as RFC 10073 specifies. The `kid` truncates SHA-256 output to 160 bits, so its strength is set by the `kid` length rather than the hash function. [2. Where It Applies](#where-pqc-applies) treats the `kid` as a part that stays traditional.

<a id="protection-conditions"></a>

## 5. Conditions for Protection

Hybrid post-quantum keys protect against quantum computers only when the following conditions hold.

### 5.1 Encryption: Every Recipient Has a Hybrid Post-Quantum Key

A file resists harvest-now-decrypt-later attacks only when every wrap uses X-Wing. A single X25519 wrap lets an attacker extract the content key. While members are replacing their keys, X-Wing and X25519 wraps coexist, so Kapsaro allows mixed files and shows a warning on writes that produce one. Files whose recipients all have X25519 keys produce no warning, so check the protection status with `kapsaro inspect`.

### 5.2 Git History: Earlier Versions Stay Unprotected

Git history keeps earlier versions of each file. Adding a file-enc recipient and replacing a key in a file-enc file keep the content key (a kv-enc file regenerates it on both), so even after every wrap in a file-enc file uses X-Wing, earlier versions may still hold the same content key wrapped with X25519. Running `kapsaro rewrap --rotate-key --target <file>` creates a new content key and protects later versions. Copies of earlier versions that attackers already hold cannot be protected, so after migrating, replace at the issuing service any secret that must not be decrypted by a future quantum computer.

### 5.3 Signatures: Every Accepted Signer Key Is a Composite Key

Signatures resist forgery by a quantum computer only when every signer key that the reader accepts is a composite signing key. If even one member in `members/active/` still has an Ed25519 signing key, an attacker with a quantum computer can forge that member's signature and impersonate them. The same applies to your own old Ed25519 keys left in the local keystore and to Ed25519 keys accepted through non-member acceptance. Writes give no warning about signing key types, so check with `kapsaro inspect`, `kapsaro member show`, and `kapsaro doctor -v` or `kapsaro doctor --json`.

<a id="operations"></a>

## 6. Operations

### 6.1 Creating Keys

`key new`, `init`, and `join` create hybrid post-quantum keys by default. Use `--no-pqc` only when an older Kapsaro that cannot read hybrid post-quantum keys or composite signatures is still in use. Other commands follow the key type that each member already has. No configuration value or environment variable switches the key type.

### 6.2 Checking Status

| Command | What it shows |
|---------|---------------|
| `kapsaro inspect <file>` | Whether every wrap is post-quantum (`Post-quantum: yes`, or `no` with the recipients that have X25519 keys) and whether the signature is post-quantum (the `Post-quantum:` line in the Signature section) |
| `kapsaro member show` | Each member's KEM key and signing key types |
| `kapsaro key list` | The KEM key and signing key types of each of your keys in the local keystore (the `Algorithm:` line) and whether the key is post-quantum (the `Post-quantum:` line, `yes` when both the KEM key and the signing key are hybrid) |
| `kapsaro doctor -v` or `kapsaro doctor --json` | Recipients with X25519 keys, members with Ed25519 signing keys, files with X25519 wraps, and each file's signature algorithm. These are ok results (✓ in `-v`, `"result": "ok"` in JSON) whose messages name the members and recipients; doctor raises no issue for them |

### 6.3 Compatibility and Migration

Versions of Kapsaro without hybrid post-quantum support cannot read hybrid post-quantum keys, files with X-Wing wraps, or files signed with composite signatures. Update Kapsaro for every member and CI environment before anyone creates a new key.

Existing X25519 and Ed25519 keys, and files encrypted and signed with them, keep working. Migration is optional. To move a workspace to hybrid post-quantum keys, see [Migrating to Hybrid Keys](user_guide_en.md#migrating-to-hybrid-keys).

<a id="references"></a>

## 7. References

| Specification | Use |
|---------------|-----|
| FIPS 203 - Module-Lattice-Based Key-Encapsulation Mechanism Standard | ML-KEM |
| FIPS 204 - Module-Lattice-Based Digital Signature Standard | ML-DSA |
| draft-ietf-hpke-pq - Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE | MLKEM768-X25519 (X-Wing) for HPKE |
| draft-irtf-cfrg-concrete-hybrid-kems - Concrete Hybrid PQ/T Key Encapsulation Mechanisms | Definition of MLKEM768-X25519 |
| RFC 9180 - Hybrid Public Key Encryption | HPKE |
| RFC 10073 - Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure | ML-DSA-65 and Ed25519 composite signature |
| RFC 9964 - ML-DSA for JOSE and COSE | JWK representation of public keys and seed-based storage of ML-DSA keys |
| RFC 8032 - Edwards-Curve Digital Signature Algorithm (EdDSA) | Ed25519 |

For how each specification is used in detail, see §2.2.5, §2.4.4, and §8.8.7 of the [Security Design](security_design_en.md).
