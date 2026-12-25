# Kapsaro Security Design

## Contents

- [0. Purpose and Reading Guide](#0-purpose-and-reading-guide)
- [1. Security Guarantees and Threat Model](#1-security-guarantees-and-threat-model)
- [2. Cryptography and Keys](#2-cryptography-and-keys)
- [3. Common Signatures and Verification](#3-common-signatures-and-verification)
- [4. file-enc Protocol](#4-file-enc-protocol)
- [5. kv-enc Protocol](#5-kv-enc-protocol)
- [6. Membership Authorization and Approval](#6-membership-authorization-and-approval)
- [7. Private Keys and Runtime Security](#7-private-keys-and-runtime-security)
- [8. Attacks and Residual Risks](#8-attacks-and-residual-risks)
- [9. Audit and Operational Checks](#9-audit-and-operational-checks)
- [Appendix A: Terminology](#appendix-a-terminology)
- [Appendix B: Context-Binding Reference](#appendix-b-context-binding-reference)
- [Appendix C: Key Relationship Diagram](#appendix-c-key-relationship-diagram)
- [Appendix D: References](#appendix-d-references)

---

<a id="0-document-information"></a>

## 0. Purpose and Reading Guide

<a id="purpose-of-this-document"></a>

### 0.1 Purpose of This Document

This document explains what Kapsaro protects, how its cryptographic formats and verification rules work, and which protections depend on operators and their environment. It also describes implementation requirements, residual risks, and capabilities outside the product's scope. [Post-Quantum Cryptography](post_quantum_en.md) gives an overview of post-quantum cryptography in Kapsaro and the rationale and security of the adopted algorithms; this document defines their formats and verification rules.

<a id="intended-audience"></a>

### 0.2 Intended Audience

| Audience | Primary Sections | Objectives |
|----------|------------------|------------|
| Security reviewers and auditors | §1 (Guarantees and Threat Model), §2 (Cryptography and Keys), §3 (Signatures), §4 and §5 (Formats), §8 (Attacks and Risks), §9 (Audit), Appendix B (Context Binding) | Evaluate security claims, cryptographic assumptions, residual risks, and audit points |
| Operators and decision makers | §1 (Guarantees and Threat Model), §6 (Authorization), §7 (Private Keys), §8.8 (Limitations), §9.4 (Operations Checklist) | Assess deployment prerequisites, operational fit, and risks the organization must accept |

---


<a id="1-security-claims-and-boundaries"></a>

## 1. Security Guarantees and Threat Model

The guarantees below assume correct cryptographic implementations and the operational controls described in this chapter. Later chapters explain the formats and verification rules that support them.

### 1.1 Design Motivation and Principles

Kapsaro is an offline-first CLI designed to allow development teams to manage sensitive values—such as `.env` files, TLS certificates, and API credentials—directly within Git review workflows and commit histories. The motivating problem is that sharing secrets across ad-hoc channels (such as chat tools or manual file transfers) routinely leaves unencrypted artifacts across developer workstations, obscures historical access attribution, and makes member offboarding or CI credential rotation prone to omission.

Git provides replication, history, diff review, and a record of membership changes. Repository writers, compromised CI runners, or compromised hosting systems can alter those files. Kapsaro therefore verifies repository content before using it.

Kapsaro uses Git to store and distribute encrypted files, with these protections:
- Recipient-specific key distribution: Encrypt the secret content once and use HPKE to encrypt and distribute its Master Key (MK) separately for each authorized recipient. The MK is the root from which content encryption and MAC keys are derived.
- Self-contained verifiable artifacts: Encrypted payloads embed sufficient structural metadata, public keys, and cryptographic proofs to permit independent verification without external infrastructure.
- Strict local trust isolation: Private keys, local keystores, approval state caches, and SSH signing capabilities reside exclusively within the user's local trusted boundary.
- Fail-closed verification pipeline: Workspace member metadata and encrypted files fetched from Git are treated as untrusted inputs that must pass multi-stage cryptographic and authorization gates prior to consumption.

Verification answers four separate questions:
1. Has the artifact maintained cryptographic integrity?
2. Which specific key pair produced the signature?
3. Is that key holder authorized as a current member of the workspace?
4. Has the local operator reviewed and accepted that key owner?

A valid signature links the signed bytes to a signing key, assuming that key remains secure. Human identity, current membership, and local approval require separate checks (§1.6 and §6).

### 1.2 Core Security Guarantees

The following security claims are guaranteed by design, provided the implementation enforces the invariants in §1.5 and the operational assumptions in §1.3 remain satisfied.

| Security Claim | Underlying Mechanism | Required Assumption | Residual Risk | Detailed Section |
|----------------|----------------------|---------------------|---------------|------------------|
| Confidentiality | HPKE seal/open (`hpke-25722-1-3` or `hpke-32-1-3`) + XChaCha20-Poly1305 | Recipient long-term private keys remain uncompromised | Authorized recipients can exfiltrate decrypted plaintext out-of-band | §2, §4, §5 |
| Tamper Detection | Digital signatures: Ed25519 (PureEdDSA), or the ML-DSA-65 and Ed25519 composite signature, as determined by the signer's key | Signature verification pipeline is never bypassed | Malicious authorized signers can sign tampered data within their permission scope | §3 |
| Self-Contained Verification | Embedded signer public key document (`signer_pub`) | Signed artifacts encapsulate the signer's public key document | Authorization of the signer requires separate trust policy evaluation | §3 |
| Key Consistency | Strict self-signature verification over public key documents | Originating private key remains uncompromised | Does not prevent adversaries from minting entirely new, valid key pairs | §3.5 |
| Current Membership Authorization | Active member directory (`members/active`) + local approval cache | Repository access controls and local review workflows function as intended | Vulnerable to bootstrap TOFU compromise, unauthorized repository commits, or operator misapproval | §6 |
| Strengthened Identity Assurance | SSH attestation (SSHSIG) + out-of-band review + optional GitHub verification | Operators perform rigorous verification during approval | Vulnerable to initial first-contact MITM or upstream provider compromise | §1.6.4, §3.6, §3.7 |
| Context Binding | Cryptographic binding to file ID (`sid`), key statement ID (`kid`), entry name (`k`), and protocol (`p`) | Cryptographic implementation preserves all specified binding points | Implementation defects that drop binding fields introduce substitution risks | §B, §8 |
| Portable Secret Protection | Passphrase-derived encryption via Argon2id + HKDF-SHA256 | Deployed exclusively within hardened, trusted CI runner environments | Storing the ciphertext and passphrase within the same secret backend eliminates defense-in-depth | §7 |

### 1.3 Security Properties Dependent on Operational Assumptions

Certain security properties cannot be established through cryptographic primitives alone and depend fundamentally on organizational procedures and environment controls.

| Operational Area | Required Operational Assumption |
|------------------|---------------------------------|
| Key Identity Attribution | Rigorous TOFU verification, out-of-band `kid` and fingerprint confirmation, and optional GitHub online verification |
| Active Membership Integrity | Strict repository access control, mandatory pull request reviews, branch protection rules, and audit logging |
| Local Trusted Boundary Isolation | Hardened operator workstations, restricted filesystem permissions (`0700`/`0600`), and secure SSH agent/key handling |
| CI/CD Key Ingestion | Execution confined to trusted refs (protected branches/tags), maintainer-controlled pipelines, and isolated runners |
| Rollback Prevention | Governance mechanisms that prevent historical, validly signed encrypted artifacts from being reintroduced as current HEAD |

### 1.4 Non-Goals and Explicit Exclusions

Kapsaro explicitly excludes the following capabilities from its threat model:

| Non-Goal | Architectural Rationale |
|----------|-------------------------|
| Post-decryption insider misuse prevention | Once plaintext is legitimately decrypted in process memory, host-level enforcement is outside the scope of encrypted file sharing |
| Retroactive revocation of past disclosures | Data historically decrypted by a former recipient cannot be cryptographically erased from human memory or offline storage |
| Strong forward secrecy across static wraps | Compromise of a recipient's long-term private key enables decryption of all historical wraps addressed to that key |
| Cryptographic identity proof beyond TOFU | Self-signatures and SSH attestations establish key ownership and SSH binding, not verified legal or organizational identity |
| Cryptographic detection of repository rollback | Context bindings ensure internal artifact consistency; they do not enforce monotonic revision counters across Git commits |
| Protection against forged signatures by a quantum computer in every case | Signatures resist a quantum computer only while every signing key a reader accepts is a composite key. Ed25519 signing keys, SSH attestations, SSH-signature-based PrivateKey protection, and the 160-bit `kid` remain traditional. Forging needs a quantum computer at the time of the attack, and ciphertext collected today gives no advantage (§8.8.7) |
| Resilience against identity provider compromise | If a user's GitHub account or identity provider infrastructure is compromised, external validation signals can be spoofed |

### 1.5 Implementation Invariants That Must Be Preserved

The security claims in §1.2 hold only if the software implementation strictly maintains the following architectural invariants:

| Implementation Invariant | Violated Security Claim if Broken |
|--------------------------|-----------------------------------|
| Decrypt payloads and secret values only after signature, trust, and reference checks, HPKE recovery of the MK, and key-possession MAC verification | Tamper detection, fail-closed input processing, and trust policy enforcement |
| Never omit context-binding parameters (`sid`, `kid`, `k`, `p`) from AAD, HPKE info strings, or signed payloads | Cross-file payload splicing, intra-file entry swapping, and key-generation confusion resistance |
| Resolve signature verification keys strictly from the embedded public key document (`signer_pub`) | Self-contained verification and consistent cross-platform acceptance semantics |
| Maintain strict separation between active membership (`members/active`), key-owner approvals (`known_keys`), and recipient-set approvals (`recipient_sets`) | Decoupling of dynamic workspace authorization from operator approval history |
| Restrict expired-key acceptance strictly to decryption and operational signature verification; never permit encryption, signing, or approval of expired keys | Key lifecycle boundaries and operational integrity of the local approval cache |
| Restrict `KAPSARO_STRICT_KEY_CHECKING=no` strictly to approval-cache evaluations on explicitly requested read workflows | Write-path recipient verification, recipient handle consistency, and cryptographic verification guarantees |


<a id="2-threat-model-and-trust-boundaries"></a>

### 1.6 Threat Model and Trust Boundaries

The threat model covers secret confidentiality, artifact integrity, membership decisions, and local approval history. It distinguishes repository attackers from compromises of the trusted local environment.

<a id="21-adversary-model"></a>

#### 1.6.1 Adversary Model

The following access capabilities determine which attacks are possible and which controls are required:

| Adversary Class | Capabilities | Representative Attack Scenarios |
|-----------------|--------------|---------------------------------|
| Repository Tamperer | Arbitrary read and write access to files within `.kapsaro/` | Malicious or compromised CI runners, breached Git hosting servers, rogue branch pushes |
| Public Key Substituter | Ability to replace or modify public key documents within `members/active/` or `members/incoming/` | Man-in-the-middle attacks during member onboarding, unauthorized commits to member directories |
| Key Rotation Adversary | Possession of stale key distribution material, attempting decryption using newly minted keys | Exploitation of incomplete re-encryption workflows or stale recipient sets |
| Context Confusion Adversary | Ability to extract and splice encrypted segments between different files or entries | Transposing ciphertext blocks between production and staging secrets files |
| First-Contact MITM | Interception and substitution of public keys, SSH fingerprints, or GitHub handles during initial repository clone | Exploiting unverified initial onboarding before trust anchors are established |
| Local Keystore Adversary | Local filesystem read or write access targeting `<KAPSARO_HOME>/trust/` | Overwriting local approval databases or rolling back revocation history |
| Member with kv-enc Write Access | Authority, as a recipient, to add or change entries in a kv-enc file | Adding entries named `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PATH`, `NODE_OPTIONS`, and similar, to run code on other members or CI that execute `run` (residual risk; §8.8.1) |

<a id="22-operational-assumptions"></a>

#### 1.6.2 Operational Assumptions

The cryptographic protections require the following operational controls:

Repository Write Governance: While repository data is treated as untrusted input, the active member list (`members/active/`) defines authorization for recipient sets. Organizations must enforce strict branch protections, mandatory pull request reviews, and multi-party approvals for changes to member definitions.

Repository-Level Rollbacks: Because Git preserves historical commits, an adversary with write access can revert a secret file to an older, validly signed commit. Kapsaro's context bindings guarantee that an artifact has not been internally spliced or modified, but cannot enforce monotonic version progression across Git commits. Read-path workflows verify the signer and active recipients, emitting warnings for historical recipients that no longer resolve. Write-path workflows enforce strict normalization, requiring artifacts containing unresolved recipients to be rewrapped prior to persistence. Organizations must rely on deployment automation, audit logs, and branch protection to prevent stale commits from reaching HEAD.

Local Trust Boundary Integrity: The operator's local workstation, keystore directory (`~/.config/kapsaro/keys/`), local trust database (`~/.config/kapsaro/trust/`), and SSH authentication agents are assumed to be secure and uncompromised. Cryptographic signatures on the local trust store detect accidental corruption, but cannot prevent intentional tampering by an adversary with local write privileges.

Trust-On-First-Use (TOFU) Constraints: Initial onboarding of new signers or repositories fundamentally relies on TOFU. Detecting a malicious key injected prior to first contact requires verification through out-of-band communication channels.

<a id="23-trust-boundaries"></a>

#### 1.6.3 Trust Boundaries

```mermaid
graph TB
    subgraph trusted["Local Trusted Boundary"]
        LocalTerminal["Operator Terminal / CLI Runtime"]
        LocalKeystore["Local Keystore<br/>~/.config/kapsaro/keys/"]
        LocalTrustStore["Local Trust Store<br/>~/.config/kapsaro/trust/"]
        SSHKey["SSH Ed25519 Private Key"]
    end

    subgraph untrusted["Untrusted Boundary (Repository State)"]
        MembersDir[".kapsaro/members/<br/>PublicKey Documents"]
        SecretsDir[".kapsaro/secrets/<br/>Encrypted Artifacts"]
    end

    subgraph external["Supplementary External Sources (Optional)"]
        GitHub["GitHub REST API<br/>Online Public Key Verification"]
    end

    LocalTerminal -->|"Key generation & decryption"| LocalKeystore
    LocalTerminal -->|"Approval cache lookup & recording"| LocalTrustStore
    LocalTerminal -->|"Attestation & secret unwrapping"| SSHKey
    LocalTerminal -->|"Member validation & encryption"| MembersDir
    LocalTerminal -->|"Artifact encryption & decryption"| SecretsDir
    LocalTerminal -.->|"Online attestation validation"| GitHub

    style trusted fill:#90EE90
    style untrusted fill:#FFE4B5
    style external fill:#E0E0E0
```

<a id="trusted-components"></a>

##### 1.6.3.1 Trusted Components
- Local Workstation Runtime: The host process executing the Kapsaro binary.
- Local Keystore (`~/.config/kapsaro/keys/`): Secure local storage containing encrypted private key documents (`private.json`) and public key statements (`public.json`).
- Local Trust Store (`~/.config/kapsaro/trust/`): Workstation-local cache recording operator approvals for verified key owners (`known_keys`) and recipient configurations (`recipient_sets`).
- User SSH Ed25519 Key: The host SSH key used to provide cryptographic attestation for Kapsaro public keys and to protect local private key material.

<a id="untrusted-components"></a>

##### 1.6.3.2 Untrusted Components
- Workspace Member Directory (`.kapsaro/members/`): Public key files committed to the repository. Every document must be cryptographically validated via self-signatures and SSH attestations before consumption.
- Workspace Secret Storage (`.kapsaro/secrets/`): Encrypted files (`file-enc` and `kv-enc`). All payloads and metadata are verified via digital signatures and context bindings before processing.

<a id="external-verification-components"></a>

##### 1.6.3.3 External Verification Components
- GitHub API: An optional network oracle used during `member verify` to confirm whether an SSH attestation key is currently registered to a declared GitHub account.

Within this architecture, the user's SSH private key performs two distinct functions:
1. Public Key Attestation: Binds the Kapsaro public key to an established SSH identity via an OpenSSH SSHSIG signature (`kapsaro-attestation` namespace).
2. Private Key Protection: Generates an SSH signature (`kapsaro-key-protection` namespace) each time it is needed, from which the symmetric decryption key for `private.json` is derived (see §7.2).

For SSH-protected keys, decryption requires both `private.json` and the SSH key's signature that protects that file. Generating the signature uses an agent or direct access to the SSH private key. Password-protected keys use the separate flow in §7.3. Host compromise is discussed in §7.4.

<a id="24-multi-layered-trust-architecture"></a>

#### 1.6.4 Multi-Layered Trust Architecture

Kapsaro separates cryptographic verification, membership authorization, local approval, and identity review. These are distinct responsibilities, not a literal execution sequence; the read order appears in §9.1.

| Layer | Verification Mechanism | Assertions Established | Explicit Exclusions |
|-------|------------------------|------------------------|---------------------|
| 1. Cryptographic Verification | Embedded signer public key (`signer_pub`) + artifact signature (Ed25519 or composite) + AAD bindings | Cryptographic authenticity, payload integrity, and key consistency | Does not establish human identity or workspace authorization |
| 2. Workspace Authorization | Active member directory (`members/active/`) | Current membership authorization and recipient eligibility | Does not guarantee absence of malicious repository commits |
| 3. Local Approval Caching | Local trust database (`known_keys`, `recipient_sets`) | Prior operator review of key owners and write-path member sets | Does not dictate current workspace membership status |
| 4. Identity Corroboration | Out-of-band verification + SSH attestation + GitHub API checks | Corroborating evidence linking public keys to individuals | Does not provide non-repudiable proof against provider compromise |

Layer 1 (Cryptographic Verification) extracts the verification key directly from `signer_pub` embedded within the artifact. It enforces self-signature validity, SSH attestation integrity, key statement consistency (`kid` match), and temporal validity (`expires_at`).

Layer 2 (Workspace Authorization) checks the active member directory (`members/active/`). Because repository files are untrusted, this layer reflects administrative intent managed through Git governance rather than mathematical truth.

Layer 3 (Local Approval Caching) consults the workstation's local trust database. `known_keys` prevents redundant review prompts for previously accepted keys, while `recipient_sets` caches reviewed recipient combinations for write operations.

Layer 4 (Identity Corroboration) combines manual operator confirmation with automated external checks. Online verification queries GitHub to verify that the SSH public key attached to an attestation is currently registered to the claimed account. This check validates present state rather than historical attestation, and does not automatically alter local trust caches.

<a id="controlled-operational-overrides"></a>

##### 1.6.4.1 Controlled Operational Overrides
- Non-Member Acceptance: An interactive, one-time override allowing read access to an artifact signed by an entity absent from `members/active`. It does not grant permanent membership or update local approval caches.
- Expired-Key Recovery: Permits decryption of historical secrets using an expired key via explicit flags (`--allow-expired-key`), but strictly prohibits using expired keys for new signatures, encryption, or member approvals.
- Permissive Key Checking (`KAPSARO_STRICT_KEY_CHECKING=no`): Bypasses local approval prompts on explicitly requested read workflows only. It never bypasses active membership authorization, recipient handle consistency, signature verification, or AEAD integrity checks.

---


<a id="3-common-cryptographic-foundation"></a>

## 2. Cryptography and Keys

The following algorithms support Kapsaro's encryption and verification rules. Their selection follows three criteria:
- Standards alignment: Conformance to rigorous IETF specifications to eliminate ambiguities in wire format and behavior.
- Misuse resistance: Structural reduction of accidental vulnerabilities (e.g., nonce collision hazards, non-canonical encodings).
- Ecosystem affinity: Native interoperability with the OpenSSH public-key ecosystem (specifically `ssh-ed25519` and SSHSIG).

<a id="31-algorithm-summary"></a>

### 2.1 Algorithm Summary

| Cryptographic Primitive | Parameters & Identifiers | Normative Specification | Primary Operational Role |
|-------------------------|--------------------------|-------------------------|--------------------------|
| HPKE Base Mode | Suites `hpke-25722-1-3` and `hpke-32-1-3` | RFC 9180 | Recipient Content Key encapsulation (seal/open) |
| DHKEM(X25519, HKDF-SHA256) | `kem_id = 32` (`0x0020`) | RFC 9180 | Asymmetric key encapsulation mechanism for traditional keys |
| MLKEM768-X25519 (X-Wing) | `kem_id = 25722` (`0x647A`) | draft-ietf-hpke-pq | Hybrid post-quantum key encapsulation mechanism (ML-KEM-768 combined with X25519); the default for new keys |
| HKDF-SHA256 | `kdf_id = 1` (`0x0001`); application schedule in §2.5 | RFC 5869 | Internal HPKE KDF, file payload and MAC keys, kv-enc Content Encryption Keys (CEKs) for individual entries, and the PrivateKey protection key `enc_key` (including Argon2id output; §7.3) |
| ChaCha20-Poly1305 | `aead_id = 3` (`0x0003`) | RFC 8439 | Internal HPKE AEAD for MK encapsulation |
| XChaCha20-Poly1305 | Nonce 24 bytes, key 32 bytes | draft-irtf-cfrg-xchacha (§D) | Symmetric encryption for file-enc payloads, kv-enc entries, and local keystore PrivateKeys |
| Composite ML-DSA-65 and Ed25519 | `id-MLDSA65-Ed25519-SHA512`; `signature.alg = mldsa65-ed25519-sha512`; SHA-512 prehash | RFC 10073, FIPS 204, RFC 8032 | Post-quantum digital signature generation and verification; the default for new keys |
| Ed25519 (PureEdDSA) | Curve25519, SHA-512; `signature.alg = eddsa-ed25519` | RFC 8032 | Digital signature generation and verification for existing keys and keys created with `--no-pqc`; also the SSH key signatures for attestation and PrivateKey protection |
| JCS (JSON Canonicalization) | Deterministic UTF-8 byte serialization | RFC 8785 | Deterministic normalization of signing payloads, AAD, and HPKE info strings |
| base64url | Unpadded URL-safe Base64 | RFC 4648 Section 5 | Binary-to-text wire encoding |

<a id="32-hybrid-public-key-encryption-rfc-9180-hpke"></a>

### 2.2 Hybrid Public Key Encryption (RFC 9180 HPKE)

Kapsaro utilizes HPKE in Base mode for recipient-specific key delivery. It supports two ciphersuites, selected per recipient by the kind of KEM key that recipient holds (§2.2.5).

<a id="architectural-rationale"></a>

#### 2.2.1 Selection Rationale
- Formal standardization: Provides an internationally standardized framework uniting KEM, KDF, and AEAD under a single coherent specification.
- Per-wrap ephemerality: Base mode mandates generating a fresh ephemeral key pair for every recipient wrap, preventing cross-wrap nonce or state reuse. If a recipient's long-term private key is compromised, all historical wraps addressed to that key become decryptable (see §8.8.2).
- Unambiguous ciphersuite registry: Cryptographic parameters are identified via official IANA HPKE registries, eliminating implementation confusion.

<a id="ciphersuite-configuration"></a>

#### 2.2.2 Ciphersuite Configuration
```
hpke-25722-1-3  (hybrid post-quantum; default for new keys)
├── kem_id  = 25722 (0x647A) MLKEM768-X25519 (X-Wing)
├── kdf_id  = 1     (0x0001) HKDF-SHA256
└── aead_id = 3     (0x0003) ChaCha20-Poly1305

hpke-32-1-3  (traditional; existing keys and keys created with --no-pqc)
├── kem_id  = 32 (0x0020) DHKEM(X25519, HKDF-SHA256)
├── kdf_id  = 1  (0x0001) HKDF-SHA256
└── aead_id = 3  (0x0003) ChaCha20-Poly1305
```

<a id="evaluation-of-architectural-alternatives"></a>

#### 2.2.3 Alternatives
- RSA-OAEP: Rejected due to prohibitive key sizes, ciphertext overhead, and the absence of a standardized framework for binding arbitrary ambient context (`info` and AAD) uniformly across operations.
- Custom ECIES: Rejected due to lack of formal standardization and high probability of subtle cryptographic misconfigurations.
- Age (X25519-ChaChaPoly): Rejected because its monolithic header format lacks the structured extensibility required for Kapsaro's fine-grained context binding.

<a id="known-boundaries"></a>

#### 2.2.4 Limitations
- Base mode provides recipient confidentiality but does not authenticate the sender; author authenticity is independently enforced via artifact signatures (Ed25519 or composite).
- X25519 provides a 128-bit classical security strength level. It does not resist a quantum computer; the hybrid suite exists to address that (§2.2.5).
- X-Wing has no authenticated encapsulation, so HPKE Auth mode is unavailable. Kapsaro uses Base mode only and relies on artifact signatures and a MAC under a MAC key derived from the MK for authenticity, so this has no effect.

<a id="post-quantum-hybrid-kem"></a>

#### 2.2.5 Post-Quantum Hybrid KEM (X-Wing)

Threat addressed: Encrypted artifacts live in Git history for a long time. An adversary who copies the repository today can attempt to open X25519 wraps years later with a quantum computer (harvest now, decrypt later). Recovering the Master Key (MK) from one wrap exposes the file payload or every kv-enc value. The hybrid suite addresses this threat for the key delivery step.

Suite and key selection:
- New keys: `key new`, `init`, and `join` create a key whose KEM key is MLKEM768-X25519 (X-Wing). The option `--no-pqc` on these three commands creates a traditional X25519 key instead. No other command accepts `--no-pqc`, and no configuration value or environment variable selects the key kind.
- Per-recipient wraps: Each wrap uses the suite that matches the recipient's KEM key: `hpke-25722-1-3` for X-Wing and `hpke-32-1-3` for X25519. No command-line option or setting overrides this choice. Decryption accepts both suites and opens each wrap with the suite named in `wrap_item.alg`.
- Existing data: X25519 keys and X25519 wraps created before this feature remain valid.
- Public key form: An X-Wing KEM key is a JWK with key type `AKP` and `alg = "MLKEM768-X25519"`; an X25519 key remains a JWK `OKP`. Kapsaro public keys are not intended for interoperability with other JOSE or COSE tooling.

Why a hybrid: X-Wing combines ML-KEM-768 and X25519, and the shared secret stays confidential if either component remains secure. A future weakness or implementation defect in ML-KEM therefore leaves at least the strength of X25519 against classical attackers, and an adversary needs a quantum computer to defeat the X25519 part. The combination is defined as an HPKE KEM in draft-ietf-hpke-pq, so Kapsaro reuses the RFC 9180 key schedule and defines no combiner of its own. That draft is not yet an RFC; if the KEM definition or identifier changes in the final version, Kapsaro adds a new `wrap_item.alg` identifier and does not change the meaning of existing ones.

When an artifact is protected: An artifact resists harvest-now-decrypt-later attacks only when every wrap uses `hpke-25722-1-3`. A single X25519 wrap lets an adversary recover the MK by breaking that wrap, so a mixed artifact has no post-quantum protection. Mixed artifacts are allowed because a workspace passes through that state while members replace their keys. Writes that produce a mixed artifact print a warning that names the X25519 recipients. `inspect` shows whether an artifact is fully hybrid, and `doctor --json` reports members with X25519 keys and artifacts with X25519 wraps as informational results.

Content key and Git history: Changing the `kid` set of a kv-enc artifact (adding a recipient or replacing a key), removing a recipient from either format, and `rewrap --rotate-key` generate a new MK. Adding a recipient to a file-enc artifact and replacing a key in one keep the MK (§5.8). An artifact that becomes fully hybrid with an unchanged MK still has earlier versions in Git history whose X25519 wraps open the same MK. Kapsaro does not regenerate the MK on its own because of suite state. After a `rewrap` that keeps the MK and leaves no X25519 wrap, it prints a note recommending `rewrap --rotate-key --target` for that file, and the operator decides. `doctor` does not recommend rotation, because telling whether history holds an X25519 wrap of the same MK requires analyzing that history. Secrets whose future quantum decryption would matter should have their values replaced at the issuing service after migration.

Downgrade resistance: The wrap items are part of the signed body and are covered by the artifact signature and the MAC under the MK-derived MAC key, so rewriting a wrap's `alg` to X25519 fails verification. In addition, `wrap_item.alg` must match the kind of the recipient's KEM key. A mismatch is rejected on read when the recipient's public key can be resolved, and a decryption attempt whose own private key kind does not match `wrap_item.alg` fails without opening the wrap.

Sizes: An X-Wing public key is 1216 bytes (1622 base64url characters, about 1.6 KB). The `enc` field of a wrap is 1120 bytes, and one wrap item is about 1.8 KB in JSON, against 32 bytes of `enc` for X25519. The `:WRAP` token of a kv-enc document may reach 4 MiB so that the limit of 1,000 wrap items stays usable (§9.2).

Key storage: For an X-Wing KEM key, a PrivateKey stores the 32-byte seed as the private component (`priv`) together with the 1216-byte public key (`pub`). The expanded decapsulation key is not stored; it is derived when needed and zeroized after use, together with the seed.

Implementation maturity: The implementation uses the Rust hpke crate 0.15.2, and X-Wing and ML-KEM come through hpke from x-wing 0.1.1 and ml-kem 0.3.4. The READMEs of x-wing and ml-kem state that they have not been independently audited. The README of hpke states that it has had no paid audit and that Cloudflare performed an internal review of version 0.8. None of the referenced specifications (draft-ietf-hpke-pq, the X-Wing draft, and the concrete hybrid KEMs draft) is an RFC. In addition, the standard decapsulation key of x-wing 0.1.1, which hpke 0.15.2 uses, accepts a non-contributory ciphertext for the X25519 component (one that gives an all-zero shared secret). Confidentiality holds because the X-Wing combiner also takes the ML-KEM shared secret. The x-wing crate documentation says, however, that the final specification (RFC) will settle on one treatment of this case and that it will follow that treatment once published. The implementation must follow the final specification once it is settled (§8.8.1).

Out of scope: The signature scheme is covered in §2.4.4. SSH attestation is unchanged, and so are the 256-bit symmetric primitives (XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256). See §8.8.7.

<a id="33-symmetric-aead-xchacha20-poly1305"></a>

### 2.3 Symmetric AEAD (XChaCha20-Poly1305)

XChaCha20-Poly1305 provides authenticated encryption with associated data (AEAD) for file-enc payloads (§4.5), individual kv-enc entries (§5.4), and local keystore PrivateKey files (§7.2).

<a id="architectural-rationale-1"></a>

#### 2.3.1 Selection Rationale
- Negligible collision probability: An extended 24-byte (192-bit) nonce pushes the birthday-bound collision threshold to $2^{96}$ encryptions under a single key, rendering random nonce generation secure.
- Constant-time software execution: Delivers uniform, high-throughput performance across all CPU architectures without relying on hardware-accelerated AES-NI instructions.
- Defense-in-depth safety margin: While the cipher does not offer misuse resistance, the large nonce space protects against catastrophic key reuse.

<a id="evaluation-of-architectural-alternatives-1"></a>

#### 2.3.2 Alternatives
- AES-256-GCM: Rejected because its standard 12-byte (96-bit) nonce carries unacceptable collision risks when nonces are generated randomly across distributed hosts.
- AES-256-GCM-SIV: While deterministic nonce-misuse resistance is appealing, it was rejected due to implementation complexity, lack of standard library support across targets, and performance penalties on non-AES-NI hardware.

<a id="inherent-constraints"></a>

#### 2.3.3 Inherent Constraints
- Nonce reuse: Reusing a nonce under the same key compromises confidentiality and integrity. Kapsaro uses fresh randomness and context-specific key derivation to reduce this risk (§2.8).
- Prohibition of compression: Input plaintext must never be compressed prior to encryption to eliminate side-channel compression oracle attacks (e.g., CRIME/BREACH).

<a id="34-digital-signatures-rfc-8032-ed25519-pureeddsa"></a>

### 2.4 Digital Signatures (Composite ML-DSA-65 and Ed25519, and Ed25519)

Kapsaro uses two signature schemes: Ed25519 (RFC 8032 PureEdDSA) and the composite signature of ML-DSA-65 and Ed25519 (RFC 10073). The signer's signing key determines which one signs, and a composite signature is valid only when both of its components verify. A signature binds document contents to the signing key and detects modifications (§3). Attributing that key to a person requires separate identity review and secure key handling.

<a id="architectural-rationale-2"></a>

#### 2.4.1 Selection Rationale
- Deterministic signature generation: RFC 8032 PureEdDSA derives signature nonces deterministically from the private key and message hash. This property is mandatory for Kapsaro's SSH-based PrivateKey protection pipeline (§7.2), where signature bytes serve as Input Keying Material (IKM).
- High verification throughput: Enables sub-millisecond signature validation across large workspaces.
- Native OpenSSH interoperability: Aligns with OpenSSH `ssh-ed25519` key formats and the SSHSIG attestation standard.
- Post-quantum composite: New keys sign with ML-DSA-65 combined with Ed25519 so that signatures stay unforgeable if either component remains secure (§2.4.4).

<a id="evaluation-of-architectural-alternatives-2"></a>

#### 2.4.2 Alternatives
- ECDSA (P-256): Rejected because signature nonces are non-deterministic by default (RFC 6979 mitigates this, but support is inconsistent across hardware tokens and SSH implementations).
- Ed448: Rejected due to minimal adoption within the OpenSSH ecosystem and excessive signature length.
- ML-DSA-65 alone: Rejected because the signature would depend only on ML-DSA and on an implementation without an independent audit. The composite keeps the Ed25519 verification.
- ML-DSA-44 with Ed25519: Rejected because its NIST category 2 leaves less margin against future cryptanalysis. A key is a trust anchor that is costly to replace, since every member must approve a new `kid` and rewrap, so Kapsaro takes the larger margin and the same category 3 as ML-KEM-768.
- SLH-DSA: Rejected because its signatures exceed 7.8 KB and signing is slow, although it relies only on hash functions.
- Ed25519 and ML-DSA signatures in separate fields: Rejected because resistance to stripping one signature would need its own argument, and a standardized combiner exists.

<a id="inherent-constraints-1"></a>

#### 2.4.3 Inherent Constraints
- PureEdDSA provides a 128-bit classical security level and does not resist a quantum computer.
- A composite signature is 3373 bytes and a composite public key 1984 bytes, and the composite signature differs on every signing because of ML-DSA's randomized signing (§2.4.4).
- PureEdDSA does not natively separate message contexts; domain separation is enforced through JCS serialization and explicit protocol identifier strings (`p`).

<a id="post-quantum-composite-signature"></a>

#### 2.4.4 Post-Quantum Composite Signature (ML-DSA-65 and Ed25519)

Threat addressed: A quantum computer can derive an Ed25519 private key from its public key and forge signatures with it. An adversary could then impersonate an approved member, create an artifact that other members read, or substitute a public key statement. Forging needs the quantum computer at the time of the attack, so ciphertext collected today gives no advantage (§8.8.7). Changing the signature scheme requires every member to create a new key and every other member to approve it again, so Kapsaro introduces the composite signature before such a computer exists.

Scheme and key selection:
- Two schemes: A signature is either Ed25519 (`signature.alg = eddsa-ed25519`) or the composite signature (`mldsa65-ed25519-sha512`). The signer's signing key decides which one; it is not chosen per signature. The scheme applies to artifact signatures, public key self-signatures, and local trust store signatures.
- Composite signature: id-MLDSA65-Ed25519-SHA512 of RFC 10073, which combines ML-DSA-65 (FIPS 204, NIST category 3) and Ed25519 (RFC 8032). A composite signature is valid only when the signatures of both components verify.
- New keys: `key new`, `init`, and `join` create a key whose signing key is the composite one, together with an X-Wing KEM key. The option `--no-pqc` creates an X25519 KEM key and an Ed25519 signing key instead. No option changes only one of the two, and the only way to change the kind of a key is to generate a new one.
- Existing data: Ed25519 keys and signatures remain valid. Both reads and writes accept signatures from members with Ed25519 signing keys, because a workspace passes through that state during migration.
- Public key form: A composite signing key is a JWK with key type `AKP` and `alg = "MLDSA65-Ed25519-SHA512"`, the RFC 10073 algorithm name without its `id-` prefix. An Ed25519 key remains a JWK `OKP`. Kapsaro public keys are not intended for interoperability with other JOSE or COSE tooling.

Why a composite: The signature cannot be forged unless both ML-DSA-65 and Ed25519 are broken. A future weakness or implementation defect in ML-DSA therefore leaves at least the strength of Ed25519 against classical attackers, and an adversary who breaks Ed25519 with a quantum computer still has to break ML-DSA. ML-DSA alone was not chosen, for the same reason as for the KEM: it would depend on ML-DSA and on an implementation that has not been independently audited. RFC 10073 defines the combination, so Kapsaro designs no combiner of its own.

Construction: For the signed bytes $M$, both components sign the same message $M'$. The prefix is the ASCII string `CompositeAlgorithmSignatures2025`, and the label is the ASCII string `COMPSIG-MLDSA65-Ed25519-SHA512`. The application context `ctx` is empty, so `len(ctx)` is the single byte `0x00`. Domain separation between uses comes from $M$ itself (the artifact signature domain tag, or the `format` of a public key or local trust store), as with Ed25519.

```math
M' = \text{Prefix} \,\|\, \text{Label} \,\|\, \text{len(ctx)} \,\|\, \text{ctx} \,\|\, \text{SHA-512}(M)
```

```math
\text{sig} = \text{ML-DSA-65.Sign}(sk_{\text{ML-DSA}}, M', \text{ctx} = \text{Label}) \,\|\, \text{Ed25519.Sign}(sk_{\text{Ed25519}}, M')
```

Randomness: The ML-DSA component uses the randomized (hedged) signing that FIPS 204 specifies by default, with randomness from the operating system CSPRNG. The Ed25519 component is deterministic. A composite signature therefore differs on every signing, even for the same input.

Sizes:

| Value | Ed25519 | Composite |
|-------|---------|-----------|
| Public key | 32 bytes | 1984 bytes (ML-DSA-65 key of 1952 bytes plus Ed25519 key of 32 bytes) |
| Private key | 32 bytes | 64 bytes (the 32-byte seeds of both components) |
| Signature | 64 bytes (86 base64url characters) | 3373 bytes (4498 base64url characters; 3309 bytes of ML-DSA-65 plus 64 bytes of Ed25519) |

An artifact embeds the signer's whole PublicKey as `signer_pub`, so artifacts grow with the key. With an X-Wing KEM key and a composite signing key, a PublicKey is about 9.5 KB, the `signature` of a file-enc artifact is about 14 KB, and a `:SIG` token of a kv-enc artifact is about 19 KB. Against Ed25519 keys, each artifact grows by about 11 KB (file-enc) or about 15 KB (kv-enc), regardless of the number of recipients. The `:SIG` token stays well below the 1 MiB token limit (§9.2).

Algorithm and key kind must match: `signature.alg` must correspond to the kind of the signing key in the PublicKey used for verification (`eddsa-ed25519` for an Ed25519 key, `mldsa65-ed25519-sha512` for a composite key). A signature that does not match is rejected without any signature verification. This check runs before the validation of `signer_pub`. The signature length is checked against the fixed length of `alg` before any cryptographic operation, and input of the wrong length never reaches ML-DSA.

Downgrade and component extraction:
- An adversary cannot rewrite `alg` to `eddsa-ed25519` to lower a signature to Ed25519. `alg` must match the kind of the signing key, the kind is bound to the `kid`, and using a different key requires approval of a new `kid`. `alg` is also part of the signature header, so a rewritten `alg` fails verification.
- The combination in RFC 10073 provides weak non-separability (RFC 10073, Section 9.2.3): extracting one component's signature leaves evidence that it was part of a composite signature. An extracted Ed25519 signature does verify as a standalone signature over $M'$, and the prefix at the start of $M'$ remains as that evidence. Kapsaro does not accept an extracted signature as a separate signature, because it never uses the component keys as standalone keys and no `eddsa-ed25519` signature input begins with the prefix.
- The composite signature hashes the signed bytes with SHA-512 before signing, so the collision resistance of SHA-512 becomes an additional assumption. Its 256-bit-equivalent strength exceeds the 192 bits that category 3 requires. Ed25519 signs without prehashing and does not carry this assumption. RFC 10073 fixes SHA-512 for this combination.
- Verification of the Ed25519 component stays strict (§3.5.1).

When signatures are protected: Composite signing keys protect artifact signatures against forgery by a quantum computer only when every signing key a reader accepts is a composite key. §8.8.7 gives the conditions and the weaknesses that remain.

Implementation maturity: The implementation uses RustCrypto ml-dsa 0.1.2 for ML-DSA-65, ed25519-dalek for Ed25519, and sha2 for SHA-512. No Rust implementation of the RFC 10073 composite signature was found, so Kapsaro implements the construction of $M'$ and the concatenation of keys and signatures in its crypto layer, and checks them against the test vectors in the appendix of RFC 10073. The ml-dsa crate has not reached 1.0 and has not been independently audited. Three defects were reported earlier: a timing leak from division (RUSTSEC-2025-0144, fixed in 0.1.0-rc.3), a verification flaw that accepted duplicate hint indices (GHSA-5x2r-hc65-25f9, fixed in 0.1.0-rc.4), and an error in the UseHint computation (GHSA-h37v-hp6w-2pp8, fixed in 0.1.0-rc.5). All were fixed before 0.1.0, and version 0.1.2 is not affected (confirmed against the GitHub Advisory Database on 2026-12-04). The composite limits the effect of a future defect: if a verification flaw accepts an invalid ML-DSA signature, the Ed25519 verification remains, and if a timing leak exposes the ML-DSA private key, the Ed25519 private key is unaffected because it comes from a separate seed. In both cases the strength against classical attackers stays that of Ed25519.

Referenced standards: RFC 10073 (November 2026, Standards Track) defines the composite signature, RFC 9964 (May 2026) the `AKP` key type and the storage of an ML-DSA key as a seed, and FIPS 204 (the August 2024 version, the latest one; NIST plans to correct minor errors in a future update) ML-DSA. If a revision changes an identifier or a constant, Kapsaro adds a new identifier and does not change the meaning of existing ones.

Out of scope: SSH attestation and the SSH-signature-based protection of the PrivateKey use the user's SSH key and remain Ed25519 (§3.6, §7.2). The latter derives its key from an SSH signature that must be deterministic, whereas ML-DSA signatures differ on every signing. The 256-bit symmetric primitives are unchanged as well. See §8.8.7.

<a id="35-key-derivation-function-rfc-5869-hkdf-sha256"></a>

### 2.5 Key Derivation Function (RFC 5869 HKDF-SHA256)

HKDF-SHA256 derives cryptographically independent, purpose-separated symmetric keys using explicit `salt` and `info` parameters, incorporating ambient context such as file identifiers (`sid`), key statement IDs (`kid`), entry keys (`k`), and protocol tags (`p`) into the key schedule (§5.3, §B.2, §7.2.1, §7.3.2).

<a id="architectural-rationale-3"></a>

#### 2.5.1 Selection Rationale
- Extract and expand: HKDF derives pseudorandom keys under assumptions about HMAC and the entropy of the input keying material. The analysis depends on the input source and use case; see [RFC 5869, Section 5](https://www.rfc-editor.org/rfc/rfc5869.html#section-5).
- Domain separation: Distinct `info` values separate key uses. This provides computational separation under the HKDF assumptions, rather than a guarantee that finite-length outputs never collide.
- Salt-driven diversification: Enables deriving distinct key streams from identical IKM inputs.

<a id="deployment-points"></a>

#### 2.5.2 Deployment Points
- HPKE internal key schedule: KDF utilized within the `hpke-25722-1-3` and `hpke-32-1-3` ciphersuites (§2.2).
- kv-enc entry key schedule: Derives per-entry Content Encryption Keys (CEKs) from the artifact Master Key (MK), salt, file ID (`sid`), and entry name (`k`).
- PrivateKey protection pipeline: Derives local encryption keys (`enc_key`) from SSH signatures or Argon2id outputs, binding the resulting key to `kid` and `salt` (§7.2, §7.3).

<a id="36-deterministic-json-serialization-rfc-8785-jcs"></a>

### 2.6 Deterministic JSON Serialization (RFC 8785 JCS)

The JSON Canonicalization Scheme (JCS) converts JSON data into canonical UTF-8 bytes. Given the same accepted input, RFC 8785-conforming implementations produce the same bytes for signatures, AAD, and HPKE contexts. Schema validation and duplicate-key rejection precede canonicalization.

<a id="architectural-rationale-4"></a>

#### 2.6.1 Selection Rationale
- Elimination of parsing variance: Resolves whitespace differences, key ordering permutations, and number formatting discrepancies across platforms.
- Robustness against special characters: Ensures that arbitrary characters within file IDs (`sid`) or user handles serialize deterministically without ambiguous escape sequences.

<a id="deployment-points-1"></a>

#### 2.6.2 Deployment Points
- file-enc: Canonicalization of the top-level `protected` object for signing, and `payload.protected` for AEAD AAD construction (§3.2, §4.5).
- kv-enc: Normalization of serialized token payloads and canonical document verification (§5.1).
- Public & Private Keys: Serialization of the `protected` header for `kid` derivation and AEAD protection (§2.10.4.2, §7.2).
- HPKE Contexts: Production of identical canonical context bytes for `info` and AAD inputs (§B.3).

<a id="inherent-constraints-2"></a>

#### 2.6.3 Inherent Constraints
- JCS operates strictly at the syntactic level. It does not validate structural semantics, expiration timestamps, or key material consistency; these must be verified via explicit schema and cryptographic rules.

<a id="37-inherent-guarantees-and-constraints-of-underlying-primitives"></a>

### 2.7 Inherent Guarantees and Constraints of Underlying Primitives

| Primitive | Assumed Cryptographic Guarantee | Architectural Impact on Kapsaro |
|-----------|---------------------------------|---------------------------------|
| HPKE Base Mode (RFC 9180) | Recipient confidentiality under the HPKE assumptions; no sender authentication | The artifact signature authenticates the signed bytes; the MAC under the MK-derived MAC key shows that someone able to use the MK made a MAC over those bytes and the signer ID. Authorization and approval require separate checks |
| XChaCha20-Poly1305 | Confidentiality and ciphertext integrity under the primitive's assumptions, including nonce uniqueness for each key | Nonce reuse compromises security; fresh randomness and key derivation reduce the risk (§2.8) |
| Ed25519 (PureEdDSA) | Existential unforgeability under chosen-message attacks (EUF-CMA) assuming private key secrecy | Artifact and public key authenticity relies on private key security; guarantees collapse if a signer's private key is leaked |
| Composite ML-DSA-65 and Ed25519 | Unforgeable if either component remains secure (RFC 10073, Section 9.2.1); verification succeeds only when both components verify | Same reliance on private key security. Artifact signatures resist a quantum computer only while every signing key a reader accepts is a composite key (§8.8.7) |
| HKDF-SHA256 | Pseudorandom key derivation under assumptions about HMAC and the input source | Extraction can concentrate existing entropy; it cannot create entropy missing from a predictable input. Purpose-separated expansion derives CEKs and protection keys |

<a id="38-nonce-safety-margins"></a>

### 2.8 Nonce Safety Margins

Kapsaro reduces the risk of reusing a key and nonce through fresh randomness and context-specific key derivation:
- file-enc: A fresh 32-byte Master Key (MK) is generated via CSPRNG for each encryption operation. The payload encryption key is derived once and used to encrypt exactly one payload.
- kv-enc: A fresh random 24-byte nonce is generated for each entry encryption and included in CEK derivation together with the file ID and entry name. Repeating the same nonce for the same entry under the same artifact PRK would repeat the CEK as well.
- PrivateKey protection: A fresh 32-byte `ikm_salt` and 32-byte `hkdf_salt` are generated for each export or save operation, deriving an ephemeral `enc_key` used for a single AEAD encryption.

These measures depend on a correctly operating CSPRNG and cryptographic derivation. Random values and derived keys have finite output spaces, so collision probability is small, not zero. For $q$ independent uniformly random 192-bit nonces, the birthday approximation is $q(q-1)/2^{193}$ when $q$ is well below $2^{96}$. Kapsaro must still avoid reuse of a nonce under the same key.

<a id="39-cryptographic-strength-and-security-levels"></a>

### 2.9 Cryptographic Strength and Security Levels

| Cryptographic Primitive | Parameter / Key Size | Classical Security Strength | Cryptanalytic Basis |
|-------------------------|----------------------|----------------------------|---------------------|
| MLKEM768-X25519 (X-Wing) | Public key: 1216 bytes; private key: 32-byte seed | ML-KEM-768 (NIST category 3) combined with X25519 (128 bits); secure if either component is secure | Module-LWE for ML-KEM-768 and ECDLP for X25519 |
| X25519 (DHKEM) | 256 bits | 128 bits | Elliptic Curve Discrete Logarithm Problem (ECDLP) |
| Composite ML-DSA-65 and Ed25519 | Public key: 1984 bytes; private key: 64 bytes (two 32-byte seeds); signature: 3373 bytes | ML-DSA-65 (NIST category 3) combined with Ed25519 (128 bits); unforgeable if either component is secure | Module lattice problems for ML-DSA-65 and ECDLP for Ed25519; SHA-512 collision resistance for the prehash |
| Ed25519 (Digital Signatures) | 256 bits | 128 bits | Elliptic Curve Discrete Logarithm Problem (ECDLP) |
| XChaCha20-Poly1305 | Key: 256 bits, Nonce: 192 bits, Tag: 128 bits | 256-bit key search; authentication bounds depend on message length and verification attempts | ChaCha20 and Poly1305 assumptions |
| ChaCha20-Poly1305 (HPKE) | Key: 256 bits, Nonce: 96 bits, Tag: 128 bits | 256-bit key search; authentication bounds depend on message length and verification attempts | ChaCha20 and Poly1305 assumptions |
| HKDF-SHA256 | Output: 256 bits | Depends on input entropy and HMAC assumptions | HKDF extraction and expansion analysis |

X25519 and Ed25519 set an approximately 128-bit classical security target. This is not a uniform bound on every attack: authentication also depends on message sizes and the number of forgery attempts. A 256-bit symmetric key does not make the complete protocol resistant to quantum attacks on its public-key algorithms. The hybrid KEM covers key delivery and the composite signature covers signing, but Ed25519 keys, SSH attestations, and the 160-bit `kid` remain traditional (§2.2.5, §2.4.4, §8.8.7). The collision resistance of the `kid` is about 80 bits even against classical computation (§2.10.4.2). ChaCha20-Poly1305 uses a 128-bit authentication tag; see [RFC 8439, Section 2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8).

---


<a id="4-key-hierarchy-and-key-lifecycle"></a>

### 2.10 Key Hierarchy and Key Lifecycle

The tables below distinguish member keys, content keys, and private-key protection keys by role and lifetime. Their use in each format is described in §4, §5, and §7.

<a id="41-key-types-and-architectural-relationships"></a>

#### 2.10.1 Key Types and Architectural Relationships

| Key Classification | Origin & Ownership | Operational Lifetime | Primary Cryptographic Functions | Reference |
|--------------------|--------------------|----------------------|---------------------------------|-----------|
| User SSH Ed25519 Key | External (operator-owned) | Long-term | Public key attestation; ephemeral IKM derivation for PrivateKey encryption | §3.6, §7.2 |
| Kapsaro Key Pair (`kid`) | Internal (`key new`); X-Wing and a composite signing key (default), or X25519 and Ed25519 (`--no-pqc`) | Long-term (valid until `expires_at`) | HPKE key encapsulation/decapsulation; signing and verification (composite or Ed25519) | §3, §4, §5 |
| Content and protection keys (`MK`, `CEK`, `enc_key`) | CSPRNG or HKDF | Plaintext buffers are temporary; wrapped MKs and derivation inputs support later decryption | Payload encryption, entry AEAD, local keystore encryption | §4.3, §5.3, §7.2.1 |

```mermaid
graph TB
    SSHKey["User SSH Ed25519 Key<br/>(External Identity Anchor)"]
    KapsaroKP["Kapsaro Key Pair<br/>Identified by canonical kid"]
    KEM_PK["KEM Public Key (X-Wing or X25519)<br/>(HPKE Recipient Key)"]
    KEM_SK["KEM Private Key (X-Wing seed or X25519)<br/>(HPKE Decapsulation Key)"]
    SIG_PK["Signing Public Key (composite or Ed25519)<br/>(Signature Verification)"]
    SIG_SK["Signing Private Key (composite seeds or Ed25519)<br/>(Artifact Signing)"]
    FILE_MK["file-enc Master Key (MK)<br/>32 bytes (CSPRNG)"]
    KV_MK["kv-enc Master Key (MK)<br/>32 bytes (CSPRNG)"]
    CEK["Entry Content Encryption Key (CEK)<br/>32 bytes (HKDF-derived)"]
    ProtectedKeys["Encrypted Kapsaro PrivateKey<br/>KEM and signing secrets"]
    FileSignature["file-enc signed body and MAC"]
    KvSignature["kv-enc signed body and MAC"]

    SSHKey -->|"SSHSIG attestation<br/>(kapsaro-attestation)"| KapsaroKP
    SSHKey -->|"SSHSIG and HKDF protection key<br/>(kapsaro-key-protection)"| ProtectedKeys
    KEM_SK --> ProtectedKeys
    SIG_SK --> ProtectedKeys
    KapsaroKP --> KEM_PK
    KapsaroKP --> KEM_SK
    KapsaroKP --> SIG_PK
    KapsaroKP --> SIG_SK
    KEM_PK -->|"HPKE seal"| FILE_MK
    KEM_PK -->|"HPKE seal"| KV_MK
    SIG_SK -->|"sign"| FileSignature
    SIG_SK -->|"sign"| KvSignature
    KV_MK -->|"HKDF-SHA256 extract and expand"| CEK

    style SSHKey fill:#FFB6C1
    style FILE_MK fill:#FFE4B5
    style KV_MK fill:#FFE4B5
    style CEK fill:#90EE90
```

The user's SSH key is entirely external to Kapsaro and performs two decoupled roles separated by OpenSSH signature namespaces:
- Public key attestation: Uses namespace `kapsaro-attestation` to link the Kapsaro public key to an SSH identity.
- Local PrivateKey protection: Uses namespace `kapsaro-key-protection` to derive local encryption keys on demand.

Reusing the same SSH key across both roles is cryptographically safe because the OpenSSH SSHSIG standard enforces namespace-isolated message hashing (see §7.1.1).

<a id="42-key-parameter-specifications"></a>

#### 2.10.2 Key Parameter Specifications

| Key Identifier | Bit Length | Generation Method | Operational Role | Context-Binding Contribution | Memory Zeroization |
|----------------|------------|-------------------|------------------|------------------------------|--------------------|
| SSH Ed25519 Private Key | 256 bits | External (operator-managed) | Attestation; local keystore unwrapping | Indirect; bound via attestation body and PrivateKey AAD | Managed by host OS / agent |
| X-Wing Private Key (KEM) | 256 bits (32-byte seed) | CSPRNG | HPKE decapsulation (open); the seed is stored, the expanded key is not | Defines canonical `kid` (§B) | Mandatory (MUST) |
| X-Wing Public Key (KEM) | 1216 bytes | Expanded from the seed | HPKE encapsulation (seal) | Defines canonical `kid` (§B) | Optional (public) |
| X25519 Private Key (KEM) | 256 bits | CSPRNG | HPKE decapsulation (open) | Defines canonical `kid` (§B) | Mandatory (MUST) |
| X25519 Public Key (KEM) | 256 bits | Scalar multiplication of KEM SK | HPKE encapsulation (seal) | Defines canonical `kid` (§B) | Optional (public) |
| Composite Private Key (Sign) | 512 bits (two 32-byte seeds: ML-DSA-65 and Ed25519) | CSPRNG; both seeds are generated fresh | Digital signature generation; the expanded ML-DSA signing key is derived once when the key is loaded, kept in memory, and not stored | Corresponds to artifact `kid` (§B) | Mandatory (MUST) |
| Composite Public Key (Verify) | 1984 bytes | Derived from the two seeds | Digital signature verification | Defines canonical `kid` (§B) | Optional (public) |
| Ed25519 Private Key (Sign) | 256 bits | CSPRNG | Digital signature generation | Corresponds to artifact `kid` (§B) | Mandatory (MUST) |
| Ed25519 Public Key (Verify) | 256 bits | Derive the signing scalar from the seed and multiply the curve base point | Digital signature verification | Defines canonical `kid` (§B) | Optional (public) |
| Master Key (`MK`, file-enc) | 256 bits | CSPRNG | Payload encryption key root | Payload header AAD embeds file ID `sid` (§4.5) | Mandatory (MUST) |
| Master Key (`MK`, kv-enc) | 256 bits | CSPRNG | CEK derivation root | Wrap embeds `kid`/`sid`/`p` (§5.5); derivation embeds `sid`/`k`/nonce (§5.3) | Mandatory (MUST) |
| Content Encryption Key (`CEK`) | 256 bits | HKDF-SHA256 expansion | Individual entry AEAD encryption | HKDF embeds `sid`/`k`/nonce; entry AAD embeds `k`/`sid`/`p` (§5.3, §5.4) | Mandatory (MUST) |
| PrivateKey Encryption Key (`enc_key`) | 256 bits | HKDF-SHA256 expansion | Local `private.json` AEAD encryption | AEAD AAD binds canonical `jcs(protected)` header (§7.2.1) | Mandatory (MUST) |

<a id="operational-notes"></a>

##### 2.10.2.1 Operational Notes
- `enc_key` is strictly ephemeral; it is derived in memory on demand and is never serialized to persistent storage.
- One SSH key can protect several Kapsaro key generations. The `kid` and salt values separate their protection-key derivation contexts under the HKDF assumptions.
- Memory Zeroization: The "Mandatory (MUST)" specification represents a strict design invariant. Implementations must clear memory buffers holding symmetric keys and private scalar material immediately after use, though complete kernel-level erasure is subject to process-environment boundaries (§9.3).

<a id="43-recipient-eligibility-and-authorization"></a>

#### 2.10.3 Recipient Eligibility and Authorization

Determining whether an entity is an authorized recipient is an access-control decision governed by §1.6.4, rather than a cryptographic certainty. Only public keys explicitly present within `members/active/` are authorized as recipients for encryption operations.

Candidates residing within `members/incoming/` are treated as untrusted inputs (§1.6.1). Until an administrative operator reviews their public key and promotes them to `members/active/` via `rewrap`, candidate members cannot decrypt existing secrets.

The cryptographic implications of membership transitions are asymmetrical (§5.8):
- Recipient Addition (Promoting Incoming to Active): `file-enc` maintains the existing Master Key (MK) and appends a new HPKE wrap entry for the new recipient. `kv-enc` regenerates the MK and re-encrypts every entry, and wraps only the new MK for the new recipient (§5.8).
- Recipient Removal (Offboarding): Both formats strictly regenerate the Master Key (MK). In `file-enc`, the full payload is re-encrypted; in `kv-enc`, every entry is re-encrypted under fresh CEKs derived from the new MK (§5.8).

Membership acceptance and human identity validation remain decoupled: administrative inclusion in `members/active/` establishes authorization, whereas identity confidence depends on Layer 4 checks (TOFU, out-of-band verification, GitHub cross-checks).

<a id="44-key-lifecycle-transitions"></a>

#### 2.10.4 Key Lifecycle Transitions

The diagram summarizes creation, local selection, replacement, and expiry. These describe key management; workspace authorization is checked separately.

```
Creation ──> Active ──> Expired
               │
               └──> Rotated (Replaced by a newly minted key pair)
```

- Creation: Generated via `kapsaro key new`. A new key pair and signed public key statement are minted and stored within the local keystore.
- Active: The key selected for the local member handle. It must be unexpired for new signatures and wraps, and its public key must separately satisfy workspace authorization and approval requirements. Creating or selecting a local key does not add it to `members/active/`.
- Expired: The state after `expires_at` has elapsed. Generating new signatures or creating new wraps is strictly rejected. Decrypting historical artifacts or verifying operational signatures is rejected by default, and permitted with warnings only when explicit recovery flags are provided.
- Rotated: Generate a replacement member key pair with `kapsaro key new`, review and distribute its public key, replace the old active member key, and update the affected artifacts with `rewrap`. Historical private keys remain in the local keystore until explicitly removed. `rewrap --rotate-key` regenerates artifact Master Keys; it does not create a member key pair or a new `kid`.

An unexpired local key that is no longer selected is available for historical decryption. Once it expires, the expired-key recovery rules apply. The local active/available state and inclusion in the workspace's `members/active/` directory are separate decisions.

<a id="expiration-semantics"></a>

##### 2.10.4.1 Expiration Semantics
Key expiration establishes an administrative boundary against generating new ciphertext with stale credentials. It does not retroactively invalidate the cryptographic consistency or context binding of historical artifacts. Decrypting artifacts using expired credentials requires explicit operator authorization via `--allow-expired-key`, `KAPSARO_ALLOW_EXPIRED_KEY=yes`, or `allow_expired_key="yes"`.

Kapsaro does not employ traditional Certificate Revocation Lists (CRLs) or online OCSP responders. Revoking operational trust from a compromised key requires removing it from `members/active/`, rewrapping workspace artifacts, and updating the local approval database (`known_keys`; see §8.8.4).

If your own key is compromised, you must also delete it from the local keystore on all of your endpoints, because they keep accepting signatures by a self key after it leaves `members/active/` (step 5 of §8.8.2).

<a id="441-immutability-of-key-statement-id-kid"></a>

##### 2.10.4.2 Immutability of Key Statement ID (kid)

Every Kapsaro key pair is identified by an immutable `kid` (Key Statement ID). The `kid` is a 32-character, unpadded Crockford Base32 string computed deterministically from the public key document:
1. Extract the `PublicKey.protected` JSON object and remove the `kid` field (`protected_without_kid`).
2. Canonicalize the object to UTF-8 bytes using RFC 8785 JCS (§2.6).
3. Compute the SHA-256 digest of the canonical bytes.
4. Truncate the digest to its leading 20 bytes (160 bits).
5. Encode the 20 bytes into 32 characters of Crockford Base32 without hyphens:
   ```math
   \text{kid} = \text{Encode\_CrockfordBase32}\left(\text{SHA-256}\left(\text{JCS}(\text{protected\_without\_kid})\right)[0..20]\right)
   ```

The serialized `protected.kid` must strictly match this recomputed digest. Crockford Base32 eliminates visually confusable characters (`I`, `L`, `O`, `U`), preventing manual transcription errors across terminals, URLs, and Git review interfaces.

The public keys, SSH attestation, `binding_claims`, and `expires_at` participate in `kid` derivation. Changes require a new statement ID and corresponding wraps and signatures, subject to the collision resistance of the truncated hash (§B). The `kid` identifies a public key statement; it is not a CEK derivation input.

Because a `kid` has 160 bits, creating two key statements with the same `kid` (a collision search) takes about $2^{80}$ hash computations, even without a quantum computer. In a collision search, the adversary creates both statements, so this method cannot produce a key with the same `kid` as a key another member already uses. What the adversary can do is get other members to approve one of its own statements and then replace it with the other one under the same handle, avoiding a new approval. Creating a different statement that matches an existing `kid` (a second-preimage search) takes about $2^{160}$ computations classically; §8.8.7 covers the case of a quantum computer.

<a id="45-key-rotation-procedures"></a>

#### 2.10.5 Key Rotation Procedures

Member key replacement and content-key renewal are separate operations. Generate replacement member keys with `key new`, then review, distribute, and activate their public keys. Use `rewrap` to update encrypted artifacts after:
- Membership updates: Adding or offboarding recipients.
- Lifecycle maintenance: Transitioning to a new key generation prior to `expires_at`.
- Compromise containment: Mitigating exposure following suspected private key disclosure (§8.8.2).

As detailed in §5.8, adding a recipient to a `file-enc` artifact preserves the existing content key, whereas changing the recipient `kid` set of a `kv-enc` artifact (adding a recipient or replacing a key under the same handle), removing recipients, or invoking `--rotate-key` forces Master Key regeneration and complete payload/entry re-encryption. Replacing a key under the same handle (for example at expiry) keeps the MK of a `file-enc` artifact and rewrites only the affected wraps. Key rotation limits exposure for future commits, but cannot retroactively protect historical ciphertext already distributed to an adversary (§8.8.2). `rewrap` signs each rewritten artifact with the key of the member who runs it, so the signature scheme of an artifact follows that member's signing key (§2.4.4).

---


<a id="5-signature-and-verification-architecture"></a>

## 3. Common Signatures and Verification

Each signed encrypted artifact embeds its signer's complete public key document in `signer_pub`. Verification uses that document without an external key lookup. Membership and local approval are evaluated separately (§6).

<a id="50-common-artifact-signature-format-signature_v4"></a>

### 3.0 Common Artifact Signature Format (signature_v4)

Both `file-enc` and `kv-enc` artifacts utilize the standardized `signature_v4` structure (implemented as `ArtifactSignature`):
- Embedded signer public key: Embeds the signer's complete `PublicKey` document (`signer_pub`), ensuring verification key resolution is self-contained.
- Key Statement Binding: Explicitly declares the signer's `kid`, binding the signature to a specific key generation.
- Cryptographic Key-Possession Proof (`mac`): Stores an HMAC under a MAC key derived from the artifact's Master Key (MK). Every recipient can derive the MAC key, so a successful check shows only that someone able to use the MK made a MAC over the body and the signer's `kid` (§3.1).
- Integrated Verification Chain: Unifies public key document validation and artifact signature verification into an uninterrupted pipeline (§3.4).

<a id="distinct-document-formats"></a>

#### 3.0.1 Distinct Document Formats
1. Artifact Signatures (`signature_v4`): Used in `file-enc` and `kv-enc`. Embeds `signer_pub`, `kid`, `mac`, and `sig`.
2. Local Trust Store (`kapsaro:format:local-trust@1`): Shares the `alg`/`kid`/`sig` fields but deliberately omits `signer_pub`. It is verified against the local owner's key in the keystore (§6.4), and `alg` must match the kind of that key, with the same rejection on mismatch.
3. Public Key Documents (`kapsaro:format:public-key@1`): Employs a bare base64url string holding a self-signature over `jcs(protected)`. It has no `alg` field: the scheme and length follow the kind of the document's own signing key (`keys.sig`), an 86-character Ed25519 signature or a 4498-character composite signature. Because a public key statement has no external signer or encrypted payload, it requires neither `signer_pub` nor `mac`.

Implementations that assume a single uniform signature schema across all documents will fail to process public key statements.

<a id="fields-of-the-signature_v4-structure"></a>

#### 3.0.2 Fields of the `signature_v4` Structure

| Field | Representation | Value / Content | Security Role |
|-------|----------------|-----------------|---------------|
| `alg` | string | `eddsa-ed25519` or `mldsa65-ed25519-sha512`, as determined by the kind of the signer's signing key | Unambiguous declaration of the digital signature algorithm; it must match the signing key in `signer_pub` |
| `kid` | Crockford Base32 (32 chars) | Signer's Key Statement ID | Binds the signature context to the signer's specific key generation (§2.10.4.2, §B) |
| `signer_pub` | JSON Object | Signer's complete `PublicKey` document | Exclusive source of the verification key; self-signature and SSH attestation are validated here |
| `mac` | string | `hmac-sha256:<base64url>` | HMAC under a MAC key derived from the MK; shows that someone able to use the MK made a MAC over the body and the signer's `kid` |
| `sig` | base64url (unpadded) | Fixed length by `alg`: 64 bytes (86 characters) for `eddsa-ed25519`, 3373 bytes (4498 characters) for `mldsa65-ed25519-sha512` | Guarantees tamper detection across the domain tag, signature header, document body, and MAC |

The parser checks `alg` first and then the length of `sig` against the fixed length of that `alg`. If `alg` does not match the kind of the signing key in `signer_pub.protected.keys.sig`, the artifact is rejected without any signature verification, and this check precedes the validation of `signer_pub`. A composite signature is valid only when both of its components verify (§2.4.4).

Artifacts omitting `signer_pub` are rejected fail-closed. Kapsaro strictly prohibits searching the workspace or local keystore as fallback sources for signer keys. Permitting fallback lookup would introduce implementation drift and violate the invariant established in §1.5.

<a id="51-comparison-of-container-signing-methods"></a>

### 3.1 Comparison of Container Signing Methods

While both formats adhere to `signature_v4`, they adapt the signed byte serialization to their underlying data containers (JSON versus line-oriented text).

| Specification Attribute | file-enc Protocol | kv-enc Protocol |
|-------------------------|-------------------|-----------------|
| Signed Byte Sequence | Length-framed concatenation of signature domain tag, `signature_header`, `jcs(protected)`, and `ascii(signature.mac)` | Length-framed concatenation of signature domain tag, `signature_header`, canonical line bytes, and `ascii(signature.mac)` |
| Serialized Location | `signature` object in JSON root | Terminal `:SIG` line in document |
| Integrity Scope | Entire `protected` object (`sid`, `wrap[]`, `payload`, timestamps) | Entire body (`:HEAD`, `:WRAP`, all `KEY` lines) |
| Signature Algorithm | `eddsa-ed25519` (RFC 8032) or `mldsa65-ed25519-sha512` (RFC 10073), by the signer's key | `eddsa-ed25519` (RFC 8032) or `mldsa65-ed25519-sha512` (RFC 10073), by the signer's key |
| Key-Possession Proof | HMAC-SHA256 over length-framed body bytes and `kid` | HMAC-SHA256 over length-framed canonical bytes and `kid` |

The key-possession proof (`mac`) is computed using a dedicated MAC key derived from the Master Key (MK) via HKDF-SHA256. It executes under the domain `kapsaro:mac:key-possession@1` over the length-framed body bytes and `signature.kid`. The outer signature is then computed under the domain `kapsaro:sig:artifact-signature@1` over the length-framed `signature_header`, body bytes, and `signature.mac`.

Because signature verification validates that `signature.kid` matches `signer_pub.protected.kid`, the `kid` covered by the MAC corresponds to the signer's key. The MAC key is derived from the MK, so every recipient who can recover the MK computes the same MAC. When the signature and the MAC both verify, they show that someone able to use the MK made a MAC over that body and the signer's `kid`, and that the signer signed an input containing that MAC with the signing key. They are not evidence that any particular person viewed the plaintext.

<a id="52-file-enc-container-signatures"></a>

### 3.2 file-enc Container Signatures

In `file-enc`, the signed byte stream is constructed under domain `kapsaro:sig:artifact-signature@1` by length-framing:
1. `signature_header` derived from `signature.alg` and `signature.kid`.
2. `jcs(protected)` representing the JCS-canonicalized top-level `protected` object.
3. ASCII representation of `signature.mac`.

Consequently, every field within `protected`—including `sid`, all `wrap[]` entries, `removed_recipients`, timestamps, and the complete `payload` structure (`payload.protected` and `payload.encrypted`)—is bound by the signature. The signature value `signature.sig` is excluded from the input to prevent circular definitions. Independently, `jcs(payload.protected)` serves as AEAD AAD during payload encryption (§4.5).

<a id="53-kv-enc-document-signatures"></a>

### 3.3 kv-enc Document Signatures

In `kv-enc`, the signed byte stream is constructed under domain `kapsaro:sig:artifact-signature@1` by length-framing:
1. `signature_header` derived from `signature.alg` and `signature.kid`.
2. `canonical_bytes` representing the LF-terminated concatenation of all lines preceding `:SIG` (`:KAPSARO_KV`, `:HEAD`, `:WRAP`, and all `KEY` lines).
3. ASCII representation of `signature.mac`.

The signature covers the document body, including all entry tokens and variable names, together with the key-possession MAC. The signed `canonical_bytes` are rebuilt from the parsed lines. Line endings (CRLF is read as LF), the presence of a trailing newline, and inserted blank lines therefore do not affect the signature, and the bytes of a file are not unique for a given content. Avoid workflows that rely on file hashes or byte equality.

<a id="54-multi-stage-cryptographic-verification-pipeline"></a>

### 3.4 Multi-Stage Cryptographic Verification Pipeline

For all encrypted artifacts, signature verification strictly consumes the public key embedded in `signer_pub`. Verification proceeds across three sequential gates (Layer A → Layer B → Layer C):

```
[ Artifact Input ]
        │
        ▼
[ Layer A: Validate signer_pub Document ]
   ├── Schema & Structural Conformance
   ├── Match of signature.alg with the signing key kind (mismatch rejected first)
   ├── Strict Self-Signature Verification (§3.5)
   └── SSH Attestation Verification (§3.6)
        │
        ▼
[ Layer B: Key Statement Context Binding ]
   └── Verify signature.kid == signer_pub.protected.kid
        │
        ▼
[ Layer C: Document Integrity & Proof Verification ]
   ├── Verify signature over signed body + MAC (both components for composite)
   ├── HPKE open to recover Master Key (MK)
   └── Recompute and verify signature.mac using derived MAC key
        │
        ▼
[ Plaintext Decryption Permitted ]
```

- Layer A (Validation of `signer_pub`): Verifies that `signature.alg` matches the kind of the embedded signing key (a mismatch is rejected before any signature check), that the embedded public key is syntactically valid, conforms to schema rules, carries a valid self-signature, and satisfies SSH attestation constraints.
- Layer B (Key Statement Binding): Confirms that `signature.kid` matches `signer_pub.protected.kid`.
- Layer C (Integrity and Proof Verification): Verify the signature using `signer_pub` with the scheme named by `signature.alg` (for a composite signature, both components must verify), including the stored MAC string in the signed input. After trust and reference checks, use HPKE open to recover the MK, derive the MAC key, and verify `signature.mac`. Layer C completes only after this MAC check; payload decryption follows.

This flow strictly enforces the invariant in §1.5: plaintext decryption is impossible without passing signature, reference consistency, and proof checks.

<a id="55-publickey-self-signatures-and-strict-validation"></a>

### 3.5 PublicKey Self-Signatures and Strict Validation

Every `PublicKey` document carries a self-signature over its canonical `protected` object, establishing Key Consistency (§A): mathematical proof that the entity publishing the document possesses the corresponding private signing key. The self-signature scheme and length follow the kind of the document's own signing key: Ed25519, or the composite signature (§2.4.4). A composite signing key whose public key cannot be accepted as a composite public key (the two components must both decode as public keys) is rejected.

<a id="strict-ed25519-validation"></a>

#### 3.5.1 Strict Ed25519 Validation
All Ed25519 signature verification in Kapsaro is strict, including the Ed25519 component of a composite signature:
- Verifying public keys of small order are rejected.
- Signatures with non-canonical or small-order `R` points are rejected.

This strictness is mathematically essential for key consistency. Under standard Ed25519 verification without small-order checks, an adversary could generate a weak public key of order 8, allowing forged signatures to validate over arbitrary messages without knowledge of any private key. Strict rejection eliminates this vulnerability.

Self-signatures prevent an adversary from tampering with existing public keys in transit, but cannot prevent an adversary from generating a brand-new key pair with a valid self-signature. Defending against rogue key injection depends on Layer 2–4 trust policies (§6).

<a id="56-ssh-key-attestation-sshsig"></a>

### 3.6 SSH Key Attestation (SSHSIG)

SSH attestation provides cryptographic evidence linking Kapsaro key material (both KEM and signing keys) to an established host SSH key. The signature is formatted according to OpenSSH `SSHSIG` specifications under the fixed namespace `kapsaro-attestation`.

The signed message is the JCS-canonicalized JSON representation of the attestation body, containing:
- `p = "kapsaro:sshsig:public-key:attestation@1"`
- `subject_handle`
- `keys` (the KEM public key, X-Wing or X25519, and the signing public key, composite or Ed25519)
- Optional `binding_claims` (e.g., GitHub account)
- Optional `created_at` and `expires_at`

The `kid`, `attestation`, and `signature` fields are excluded from the attestation body. Attestation proves that a signature over this Kapsaro key statement was made with the SSH key. Anyone who can request signatures from `ssh-agent` can also obtain a signature over a statement of their choosing, so attestation does not prove that the SSH key owner approved the statement (§8.8.4). Nor does it certify human identity, which must be corroborated through administrative review or online checks. The attestation signature itself is always an SSH Ed25519 signature, whatever the kind of the Kapsaro signing key, so it is not post-quantum (§8.8.7).

<a id="57-online-identity-verification-via-github"></a>

### 3.7 Online Identity Verification via GitHub

When a public key document includes a `binding_claims.github_account` claim, Kapsaro's online verification queries the GitHub REST API to confirm whether the SSH public key attached to the attestation is actively registered to that GitHub user account.

This check serves as supplementary evidence for operator identity evaluation (Layer 4 in §1.6.4). It does not replace the cryptographic verification chain (§3.4), nor does it constitute an automated revocation mechanism. If a GitHub account or upstream infrastructure is compromised, external API responses cannot be trusted as definitive truth (§1.6.4).

---


<a id="6-file-enc-protocol"></a>

## 4. file-enc Protocol

The `file-enc` protocol encrypts a file for a recipient set. A random Master Key (MK) supplies the input to HKDF, which derives separate payload and MAC keys. XChaCha20-Poly1305 encrypts the file body with the payload key, and HPKE Base mode wraps the MK for each recipient with the suite that matches the recipient's key (`hpke-25722-1-3` or `hpke-32-1-3`; §2.2.5). The artifact signature covers metadata, wraps, the payload, and the MAC and is verified before payload decryption.

<a id="61-data-structure-overview"></a>

### 4.1 Data Structure Overview

`file-enc` is formatted as a JSON-based signed container. The core elements subject to cryptographic review are:

| Element | Serialized Content | Cryptographic Role |
|---------|--------------------|--------------------|
| `protected.sid` | File UUID string | Binds wraps, payload, and digital signatures to a unique file context |
| `wrap[]` | Array of per-recipient MK delivery objects | Encapsulates the MK using HPKE, incorporating `kid` and `sid` into the context to prevent cross-file or cross-generation replay |
| `payload.protected` | Payload header object | Encapsulates `sid` and AEAD algorithm identifiers; its JCS canonicalization serves as AEAD AAD |
| `payload.encrypted` | Nonce and ciphertext strings | Holds the AEAD-encrypted file contents protected under the derived file key |
| `signature` | Standardized `signature_v4` object | Binds the top-level `protected` container and key-possession proof (`mac`) under the artifact signature (Ed25519 or composite) |

The recipient handle field (`wrap[].rh`) is an informational label provided for operator auditability and CLI diagnostics; it is never used as a cryptographic key identifier. Recipient resolution and cryptographic binding operate strictly on canonical `kid` values.

```json
{
  "protected": {
    "format": "kapsaro:format:file-enc@1",
    "sid": "<UUID>",
    "wrap": [
      {
        "rh": "<member_handle>",
        "kid": "<canonical kid>",
        "alg": "hpke-32-1-3",
        "enc": "<b64url>",
        "ct": "<b64url>"
      }
    ],
    "removed_recipients": [
      {
        "rh": "<member_handle>",
        "kid": "<canonical kid>",
        "removed_at": "<RFC3339>"
      }
    ],
    "payload": {
      "protected": {
        "format": "kapsaro:format:file-enc:payload@1",
        "sid": "<UUID>",
        "alg": { "aead": "xchacha20-poly1305" }
      },
      "encrypted": {
        "nonce": "<b64url>",
        "ct": "<b64url>"
      }
    },
    "created_at": "<RFC3339>",
    "updated_at": "<RFC3339>"
  },
  "signature": {
    "alg": "mldsa65-ed25519-sha512",
    "kid": "<signer kid>",
    "signer_pub": { "...": "PublicKey Document" },
    "mac": "hmac-sha256:<b64url>",
    "sig": "<b64url>"
  }
}
```

In `signature`, `alg` is `eddsa-ed25519` for a signer with an Ed25519 signing key, and `sig` is then 64 bytes. In `wrap[]`, `alg` is `hpke-25722-1-3` for a recipient with an X-Wing key (a 1120-byte `enc`) and `hpke-32-1-3` for a recipient with an X25519 key (a 32-byte `enc`). The outer signature covers `wrap[]`, optional `removed_recipients`, and the nested `payload` inside `protected`. Separately, JCS-canonicalized `payload.protected` supplies the payload AEAD's authenticated additional data (AAD).

<a id="62-encryption-workflow"></a>

### 4.2 Encryption Workflow

```mermaid
graph TB
    subgraph recipients["Recipient Public Keys"]
        PK1["PublicKey 1<br/>kid: 7M2Q..."]
        PK2["PublicKey 2<br/>kid: 9N4R..."]
    end

    subgraph hpke["HPKE Key Encapsulation"]
        HPKE1["HPKE seal (Base Mode)"]
        HPKE2["HPKE seal (Base Mode)"]
    end

    subgraph wrap["Serialized Wrap Array"]
        W1["wrap[0]<br/>kid: 7M2Q..."]
        W2["wrap[1]<br/>kid: 9N4R..."]
    end

    MK["Master Key (MK)<br/>32 bytes (CSPRNG)"]

    subgraph payload["Payload Processing"]
        PT["Plaintext File"]
        AEAD["XChaCha20-Poly1305 AEAD"]
        CT["Ciphertext + Tag"]
    end

    PK1 --> HPKE1
    MK --> HPKE1
    HPKE1 --> W1
    PK2 --> HPKE2
    MK --> HPKE2
    HPKE2 --> W2
    MK -->|"HKDF-SHA256 file key"| AEAD
    PT --> AEAD
    AEAD --> CT

    style MK fill:#FFE4B5
    style CT fill:#FFB6C1
```

1. Master Key Generation: Generate a fresh 32-byte Master Key (MK) using cryptographically secure randomness (CSPRNG).
2. Recipient Encapsulation: For each recipient in `members/active/`, execute HPKE Base mode seal, using the suite that matches the recipient's KEM key (`hpke-25722-1-3` or `hpke-32-1-3`), to produce an encapsulated key (`enc`) and ciphertext (`ct`) for the MK.
3. Payload AEAD Encryption: Derive the dedicated payload encryption key from the MK via HKDF-SHA256. Canonicalize `payload.protected` with RFC 8785 JCS, apply it as AEAD AAD, and encrypt the plaintext file using XChaCha20-Poly1305 with a fresh 24-byte nonce.
4. Document Signing: Compute `signature.mac` (the key-possession proof) using the derived MAC key. Canonicalize the complete `protected` object with JCS, construct the length-framed signature input, and generate the signature with the scheme that matches the signer's key (§2.4).

Key wrapping distributes the MK, payload AAD binds the file context, and the signature authenticates the resulting container.

<a id="63-master-key-generation"></a>

### 4.3 Master Key Generation

- The Master Key (MK) consists of 32 bytes of cryptographically secure random entropy generated independently for each artifact.
- In `file-enc`, the MK serves as the root key for the artifact. Both the payload encryption key and the key-possession MAC key are derived from it using HKDF-SHA256 with distinct domain separation strings.
- Implementations must zeroize the MK buffer in memory immediately after completing encryption operations (§9.3).

<a id="64-hpke-key-encapsulation-sealopen"></a>

### 4.4 HPKE Key Encapsulation (Seal/Open)

- Ciphersuite: Chosen per recipient from the kind of the recipient's KEM key: `hpke-25722-1-3` (MLKEM768-X25519 + HKDF-SHA256 + ChaCha20-Poly1305) or `hpke-32-1-3` (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305). `wrap_item.alg` must match the recipient's key kind, and decryption fails without opening the wrap when it does not match the holder's private key (§2.2.5).
- Wrap Context: The encapsulation context binds the recipient's `kid`, the protocol tag `p = "kapsaro:hpke-info:file:wrap@1"`, and the file UUID `sid`.
- Unified Context Construction: Both HPKE `info` and `AAD` consume the exact same JCS-canonicalized context byte sequence (§B.3). This guarantees that any mismatch between the key-schedule path and AEAD path results in an immediate, fail-closed HPKE open failure.
- Key Resolution: Encapsulation and decapsulation strictly identify recipients by canonical `kid`.

<a id="65-payload-encryption"></a>

### 4.5 Payload Encryption

- The payload header embeds `format = "kapsaro:format:file-enc:payload@1"`, the file UUID `sid` (matching `protected.sid`), and `alg.aead = "xchacha20-poly1305"`.
- `jcs(payload.protected)` serves as the AEAD Authenticated Additional Data (AAD), paired with a random 24-byte nonce.
- Embedding `sid` directly in the payload header cryptographically ties the ciphertext to its specific file context, preventing cross-file payload swapping even if outer signatures were somehow bypassed.

<a id="66-decryption-workflow"></a>

### 4.6 Decryption Workflow

1. Structural & Schema Validation: Parse the JSON container and validate conformance to the `kapsaro_file_enc_schema.json` schema.
2. Signer Document Validation: Validate embedded `signer_pub` (Layer A in §3.4: schema, strict self-signature, SSH attestation).
3. Document Signature Verification: Verify the digital signature (Ed25519, or both components of a composite signature) over the length-framed signature header, `jcs(protected)`, and `signature.mac` (Layer C in §3.4). For `file-enc`, also verify `protected.sid == payload.protected.sid` immediately after the signature check.
4. Trust Policy Evaluation: Evaluate whether the signer is authorized under current workspace governance (§6).
5. Reference Consistency Checks: Verify format tags and AEAD algorithm identifiers.
6. Recipient Key Resolution & HPKE Open: Locate the wrap entry matching the operator's local `kid` and perform HPKE open using the canonicalized context bytes (`kid`, `p`, `sid`) to recover the Master Key (MK).
7. Key-Possession Proof Verification: Derive the artifact MAC key from the recovered MK, recompute `signature.mac`, and verify that the body, signer `kid`, and content key match.
8. Payload AEAD Decryption: Derive the payload encryption key from the MK, supply `jcs(payload.protected)` as AAD, and decrypt the ciphertext using XChaCha20-Poly1305.
9. Fail-Closed Rejection: Abort immediately with an error if any cryptographic check, consistency validation, or policy evaluation fails.

Kapsaro enforces the strict invariant that plaintext decryption is never initiated before signature verification, trust policy gates, reference consistency checks, and key-possession proof validations have all succeeded (§1.5).

---


<a id="7-kv-enc-protocol"></a>

## 5. kv-enc Protocol

The `kv-enc` protocol encrypts each value in an `.env`-style configuration separately. HPKE distributes one Master Key (MK), and HKDF derives each entry's Content Encryption Key (CEK) from that MK. Reading or changing one entry therefore requires no decryption or re-encryption of the other values.

<a id="71-data-structure-overview"></a>

### 5.1 Data Structure Overview

`kv-enc` is structured as a line-oriented, signed text document composed of version markers, token headers, and per-entry ciphertext lines.

| Line Classification | Serialized Content | Cryptographic Role |
|---------------------|--------------------|--------------------|
| `:KAPSARO_KV 1` | Protocol format and version declaration | Bound into the signed body to prevent protocol downgrade attacks |
| `:HEAD <token>` | Base64url JSON token: file UUID `sid`, AEAD algorithm, timestamps | Cryptographically binds wraps and all subsequent entries to a single file context |
| `:WRAP <token>` | Base64url JSON token: HPKE wrap array and removal history | Distributes the Master Key (MK) to authorized recipients |
| `<KEY> <token>` | Environment variable name plus base64url JSON token (`nonce`, `ct`) | Per-entry ciphertext encrypted under a dedicated entry CEK |
| `:SIG <token>` | Terminal signature token containing `signature_v4` structure | Binds the entire canonical text body and key-possession proof under the artifact signature (Ed25519 or composite) |

Each token payload consists of a JCS-canonicalized JSON object encoded in unpadded base64url. A `:HEAD`, `:WRAP`, entry, or `:SIG` token whose decoded JSON is not byte-identical to its JCS canonical form is rejected as a schema error. This requirement is separate from line handling: CRLF is read as LF, blank lines are allowed, and a trailing newline is optional (§3.3).

```text
:KAPSARO_KV 1
:HEAD <token>
:WRAP <token>
<KEY> <token>
<KEY> <token>
...
:SIG <token>
```

- `:HEAD` encapsulates file UUID `sid`, VALUE AEAD ciphersuite, and creation/modification timestamps.
- `:WRAP` encapsulates the array of per-recipient HPKE wrap items and historical removal metadata.
- `<KEY> <token>` lines pair the plaintext variable name (line prefix) with its corresponding ciphertext payload (`nonce` and `ct`).
- `:SIG` seals the LF-terminated concatenation of all preceding lines (`canonical_bytes`).

<a id="72-rationale-for-the-two-tier-key-architecture"></a>

### 5.2 Rationale for the Two-Tier Key Architecture

In `kv-enc`, one Master Key (MK) is generated per file. An artifact Pseudorandom Key (PRK) is extracted once from the MK and `sid`. Each individual entry Content Encryption Key (CEK) is subsequently expanded from that PRK using `sid`, entry key name `k`, and a dedicated entry nonce.

<a id="core-architectural-benefits"></a>

#### 5.2.1 Core Architectural Benefits
- Selective Single-Entry Mutation (`set`): Modifying or appending a single secret updates only that specific entry's ciphertext and the document signature, eliminating the need to decrypt and re-encrypt the remaining entries.
- Targeted Entry Decryption (`get`): Operators or processes reading a single configuration value derive only the CEK for that variable, minimizing plaintext exposure in memory.
- History Isolation on Recipient Addition: Adding a new member regenerates the MK and re-encrypts every entry, and only the new MK is wrapped for the new member. The new member cannot decrypt past versions encrypted under the earlier MK (§5.8.1).
- Strict Isolation on Recipient Removal: Offboarding a recipient regenerates the Master Key (MK) and re-encrypts every entry under fresh CEKs, preventing former members from deriving keys for future entries (§5.7).

<a id="721-encryption-and-decryption-workflow-overview"></a>

#### 5.2.2 Encryption and Decryption Workflow Overview

```mermaid
graph TB
    subgraph recipients["Recipient Public Keys"]
        PK1["PublicKey 1<br/>kid: 7M2Q..."]
        PK2["PublicKey 2<br/>kid: 9N4R..."]
    end

    subgraph hpke["HPKE Encapsulation"]
        HPKE1["HPKE seal (Base Mode)"]
        HPKE2["HPKE seal (Base Mode)"]
    end

    subgraph wrap["Serialized :WRAP Line"]
        W1["wrap[0]<br/>kid: 7M2Q..."]
        W2["wrap[1]<br/>kid: 9N4R..."]
    end

    MK["Master Key (MK)<br/>32 bytes (CSPRNG)"]

    subgraph cek["Per-Entry CEK Derivation"]
        CEK1["CEK 1<br/>HKDF(PRK, sid, DATABASE_URL, nonce1)"]
        CEK2["CEK 2<br/>HKDF(PRK, sid, API_KEY, nonce2)"]
    end

    subgraph p_entries["Plaintext Environment Values"]
        PE1["Plaintext: DATABASE_URL"]
        PE2["Plaintext: API_KEY"]
    end

    subgraph aead["XChaCha20-Poly1305 AEAD"]
        AEAD1["Entry AEAD 1"]
        AEAD2["Entry AEAD 2"]
    end

    subgraph entries["Serialized KEY Lines"]
        E1["DATABASE_URL <token1>"]
        E2["API_KEY <token2>"]
    end

    PK1 --> HPKE1
    MK --> HPKE1
    HPKE1 --> W1
    PK2 --> HPKE2
    MK --> HPKE2
    HPKE2 --> W2
    MK -->|"Extract PRK & Expand"| CEK1
    MK -->|"Extract PRK & Expand"| CEK2
    CEK1 --> AEAD1
    PE1 --> AEAD1
    AEAD1 --> E1
    CEK2 --> AEAD2
    PE2 --> AEAD2
    AEAD2 --> E2

    style MK fill:#FFE4B5
    style CEK1 fill:#90EE90
    style CEK2 fill:#90EE90
```

- Encryption: Generate the Master Key (MK) and compute HPKE wraps for each active recipient. Extract the artifact PRK once. For each entry, generate a fresh 24-byte nonce, derive a distinct CEK using HKDF-SHA256, encrypt the plaintext value with XChaCha20-Poly1305 (using entry AAD), and construct the document body. Finally, compute the key-possession proof and sign the entire canonical text body.
- Decryption: Verify the document signature, evaluate workspace trust policies (§6), and check references. Use HPKE open to recover the MK, extract the PRK, derive the MAC key, and verify the key-possession proof. Then derive CEKs for the requested entries and decrypt their values using entry AAD.

<a id="73-content-encryption-key-cek-derivation"></a>

### 5.3 Content Encryption Key (CEK) Derivation

- Extraction Step: The artifact PRK is extracted once per document using HKDF-Extract:
  ```math
  \text{PRK} = \text{HKDF-Extract}(\text{salt} = \text{kv\_salt}, \text{IKM} = \text{MK})
  ```
- Expansion Step: Each entry CEK is derived using HKDF-Expand:
  ```math
  \text{CEK} = \text{HKDF-Expand}(\text{PRK}, \text{info} = \text{kv\_cek\_info}, \text{len} = 32)
  ```

The inputs are JCS-canonicalized JSON object bytes:

```text
kv_salt = JCS({"p": "kapsaro:hkdf-salt:kv@1", "sid": sid})
kv_cek_info = JCS({"p": "kapsaro:hkdf-info:kv:cek@1", "sid": sid, "k": k, "nonce": nonce})
```

Here, `nonce` is the unpadded base64url string from the entry token. Generate its 24 random bytes before deriving the CEK. Binding `sid`, `k`, and `nonce` separates entry contexts under the HKDF assumptions and makes copied tokens fail AEAD verification in a different context.

<a id="74-entry-authenticated-additional-data-aad"></a>

### 5.4 Entry Authenticated Additional Data (AAD)

- Entry AAD is `JCS({"p": "kapsaro:aad:kv:entry-payload@1", "sid": sid, "k": k})`: the canonical UTF-8 bytes of this JSON object. The nonce is supplied to CEK derivation and AEAD initialization, rather than included in AAD.
- Binding the entry key name `k` into AAD prevents intra-file entry swapping attacks.
- Binding `sid` aligns the AEAD authentication context with the HKDF key derivation context.
- The recipient list is intentionally excluded from entry AAD to permit rewrapping without forcing payload re-encryption (§B.5).

<a id="75-hpke-key-encapsulation-for-kv-enc-sealopen"></a>

### 5.5 HPKE Key Encapsulation for kv-enc (Seal/Open)

- Each wrap in `:WRAP` uses the suite that matches its recipient's KEM key (§2.2.5, §4.4).
- Wraps in `:WRAP` bind recipient `kid`, file UUID `sid`, and protocol tag `p = "kapsaro:hpke-info:kv:wrap@1"`.
- Consistent with `file-enc`, HPKE `info` and `AAD` consume the exact same JCS-canonicalized context byte sequence (§B.3).

<a id="76-selective-entry-decryption-get--set"></a>

### 5.6 Selective Entry Decryption (get / set)

The core operational advantage of `kv-enc` is granular entry access:
- Targeted Retrieval (`get`): Verifies the document signature, executes HPKE open to recover the MK, validates the key-possession proof, derives the CEK solely for the requested variable, and decrypts that single entry.
- Selective Mutation (`set`): Executes the standard verification pipeline, generates a fresh nonce and CEK solely for the modified or added entry, recomputes that entry's ciphertext, updates timestamps, and regenerates the document signature over the updated body.

<a id="77-recipient-removal-semantics"></a>

### 5.7 Recipient Removal Semantics

When a recipient is offboarded from `members/active/`, `kv-enc` strictly regenerates the Master Key (MK) and re-encrypts every entry under fresh CEKs derived from the new MK. This prevents former members from using retained Master Keys to derive CEKs for entries added in future commits.

Simultaneously, `removed_recipients` metadata is updated, and affected entries are tagged in `disclosed` history. This provides operators with an auditable trail of secrets that were historically decryptable by offboarded members, allowing external credential rotation in third-party services.

<a id="78-comparative-key-rotation-behavior-across-formats"></a>

### 5.8 Comparative Key Rotation Behavior Across Formats

The `rewrap` command aligns artifact wraps with current workspace membership. The cryptographic impact varies depending on whether a recipient is added, a recipient is removed, or a key is replaced (the same handle with a new `kid`):

| Operational Action | Artifact Format | Content Master Key (MK) | Wrap Array (`wrap[]`) | Payload / Entries |
|--------------------|-----------------|-------------------------|-----------------------|-------------------|
| Add Recipient | `file-enc` | Maintained (reused) | Appended | Maintained (no re-encryption) |
| Add Recipient | `kv-enc` | Regenerated | Rebuilt | All Entries Re-encrypted |
| Replace Key | `file-enc` | Maintained (reused) | Wraps of the affected recipients rewritten | Maintained (no re-encryption) |
| Replace Key | `kv-enc` | Regenerated | Rebuilt | All Entries Re-encrypted |
| Remove Recipient | `file-enc` | Regenerated | Rebuilt | Full Payload Re-encrypted |
| Remove Recipient | `kv-enc` | Regenerated | Rebuilt | All Entries Re-encrypted |
| `--rotate-key` Flag | `file-enc` | Regenerated | Rebuilt | Full Payload Re-encrypted |
| `--rotate-key` Flag | `kv-enc` | Regenerated | Rebuilt | All Entries Re-encrypted |

<a id="cryptographic-rationale"></a>

#### 5.8.1 Cryptographic Rationale
- Recipient Addition (kv-enc): The MK is regenerated and every entry is re-encrypted. If the MK were kept when adding a recipient, a new member who can fetch the Git history could decrypt past values encrypted under the same MK, and entries deleted before they joined. Once the earlier MK has been handed out, this boundary cannot be recovered. With regeneration, the new member receives only the new MK and cannot decrypt versions from before joining. `removed_recipients` and the per-entry `disclosed` flags do not change. Only `rewrap` adds or removes recipients; writing values (`set`, `unset`, `import`) never changes them, and leaves the `:WRAP` line of an existing artifact as it is.
- Recipient Addition (file-enc): The MK is kept and a wrap is added. The plaintext of a file-enc artifact cannot change after creation, and changing the content produces a different artifact with a new `sid` and MK. Past versions of the same artifact hold the same plaintext, so regenerating the MK on addition would not change what the new member can read.
- Limits of recipient addition: A new member can read every entry as of joining. For an artifact to which a recipient was added with the MK kept, before kv-enc began regenerating the MK on addition, that earlier MK has already been handed out, and running `--rotate-key` later does not restore the boundary for past versions.
- Key Replacement (kv-enc): Whether the old key was lost with a device or retired by periodic renewal at expiry, a key under the same handle that changes to a different `kid` regenerates the MK and re-encrypts every entry. The old private key and the old MK in Git history cannot decrypt entries added after the replacement. The MK is regenerated whenever the recipient `kid` set changes; a kv-enc artifact is small text, so this cost is acceptable. When a recipient is added and another removed in the same `rewrap`, the MK is regenerated once.
- Key Replacement (file-enc): The MK is kept and only the affected recipient's wrap is rewritten. The plaintext of a file-enc artifact never changes after creation and `encrypt` always creates a new MK, so regenerating it would protect no additional content. If the old key may have leaked, revoke and reissue the values themselves at their issuing services (§8.8.2).
- Recipient Removal: Regenerating the Master Key (MK) is mandatory. In `kv-enc`, because the MK is a long-lived root key from which per-entry CEKs are derived, failing to regenerate the MK would allow a removed member who retained the MK to derive CEKs for new entries added after their departure.
- `--rotate-key` Flag: Forces Master Key regeneration and complete re-encryption regardless of membership changes, serving as a decisive damage-containment measure following suspected credential exposure (§8.8.2).

---


<a id="10-trust-policy-and-approval-model"></a>

## 6. Membership Authorization and Approval

The signer document, active member list, and local approval records serve different purposes (§1.6.4). This chapter explains how they determine acceptance on reads and writes, including the available recovery exceptions.

<a id="101-design-rationale-for-role-separation"></a>

### 6.1 Design Rationale for Role Separation

- Signer document (`signer_pub`): Supplies the verification key embedded in the artifact. A valid signature identifies the key that signed the bytes; human identity and permission to use the artifact require separate checks.
- Active Membership (`members/active`): Acts as the authoritative source of truth for determining who is currently recognized as an authorized workspace member and intended recipient. It is maintained strictly through standard repository governance (Git PR reviews, branch protections), not through cryptographic assertions.
- Local Trust Store (`known_keys` and `recipient_sets`): Acts as a per-user, client-side approval cache. `known_keys` logs public keys explicitly vetted by the user, while `recipient_sets` logs approved recipient distributions for write operations. Neither cache serves as an authority for workspace membership.

<a id="102-read-path-trust-decision"></a>

### 6.2 Read-Path Trust Decision

Read paths determine whether an encrypted artifact—originating from an untrusted Git repository—may be safely decrypted into plaintext. Kapsaro enforces a strict processing order: plaintext decryption is blocked until structural validation, `signer_pub` validation, signature verification (including `signature.mac`), trust policy evaluation, format-specific reference consistency checks, and post-HPKE key-possession verification have all succeeded.

A read accepts a signer present in `members/active/`, a verified historical self key, or an explicitly permitted non-member signer (§6.5). Under ordinary approval checking, `known_keys` must cover the signer and the artifact's recipients that resolve to current active members, with the self-key exception described below. Active workspace keys outside the artifact's recipient set are not additional read recipients. If the signer key or the private key used to recover the MK has expired, `decrypt`, `get`, `run`, and `list` fail by default; explicit expired-key recovery permits the historical read with a warning.

Read operations do not evaluate `recipient_sets` to re-approve historical recipient lists. Archived artifacts may legitimately contain historical recipients who have since been removed from `members/active/`. These instances are surfaced to the user as informative warnings, ensuring historical data remains accessible while clearly flagging divergence from the current workspace membership.

Concurrently, recipient handles recorded in the artifact envelope must strictly match active member records. This check prevents impersonation attacks that spoof member handles or labels. Finally, possession of the content key is validated by deriving the artifact MAC key from the unwrapped MK and confirming `signature.mac`.

<a id="103-write-path-trust-decision"></a>

### 6.3 Write-Path Trust Decision

Write commands (`encrypt`, `set`, `unset`, `import`, and `rewrap`) produce artifacts whose recipients match the current `members/active/` set. Existing artifacts must be synchronized as described below.

This architecture prevents stale recipients or deprecated sharing state from silently persisting into new artifacts. Prior to writing, Kapsaro verifies key-owner approval for every recipient against `known_keys` and validates the aggregate output recipient list against `recipient_sets`. If an unapproved key or recipient distribution is encountered, execution prompts for explicit user approval before persisting changes to disk.

When a write operation ingests an existing artifact as input, it first applies standard read-path trust verification. If an ordinary write command encounters historical recipients no longer present in `members/active/`, it refuses to carry them forward into the new artifact. It also refuses to write when a member of `members/active/` is not among the recipients of the existing artifact; this check runs before decryption and writing, and a refusal changes neither the file nor the local trust store. Instead, the user must first synchronize the artifact using `rewrap`. `rewrap` serves as the designated remediation command: it ingests historical artifacts and emits a fresh artifact normalized to the current `members/active/` membership.

<a id="104-local-trust-store-and-approval-cache"></a>

### 6.4 Local Trust Store and Approval Cache

The local trust store functions strictly as a client-side cache of user approvals; it is never the authoritative registry of workspace membership or sharing policy, and cannot substitute for `members/active/`.

`known_keys` records that a user has reviewed and accepted a member's public key. `recipient_sets` records that a user has approved a specific recipient group for write operations. These caches streamline routine workflows under a Trust-On-First-Use (TOFU) model without granting automatic ongoing authorization.

`recipient_sets` operates in tandem with Git pull-request review to provide client-side verification of artifact distribution groups.

The local trust store is an intentional exception to the mandatory `signer_pub` envelope pattern. Because it represents a user-local approval record rather than a shared repository artifact, its signature is validated directly against the user's own PublicKey stored in the local keystore.

Cryptographic signatures and structural validation on the trust store protect against accidental corruption or unauthorized local modification, though they cannot fully defend against an attacker with full write access to the host's local storage. Because silently recreating or discarding an invalid trust store could erase prior security approvals to an attacker's advantage, recovering from a corrupted trust store requires explicit user intervention.

When vetting new workspace members or previously unseen keys, users review the key-statement metadata (including the `kid`), the SSH key fingerprint, and any associated GitHub profile data. Online verification provides corroborating identity evidence rather than an authoritative trust anchor. If a candidate PublicKey is expired, `member verify --approve` rejects it immediately without persisting it to `known_keys`. Expired-key recovery flags cannot override this rejection.

<a id="105-limited-exceptions"></a>

### 6.5 Limited Exceptions

Each exception has its own conditions: explicit recovery settings, interactive confirmation, or verified local self-key evidence. Exceptions apply to the specified operation and do not themselves restore removed membership or silently change the approval cache.

- Non-Member Acceptance: Restricted strictly to `decrypt`, `get`, `list`, and `rewrap`. The interactive confirmation prompt is triggered only when explicitly requested via `--allow-non-member`, `KAPSARO_ALLOW_NON_MEMBER=yes`, or `allow_non_member="yes"`. `inspect` is an observational command that renders metadata and signature status without applying trust policy acceptance decisions, so this exception does not apply to it. It is likewise prohibited on normal write or execution paths where new secrets are created or secrets are consumed operationally.
- Rewrap Remediation: When applied to `rewrap`, this exception ingests an artifact signed by an inactive member and re-signs it under the current user's key, updating the recipient list to active members. The user is presented with the original signer details and proposed recipient list prior to confirmation.
- Historical self-key exception: A signer recognized as the local user's historical key may be accepted even when that key is absent from `members/active/`. The verified local keystore supplies this evidence for keystore-based operation. In environment-key mode, self-key recognition is limited to the current execution key and does not open the local keystore. A signer recognized this way is trusted without the `known_keys` approval check, both when that key is absent from `members/active/` and when it is listed there under the same handle. If `members/active/` lists the key under a different handle, the signer is rejected even when it is a self key. Authorization and approval requirements for other members or recipients still apply.
- Relaxed Key Checking (`KAPSARO_STRICT_KEY_CHECKING=no`): Relaxes only the local `known_keys` approval check on explicitly requested read operations. Signature verification, active membership checks against `members/active/`, recipient-handle validation, and key-possession proofs remain strictly enforced. This setting never mutates `known_keys` or `recipient_sets`. When it is set to `no`, `encrypt`, `set`, `unset`, `import`, and `rewrap` stop with an error before writing any encrypted file. In CI or automated environments, the runner itself must be trusted.
- Expired-Key Recovery: A scoped exception enabling users to decrypt historical archives, inspect key identifiers, or perform operational signature verification on older artifacts. Activated exclusively via `--allow-expired-key`, `KAPSARO_ALLOW_EXPIRED_KEY=yes`, or `allow_expired_key="yes"`. Applies only to `decrypt`, `get`, `run`, `list`, `set`, `unset`, `import`, `rewrap`, and `member remove`. It cannot be used to encrypt new data, sign new artifacts, or approve expired PublicKeys via `member verify --approve`.

<a id="106-freshness-and-repository-governance"></a>

### 6.6 Freshness and Repository Governance

Trust policy verifies whether an inbound encrypted artifact is cryptographically and operationally acceptable within the current workspace. It does not provide replay prevention or guarantee that an older artifact from Git history has not been restored to HEAD.

An artifact signed in the past that remains internally consistent with its historical recipients and context bindings remains cryptographically valid today. Kapsaro recognizes such files as mathematically sound historical artifacts. Determining whether the repository state should accept an older version as the current state is the responsibility of repository governance: branch protections, code review requirements, and commit signing.


<a id="9-privatekey-protection"></a>

## 7. Private Keys and Runtime Security

<a id="91-overview"></a>

### 7.1 Overview

Kapsaro's PrivateKey (comprising a KEM private key, either an X-Wing seed or an X25519 key, and a signing private key, either the two seeds of a composite signature or an Ed25519 key) is stored in the user's local keystore (`~/.config/kapsaro/keys/`) as an independent file, `private.json`, with one file maintained per key generation. HPKE unwrap (`open`) and signing operations consume the decrypted private key material extracted dynamically from that file.

PrivateKey protection is structured into two distinct defensive layers:

- Layer 1 (Filesystem Isolation): The local keystore resides within the local host trust boundary. Operating system filesystem access controls and directory ownership confine access to `private.json` to processes executing under the user's authority. In routine operation, this is the primary line of defense.
- Layer 2 (At-Rest Encryption): The contents of `private.json` (the payload holding secret key material) are encrypted under a symmetric key. This symmetric key is an ephemeral, per-operation value re-derived each time the PrivateKey is loaded. This layer provides confidentiality even if the `private.json` file leaks outside the host trust boundary, as long as the attacker does not obtain the SSH signature or password needed to derive the symmetric key.

Two distinct modes re-derive this Layer-2 symmetric key. Both modes share the underlying PrivateKey format and directory layout (§7.1.2), as well as the ciphertext structure. However, SSH-based and password-based modes employ separate derivation pipelines and distinct HKDF info strings, ensuring that keys derived under one scheme cannot be cross-reused in the other:

- SSH-Based Protection (§7.2): Derives the symmetric key from an SSHSIG signature produced by the user's existing SSH Ed25519 key. Optimized for interactive developer environments, eliminating the need to manage a Kapsaro-specific master password.
- Password-Based Protection (§7.3): Derives the symmetric key from a user-supplied passphrase using Argon2id and HKDF. Tailored for CI/CD environments where interactive SSH keys and `ssh-agent` are unavailable.

Common trust assumptions governing both mechanisms are detailed in §7.4.

<a id="911-relationship-between-the-ssh-key-and-the-kapsaro-key-pair"></a>

#### 7.1.1 Relationship Between the SSH Key and the Kapsaro Key Pair

The user manages the SSH key outside Kapsaro. Kapsaro generates its own key pair, identified by `kid`. The SSH key attests the public key and protects the local private key, potentially across several generations. Once unlocked, the Kapsaro key pair performs artifact signing and HPKE operations (§2.10.1).

<a id="912-local-keystore-layout"></a>

#### 7.1.2 Local Keystore Layout

Each `kid` directory in the local keystore (a key-statement directory) maintains two complementary files:

- `public.json`: A standard PublicKey document distributable to the workspace.
- `private.json`: An encrypted Kapsaro private key document.

When resolving keys from the local keystore via `private.json`, the implementation simultaneously loads and verifies the sibling `public.json` in the same directory, confirming that `private.protected.subject_handle == public.protected.subject_handle` and `private.protected.kid == public.protected.kid`. This invariant detects swapped public/private pairs or inconsistent local state early. When loading keys in non-interactive environments via the `KAPSARO_PRIVATE_KEY` environment variable, this sibling file check is intentionally bypassed.

`private.json` is organized into two primary sections:

- `protected`: Authenticated header fields including `subject_handle`, `kid`, `alg.fpr` (SSH protection only), `alg.ikm_salt`, `alg.hkdf_salt`, `created_at`, and `expires_at`. These define decryption parameters and the cryptographic tamper-detection scope.
- `encrypted`: The ciphertext container holding the actual serialized Kapsaro private key material.

For an X-Wing KEM key, the encrypted section holds the 32-byte seed (`priv`) and the public key (`pub`), not the expanded decapsulation key (§2.2.5).

Here, `alg.fpr` serves strictly as an identifier for the SSH public key corresponding to the private key used for protection; it is never the SSH private key itself.

<a id="92-ssh-based-protection"></a>

### 7.2 SSH-Based Protection

SSH-based protection re-derives the symmetric encryption key (`enc_key`) that encrypts `private.json` from a deterministic SSH signature each time the PrivateKey is loaded into memory. This transparently protects the PrivateKey at rest without requiring a dedicated Kapsaro password.

The encryption key (`enc_key`) is an HKDF-derived symmetric key generated from raw SSH signature bytes, completely distinct from the SSH private key itself. `enc_key` is treated as a transient, ephemeral value re-derived on each invocation. Successfully deriving `enc_key` requires both a signature by the SSH key and the intact `protected` header of the target `private.json`.

<a id="921-key-derivation-pipeline"></a>

#### 7.2.1 Key Derivation Pipeline

The key protection pipeline comprises three sequential stages:

| Stage | Input | Output | Cryptographic Role |
| --- | --- | --- | --- |
| SSHSIG signing | Signing message (`kapsaro:sshsig:private-key:protection@1` and `ikm_salt`), namespace `kapsaro-key-protection`, hash algorithm `sha256` | Raw Ed25519 signature bytes | Confines acquisition of signature bytes (consumed as IKM) to callers possessing SSH signing capability |
| HKDF-SHA256 | Raw signature bytes, salt = `hkdf_salt`, info = `kapsaro:hkdf-info:private-key:sshsig@1:{kid}` | `enc_key` | Expands signature bytes into an `enc_key` cryptographically bound to that specific `kid`, preventing cross-generation reuse |
| XChaCha20-Poly1305 | `enc_key`, AAD = `jcs(protected)` | `encrypted.ct` | Encrypts the private key material while ensuring any modification to the `protected` header causes decryption failure |

The following diagram visualizes this derivation path:

```mermaid
graph LR
    Msg["Sign message<br/>(prefix + ikm_salt)"] -->|"SSHSIG signature<br/>(namespace: kapsaro-key-protection)"| SSHSign["SSH Ed25519 signature"]
    SSHKey["SSH private key<br/>(identified by alg.fpr)"] --> SSHSign
    SSHSign -->|"raw signature<br/>64 bytes"| IKM["IKM"]
    IKM --> HKDF["HKDF-SHA256"]
    Salt["alg.hkdf_salt<br/>(32 bytes)"] --> HKDF
    HKDF -->|32 bytes| EncKey["enc_key"]
    EncKey --> AEAD["XChaCha20-Poly1305"]
    Plaintext["Secret key material<br/>(keys JSON)"] --> AEAD
    AAD["AAD = jcs(protected)"] --> AEAD
    AEAD --> CT["encrypted.ct"]
```

The resulting `enc_key` is the symmetric key utilized to encrypt and decrypt `encrypted.ct` within `private.json`. Upon successful AEAD decryption, the inner Kapsaro private key material is recovered.

Signatures adhere strictly to OpenSSH `PROTOCOL.sshsig`. The `kapsaro-key-protection` namespace is deliberately partitioned from the attestation namespace (`kapsaro-attestation`), precluding cross-protocol signature substitution. The `kid` is excluded from the SSH sign message itself but incorporated into the HKDF info string, ensuring that the same SSH key produces distinct `enc_key` instances across different key generations.

The AAD is computed as `jcs(protected)`, binding all header metadata directly to the AEAD decryption step. `enc_key` is never persisted to disk; it is re-derived on demand during both encryption and decryption.

<a id="922-determinism-check"></a>

#### 7.2.2 Determinism Check

Ed25519 (RFC 8032 PureEdDSA) is specified as a deterministic signature scheme. During key encryption, Kapsaro requests two successive signatures over identical input data and verifies that the resulting signature bytes match exactly. It then verifies the resulting signature with the target SSH public key: it rebuilds the SSHSIG signed data and runs strict Ed25519 verification (`verify_strict`). If the signatures diverge or the verification fails, key creation immediately aborts. This verification keeps a value that is deterministic but not a signature from becoming key material. Decryption does not perform this verification: a wrong signature derives a different key, and the AEAD decryption fails and reveals it.

Because raw signature bytes serve as the IKM, signature determinism is mandatory: non-deterministic signatures would produce divergent `enc_key` values, permanently breaking subsequent decryption. This check also proactively rejects non-deterministic signing devices, such as FIDO2 Ed25519-SK hardware tokens.

<a id="923-confidentiality-of-the-signature-value-used-as-ikm"></a>

#### 7.2.3 Confidentiality of the Signature Value Used as IKM

In this pipeline, the raw Ed25519 signature bytes are not an ordinary verifiable signature meant for public exposure. Because the signature bytes directly unlock the PrivateKey, they constitute sensitive key material and must be handled with the same confidentiality protections as private keys.

Memory-sanitization and diagnostic-logging constraints governing sensitive key material are detailed in §9.3 ("Memory Handling of Secrets").

<a id="924-conditions-for-successful-decryption"></a>

#### 7.2.4 Conditions for Successful Decryption

To successfully decrypt `private.json` from the local keystore, all four conditions must be satisfied:

1. The SSH key matching `protected.alg.fpr` must be accessible and authorized.
2. The SSH key must produce deterministic signatures conforming to PureEdDSA.
3. The signing message must be faithfully reconstructed using `protected.alg.ikm_salt`.
4. `protected` must be unmodified, ensuring valid AEAD authentication over `jcs(protected)`.

Execution proceeds through three sequential phases:

1. Verify the sibling `public.json` and validate `subject_handle` and `kid` consistency.
2. Reconstruct IKM and `enc_key` from the target `protected` header (`ikm_salt`, `hkdf_salt`, `kid`) and the SSH signature.
3. Decrypt ciphertext using `jcs(protected)` as AAD, detecting any metadata tampering.

Any actor who has obtained both `private.json` and the designated SSH key's signature over its signing message can reconstruct `enc_key` and decrypt the PrivateKey. The operational assumptions underpinning this mechanism are examined in §7.4.

<a id="93-password-based-protection"></a>

### 7.3 Password-Based Protection

As an alternative to SSH-based protection, Kapsaro provides password-based private key protection utilizing `argon2id-m64t3p4-hkdf-sha256`. This mechanism is specifically engineered for headless automation and CI/CD pipelines where SSH keys and `ssh-agent` sockets are unavailable.

<a id="931-use-case"></a>

#### 7.3.1 Use Case

Modern CI/CD platforms offer masked secrets management systems that inject environment variables at runtime. This mode allows a Kapsaro private key to be exported into a portable, password-encrypted JSON document suitable for storage in CI secret vaults, enabling secure automated operations without SSH dependencies.

<a id="932-key-derivation-pipeline"></a>

#### 7.3.2 Key Derivation Pipeline

The user passphrase and `ikm_salt` are processed by Argon2id to derive a 32-byte IKM. That IKM and `hkdf_salt` are subsequently passed to HKDF-SHA256 to compute `enc_key`. The HKDF info parameter is set to `kapsaro:hkdf-info:private-key:password@1:{kid}`, providing explicit domain separation from the SSH-based pipeline (`kapsaro:hkdf-info:private-key:sshsig@1:{kid}`).

`ikm_salt` is exclusively consumed by Argon2id, while `hkdf_salt` is dedicated to HKDF, enforcing clean cryptographic separation between the password-hashing and key-expansion stages.

<a id="933-argon2id-parameters-and-password-requirements"></a>

#### 7.3.3 Argon2id Parameters and Password Requirements

- Fixed Parameters at Export: Memory `m = 65536` (64 MiB), iterations `t = 3`, parallelism `p = 4`—adhering to the second recommended profile in RFC 9106, Section 4.
- Fixed Implementation: Parameters are strictly enforced by the implementation and intentionally omitted from the serialized document to prevent algorithmic downgrades.
- Default Password Policy: Requires a minimum length of 20 UTF-8 encoded bytes. To ensure resilience against offline brute-force attacks, users are responsible for supplying passphrases with sufficient cryptographic entropy.
- Compatibility Override: Passwords between 8 and 19 bytes are permitted only when explicitly opted into via `--allow-weak-password`. In this mode, the CLI emits a non-fatal warning to stderr to highlight degraded operational security.

<a id="934-ci-boundary-and-environment-variable-based-key-loading"></a>

#### 7.3.4 CI Boundary and Environment Variable-Based Key Loading

The CLI restricts environment-variable key loading to its supported read operations. This is a command restriction: the exported private key still contains signing material and is not cryptographically read-only. The runtime validates the exported PrivateKey without resolving the caller's PublicKey from `members/active/`. Use a dedicated automation member and treat leakage as compromise of that member's complete key pair.

This operational mode is safe only within trusted CI environments that satisfy all of the following criteria:

- The workflow or pipeline definition is maintainer-controlled and cannot be altered or triggered by untrusted pull requests.
- The repository checkout consumed by Kapsaro is a protected branch, protected tag, post-merge commit, or equivalent trusted revision.
- The execution runner managing secrets is trustworthy, isolated, and never shared with untrusted workloads.

This loading mode must never be executed within attacker-controlled or public-facing pull-request workflows.

As an architectural trade-off, environment variables remain accessible within process memory and CI runner diagnostics. Consequently, password protection primarily guards against scenarios where the exported artifact leaks in isolation. If `KAPSARO_PRIVATE_KEY` and `KAPSARO_KEY_PASSWORD` are co-located in the same CI secrets store, compromising that store compromises both assets simultaneously. Meaningful defense-in-depth is achieved only when the two secrets are stored across separate, isolated trust domains.

<a id="94-trust-assumptions"></a>

### 7.4 Trust Assumptions

SSH-based PrivateKey protection re-derives `enc_key` dynamically from SSH signing operations, providing an additional layer of at-rest encryption in the event that `private.json` is exfiltrated independently.

Re-deriving `enc_key` and unlocking the PrivateKey requires two things:

1. The target `private.json`: It holds both the `protected` header used for key derivation and the ciphertext (`encrypted.ct`).
2. One SSH signature: A signature by the designated SSH key, within the `kapsaro-key-protection` namespace, over the signing message built from `ikm_salt` in the `protected` header.

The two need not be held at the same time. The signing message is constant for a given `private.json` and Ed25519 signatures are deterministic, so the signature has the same value every time. An attacker who holds a copy of `private.json` and obtains this signature once can decrypt that copy from then on without using the SSH key. The same applies when the copy is exfiltrated first and the signature is obtained later.

Replacing the SSH key or setting a passphrase restricts only later signing on the user's machine. Once the signature has been obtained, these measures do not protect an exfiltrated copy of `private.json`. The result is the same when the SSH private key itself is stolen, because the attacker can make this signature with the stolen key. If both a copy and the signature may have been obtained, treat the Kapsaro key as compromised and replace it by following §8.8.2.

Under standard operational conditions, both `private.json` and the SSH key reside on the user's primary workstation, allowing seamless legitimate access. Whether an adversary who compromises the workstation can obtain both `private.json` and the signature depends fundamentally on the operational posture of the SSH key:

- Unrestricted Agent / Unprotected Key: If `ssh-agent` remains resident without per-operation user confirmation, or if the SSH private key has no passphrase, host compromise immediately yields signing authority, and with it everything that decryption requires. In this configuration, the SSH encryption layer offers no independent defense.
- Confirmed agent / passphrase-protected key: Per-signature confirmation (e.g., `ssh-add -c`) and passphrases add a step before signing. A compromised host may still capture a passphrase, mislead the user into approving a request, or read unlocked key material, so these controls do not guarantee protection after host compromise.

SSH signing capability is sensitive because an attacker who also obtains the target `private.json` can derive its protection key. Restrict agent socket access and forwarding even when the encrypted file is currently protected.

Securing the underlying host (OS access controls, filesystem permissions, storage encryption) and maintaining strict SSH operational hygiene (passphrases, confirmation prompts) are foundational responsibilities external to Kapsaro. Provided these operational controls are upheld, the security of this scheme relies on preventing an attacker from obtaining both `private.json` and the SSH signature.

---


<a id="11-major-attack-scenarios"></a>

## 8. Attacks and Residual Risks

The scenarios below use the context-binding rules in Appendix B and the authorization and approval rules in §6.

<a id="111-repository-tampering"></a>

### 8.1 Repository Tampering

| Item | Details |
| --- | --- |
| Attack Vector | Attacker modifies encrypted files under `.kapsaro/secrets/` |
| Attacker Capability | Write access to the Git repository |
| Primary Defense | Signature verification detects tampering with `protected` (`file-enc`) or the entire document (`kv-enc`) |
| Degradation Condition | Implementation fails to verify signatures prior to decryption |
| Expected Failure Point | Decryption rejected with `E_SIGNATURE_INVALID` |

<a id="112-public-key-substitution"></a>

### 8.2 Public Key Substitution

<a id="1121-tampering-with-an-existing-publickey"></a>

#### 8.2.1 Tampering with an Existing PublicKey

| Item | Details |
| --- | --- |
| Attack Vector | Attacker alters fields within `members/active/<id>.json` |
| Attacker Capability | Write access to the Git repository |
| Primary Defense | (1) Self-signature verification; (2) SSH attestation verification |
| Degradation Condition | The victim's original SSH private key is compromised, or the attacker can request signatures from the `ssh-agent` that holds it |
| Expected Failure Point | Rejected with `E_SELF_SIG_INVALID` or `E_ATTESTATION_INVALID` |

<a id="1122-attacker-inserts-a-new-key"></a>

#### 8.2.2 Attacker Inserts a New Key

| Item | Details |
| --- | --- |
| Attack Vector | Attacker generates a rogue Kapsaro key pair and SSH key, submitting them to `members/incoming/` |
| Attacker Capability | Write access to the repository and possession of their own SSH Ed25519 key |
| Self-Signature / Attestation | The attacker produces valid self-signatures and attestations using their own keys |
| Primary Defense | (1) TOFU-based manual verification; (2) Corroborating evidence from online verification; (3) Anomaly detection for `known_keys` and `kid` collisions |
| Degradation Condition | Inadvertent approval during manual review, repository governance failure, compromised GitHub account, leaked SSH attestor private key, or unauthorized signature requests to `ssh-agent` |
| Expected Failure Point | Rejection during human review or refusal to promote due to verification anomalies |

While self-signatures prevent unauthorized modification of existing PublicKeys, they cannot prevent an attacker from generating a completely new, structurally valid PublicKey using their own keys. The primary defense against unauthorized key insertion is TOFU manual verification and rigorous repository governance. During initial onboarding or first contact with a collaborator, identity confirmation should be performed through an out-of-band communication channel outside the repository.

<a id="1123-local-trust-store-tampering"></a>

#### 8.2.3 Local Trust Store Tampering

| Item | Details |
| --- | --- |
| Attack Vector | Attacker replaces or rolls back `<KAPSARO_HOME>/trust/<owner_handle>.json` |
| Attacker Capability | Write access to the user's local trust directory |
| Primary Defense | (1) Local trust boundary enforcement; (2) Trust store signatures for corruption detection; (3) Atomic file updates and strict filesystem permissions |
| Degradation Condition | Host operating system or filesystem access controls are compromised |
| Expected Failure Point | Tampering and corruption are detected, though coherent replacement by a compromised local user cannot be prevented cryptographically |

<a id="113-payload-swapping-between-different-secrets"></a>

### 8.3 Payload Swapping (Between Different Secrets)

| Item | Details |
| --- | --- |
| Attack Vector | Attacker copies the payload from `file-enc` A into `file-enc` B |
| Attacker Capability | Write access to the Git repository |
| Primary Defense | (1) `sid` bound in payload AAD; (2) signature verification |
| Degradation Condition | Implementation fails to bind `sid` in AAD |
| Expected Failure Point | AEAD decryption failure or signature verification failure |

These defenses do not detect the replacement of a whole encrypted file with another one. For example, if the staging store overwrites the production store, verification succeeds and the staging values are read. The substituted file carries a valid signature and valid context bindings, and the signature does not cover the file name. Prevent this replacement with branch protection and pull request review.

<a id="114-entry-swapping-within-the-same-kv-enc"></a>

### 8.4 Entry Swapping (Within the Same kv-enc)

| Item | Details |
| --- | --- |
| Attack Vector | Attacker copies the ciphertext of entry A to entry B within the same `kv-enc` document |
| Attacker Capability | Write access to the Git repository |
| Primary Defense | (1) Key name `k` bound in AAD; (2) signature verification |
| Degradation Condition | Implementation fails to bind `k` in entry AAD |
| Expected Failure Point | AEAD decryption failure or signature verification failure |

<a id="115-reusing-old-wraps"></a>

### 8.5 Reusing Old Wraps

| Item | Details |
| --- | --- |
| Attack Vector | Attacker transfers a `wrap_item` from an older key generation into a newer encrypted file |
| Attacker Capability | Access to historical encrypted artifacts |
| Primary Defense | `kid` bound in HPKE info parameter |
| Degradation Condition | Implementation fails to bind `kid` in HPKE info |
| Expected Failure Point | HPKE unwrap (`open`) failure |

<a id="116-privatekey-metadata-tampering"></a>

### 8.6 PrivateKey Metadata Tampering

| Item | Details |
| --- | --- |
| Attack Vector | Attacker modifies metadata in a PrivateKey's `protected` header (e.g., `expires_at`) |
| Attacker Capability | Read and write access to the local filesystem |
| Primary Defense | AAD computed over `jcs(protected)` |
| Degradation Condition | Implementation scopes AAD over a partial subset of `protected` |
| Expected Failure Point | XChaCha20-Poly1305 decryption failure |

<a id="117-entry-copying-between-kv-enc-files"></a>

### 8.7 Entry Copying Between kv-enc Files

| Item | Details |
| --- | --- |
| Attack Vector | Attacker copies an entry ciphertext from `kv-enc` file A into `kv-enc` file B |
| Attacker Capability | Write access to the Git repository |
| Primary Defense | (1) Distinct Master Keys (MK); (2) `sid` and `k` bound in CEK info; (3) `sid` and `k` bound in entry AAD |
| Degradation Condition | Implementation omits `sid` or `k` from CEK info or entry AAD |
| Expected Failure Point | AEAD decryption failure due to mismatched CEK derivation |

These attack scenarios share a common structural defense: context bindings (`sid`, `kid`, `k`, `p`) and signatures operate as two independent, complementary layers of protection. Defeating both layers simultaneously requires either compromising the author's private signing key or introducing an implementation defect (such as dropping a binding or inverting the verification sequence). The audit checkpoints in §9 are designed to verify the integrity of these safeguards.

---


<a id="13-limitations-and-non-goals"></a>

### 8.8 Limitations and Non-Goals

<a id="131-limitation-summary"></a>

#### 8.8.1 Limitation Summary

| Domain | Limitation or Non-Goal |
| --- | --- |
| Key Compromise and Forward Secrecy | If a recipient's long-term private key is compromised, all historical wraps addressed to that recipient become decryptable |
| PrivateKey Protection | If an attacker obtains both `private.json` and the SSH key's signature that protects that file, even at different times, the protected Kapsaro key is compromised. Once the signature has been obtained, replacing the SSH key or setting a passphrase does not protect an exfiltrated `private.json` (§7.4) |
| Quantum Computers | A mixed or X25519-only artifact is not protected against harvest-now-decrypt-later attacks, and Git history can keep earlier X25519 wraps of the same MK. Signatures resist forgery only while every signing key a reader accepts is a composite key; an Ed25519 signing key, SSH attestation, SSH-signature-based PrivateKey protection, and the 160-bit `kid` remain traditional and are therefore weak against a quantum computer (§8.8.7) |
| Maturity of the Post-Quantum Components | The hybrid KEM depends on hpke 0.15.2, x-wing 0.1.1, and ml-kem 0.3.4. x-wing and ml-kem have not been independently audited, and hpke has had no paid audit. None of the referenced specifications is an RFC. The standard decapsulation key of x-wing 0.1.1 accepts a non-contributory ciphertext for the X25519 component (all-zero shared secret); confidentiality holds because the ML-KEM shared secret enters the combiner. The implementation must follow the final specification once it is settled (§2.2.5). The composite signature depends on ml-dsa 0.1.2, which has not been independently audited and has not reached 1.0; the composite limits the effect of a defect in it (§2.4.4) |
| Recipient Addition and Past Versions | A new member can read every entry as of joining. For an artifact to which a recipient was added with the MK kept, before kv-enc began regenerating the MK on addition, running `--rotate-key` later does not restore the boundary for past versions (§5.8.1) |
| Key Replacement and the MK | A `rewrap` that replaces a key under the same handle in a kv-enc artifact regenerates the MK, so the old private key and the old MK in Git history cannot decrypt entries added after the replacement. A file-enc artifact keeps its MK, but its plaintext never changes after creation, so the old key can read nothing beyond what it could read before the replacement. An artifact whose key was replaced by a Kapsaro release that kept the kv-enc MK on key replacement may still use the same MK as its earlier versions; if the old key may have leaked, `rewrap --rotate-key` is required (§5.8.1) |
| Environment Variables Passed by `run` | The only constraint on kv-enc key names is that they start with a letter or underscore followed by letters, digits, and underscores, so `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PATH`, `NODE_OPTIONS`, and similar can be set. A member who can write to a kv-enc file can make other members and CI that execute `run` run code. This is a property shared by dotenv-style tools. Loader and runtime variables exist per language runtime and tool and cannot be enumerated, so Kapsaro does not reject or warn on names. As a mitigation, review changes to kv-enc files, including the key names being added. Key names are plaintext in a kv-enc file, so they can be reviewed in the Git diff |
| Irrecoverable Past Disclosure | Cryptographic access cannot be revoked retroactively for plaintext previously decrypted by removed recipients |
| Git-History Rollback | Older encrypted artifacts restored from Git history cannot be detected as stale by context bindings alone |
| TOFU and Initial Identity Review | First-contact Man-in-the-Middle (MITM) attacks and whole-workspace substitution cannot be prevented cryptographically |
| Local Host Trust Boundary | Coherent modification or state rollback within `<KAPSARO_HOME>` represents a compromise of the local trust environment |
| Concurrent Write Coordination | Simultaneous uncoordinated writes from multiple endpoints to the same secret storage location are unsupported |
| Post-Decryption Exfiltration | Kapsaro cannot prevent authorized recipients from copying, sharing, or misusing decrypted plaintext |
| Centralized Access Governance | Kapsaro does not enforce centralized organizational policies dictating who should hold specific secrets |
| Ciphertext Compression | Plaintext is never compressed prior to encryption to avoid CRIME/BREACH compression-oracle attacks |

<a id="132-key-compromise-and-forward-secrecy"></a>

#### 8.8.2 Key Compromise and Forward Secrecy

HPKE Base mode isolates each wrap operation with an ephemeral key pair. However, if a recipient's long-term private key is compromised, an attacker possessing historical repository archives can open every wrap addressed to that recipient. Kapsaro does not claim backward or forward secrecy against long-term private key compromise.

If an SSH private key (or resident `ssh-agent` socket) used for PrivateKey protection is compromised and `private.json` is also accessed, even at different times, the underlying Kapsaro private key must be assumed fully compromised. The signature used for protection has the same value every time, so once it has been obtained, replacing the SSH key or setting a passphrase does not protect an exfiltrated copy of `private.json` (§7.4). Because an SSH key may safeguard multiple Kapsaro key generations, executing `rewrap --rotate-key` solely on affected files is insufficient.

`rewrap --rotate-key` functions as a post-compromise damage-containment measure, not a mechanism that retroactively restores secrecy to exposed data. When key compromise is suspected:

1. Secure the host and replace the compromised SSH key or protection credentials. Generate replacement Kapsaro member keys under the secured protection method and verify their public keys.
2. Remove every compromised key from `members/active/` and any pending candidates, and update affected local approvals. Keeping a compromised key among the recipients would give it access to the new MK.
3. Re-encrypt all affected artifacts with `rewrap --rotate-key`, including encrypted files outside `.kapsaro/secrets/` that require explicit targeting.
4. Revoke and replace the underlying credentials in their issuing services, then store the new values. Review and share the member and artifact changes together, and verify reads from that commit with the replacement keys without printing plaintext.
5. Once every decryption that needs the compromised key is done, run `kapsaro key remove <kid>` on all of the owner's endpoints to delete the compromised key from the local keystore. If you later restore a keystore from a backup, delete the compromised key from the restored keystore as well. If a key supplied through an environment variable was compromised, replace the stored key, for example in CI, with the replacement key.

Step 5 is needed because the owner's endpoints keep accepting signatures by a self key in the local keystore even after that key leaves `members/active/` (§6.5). Withdrawing the approval with `kapsaro trust keys remove` does not stop this, because signatures by a self key do not require a `known_keys` approval.

A `rewrap` that replaces a key under the same handle regenerates the MK of a kv-enc artifact, so the old private key and the old MK in Git history cannot decrypt entries added after the replacement. A file-enc artifact keeps its MK, but its plaintext never changes after creation, so the old key can read nothing beyond what it could read before the replacement. An artifact whose key was replaced by a Kapsaro release that kept the kv-enc MK on key replacement may still use the same MK as its earlier versions. If the old key may have leaked, run `rewrap --rotate-key` on such an artifact (§5.8.1).

<a id="133-past-disclosure-and-rollback"></a>

#### 8.8.3 Past Disclosure and Rollback

Removing a workspace member and successfully rewrapping every affected artifact excludes that member's key from the new encrypted versions. It cannot reclaim previously accessible plaintext. The `removed_recipients` list and the `disclosed` audit flag record exposure history to guide credential rotation; they do not revoke credentials at their issuing services.

Repository-level rollbacks—where an older encrypted file from Git history is restored to HEAD—represent a related operational condition. Because the historical artifact carries valid signatures and context bindings from the time of creation, cryptographic validation recognizes it as mathematically sound. Context bindings cannot distinguish between a legitimate historical checkout and an unauthorized rollback.

Read-path trust evaluation intentionally avoids treating recipient sets as a freshness metric: historical artifacts remain readable while surfacing warnings for inactive recipients. Conversely, write paths enforce strict normalization: ordinary write commands refuse to process input artifacts referencing inactive recipients until the artifact is updated via `rewrap`.

When offboarding a member:

1. Identify affected secrets using current and historical recipient records, disclosure history, and the member's operational access. The `disclosed` flag alone is not a complete access inventory.
2. Remove the departing member's keys from both active and incoming membership, for example with `kapsaro member remove`.
3. Rewrap every affected artifact for the remaining active members, including files outside the default secret directory. Revoke and replace exposed credentials at their issuing services, and save the new values.
4. Review and share member and artifact changes together, then verify reads from the shared commit with the remaining members and CI consumers. Follow the [membership completion checks](user_guide_en.md#membership-completion).
5. Enforce branch protections and PR reviews to prevent historical commits from being restored to HEAD.

<a id="134-initial-approval-and-identity-review"></a>

#### 8.8.4 Initial Approval and Identity Review

Workspace initialization and initial public key onboarding operate under a Trust-On-First-Use (TOFU) trust model. Cryptographic mechanisms cannot prevent first-contact MITM attacks or total workspace spoofing. When approving candidate keys via `member verify --approve` or interactive `rewrap`, administrators must verify key-statement metadata (including the `kid`), the SSH key fingerprint, and linked GitHub identity data via an out-of-band communication channel (e.g., secure messaging, video verification, or in-person review).

If an attestor's GitHub account is compromised, online verification checks become untrustworthy.

An adversary who can obtain a signature by the attestor's SSH key can synthesize a structurally valid public-key document that contains the adversary's own keys. This covers theft of the SSH private key and also the ability to request signatures from `ssh-agent`, for example from a host the agent is forwarded to. If that SSH key is registered with a GitHub account, the synthesized document also passes online verification. Its SSH key fingerprint and GitHub account match the genuine ones, so these two cannot reveal the forgery. Confirm a new `kid` with its owner via an out-of-band channel.

Exploiting the synthesized document also requires getting a reader to accept its key. In normal operation, the key is accepted only when the document is committed as a member document and the reader approves the key. Under non-member acceptance, the key is accepted once the reader confirms it interactively. Reads with `KAPSARO_STRICT_KEY_CHECKING=no` accept the key if the document is registered as a member document (§6.5).

These represent residual operational risks. Once compromise is identified, administrators must manually purge untrusted keys from `members/active/` and flush affected entries from the local trust store.

<a id="135-local-trusted-area"></a>

#### 8.8.5 Local Trusted Area

The global workspace at HOME/.kapsaro/ uses the regular ciphertext and public-key formats, signature verification, member authorization, and key and recipient approval rules. Operations retain the selected directory identity and kind through confirmations and retries. Aliases and explicit paths receive the same protection: new directories use mode 0700 and files use 0600. Existing permission deviations produce W_GLOBAL_WORKSPACE_PERMISSIONS with repair guidance; unsafe paths and read failures retain their respective errors.

doctor diagnoses the regular workspace, global workspace, and local state by target and merges selections for the same directory. Shared checks of keys, configuration, approvals, and environment-key readiness run once. doctor writes nothing: it does not create, update, or delete workspace files, member files, encrypted files, the local trust store, the keystore, or configuration. Even when the local trust store is missing or cannot be verified, it asks for no confirmation or approval. It checks the metadata, signatures, recipients, and disclosure history of encrypted files without decrypting their payloads, and it does not print secret values, decrypted plaintext, private key material, or the values of KAPSARO_PRIVATE_KEY and KAPSARO_KEY_PASSWORD.

doctor grades each issue by its effect on the reader. A must-fix issue means that something blocks someone from reading or writing, or that integrity or confidentiality is lost. Examples are a damaged or altered encrypted file, a removed member's key that can still read a store, and a private key that cannot be loaded. A to-do issue becomes a problem if left alone, or marks a procedure stopped halfway, such as a member key not yet approved on this device. A check that could not run, for example because of a network error, is shown as not checked and never as passed, and a result that shows an unsafe state is never lowered to not checked. doctor exits with status 1 only when a must-fix issue exists. To-do and waiting issues, notes, and unchecked results leave the status at 0, with or without --json. In environment-key mode, a store that the key cannot read is a must-fix issue.

The Run and Ask actions that doctor suggests are limited to those that resolve the issue when carried out; a Find command only helps locate the cause. The text output quotes each argument of a suggested command for a POSIX shell. Store names, member handles, and paths are chosen by whoever can write the repository or the local state, and an unquoted name could make the copied line run as a different command. An argument that holds a control character or a Unicode format character, such as a bidirectional override, could make the displayed line differ from the command that would run. doctor then withholds the command and says so on the Detail line; in JSON, the issue's withheld field gives the reason in place of the command. A command with a path that is not valid UTF-8 is withheld the same way.

Errors, warnings, the results of `member verify`, the list of affected files that `member remove` shows, and the results of `rewrap` can also contain file names, member handles, and document field names chosen by whoever can write the repository. When Kapsaro shows them on a terminal, it replaces control characters and Unicode format characters with harmless ones. Line breaks inside a name are replaced as well, so a name cannot erase lines already shown or add false ones. This applies to text output. With `--json`, the original characters of a name or a path can appear both in values and inside sentences, so replace control characters and Unicode format characters before you show a string taken from the output on a terminal.

Kapsaro relies upon the security of the local host operating system. File isolation on the local machine depends on OS-level user permissions and filesystem access controls, assuming proper host configuration by the user or system administrator. Kapsaro operates within and adheres strictly to these underlying permissions.

While digital signatures on the local trust store detect accidental corruption or malformed data, they cannot protect against an attacker with write access to `<KAPSARO_HOME>/trust/`. An adversary with local user privileges could coherently replace or roll back trust stores. This is a recognized residual risk outside the local trust boundary.

The recommended security configuration enforces owner-only access across the entire local state directory tree: directories set to `0700` (`rwx------`), files set to `0600` (`rw-------`), with ownership matching the current effective UID. Kapsaro enforces these permissions on all newly created assets.

To assist users in verifying local security posture, Kapsaro audits permissions across its configuration tree and flags deviations. The `kapsaro doctor` command provides an aggregate audit view. Warnings guide remediation while allowing execution to proceed under existing machine permissions; uninspected paths are never assumed secure. In doctor, a group or other write bit is a must-fix issue, because another user who can rewrite approvals or settings can forge a member's approval. A group or other read bit alone is a to-do issue. Both issues show the chmod command to run. An entry owned by another account, an entry of an unexpected type, a replaced entry, an entry whose name cannot be decoded, or an unreadable entry is a must-fix issue: the owner of an entry can change its mode at any time, so the mode protects nothing when the owner is another account. When doctor cannot open and walk the local state tree, it reports the permission check as not checked rather than ok.

The private key file is the sole exception to this non-blocking posture: Kapsaro unconditionally refuses to read `private.json` if permissions allow other users read access or if the file is owned by another account. While encrypted artifacts and public keys tolerate leakage, private key material is the cryptographic foundation of the entire system. Unsafe private key permissions trigger immediate operational refusal.

The directory path from the filesystem root down to &lt;KAPSARO_HOME&gt; is also audited: any intermediate directory writable by other users allows the entire state hierarchy to be replaced. Symlinks along this path (including &lt;KAPSARO_HOME&gt; itself) are supported to accommodate encrypted volume mounts; Kapsaro resolves directory handles once upon opening to mitigate symlink race conditions. Regular workspace artifacts distributed via Git retain the regular permission rules. The global workspace receives the owner-only protection described above.

<a id="136-post-decryption-control-and-distribution-policy"></a>

#### 8.8.6 Post-Decryption Control and Distribution Policy

Kapsaro cannot prevent authorized team members from exfiltrating, misusing, or copying decrypted plaintext. While Kapsaro guarantees encrypted transport, recipient isolation, and tamper detection, access governance post-decryption relies on organizational and endpoint security controls. Organizations must:

- Restrict workspace membership strictly to personnel with verified operational necessity.
- Partition sensitive environments across dedicated workspaces (e.g., isolating production secrets from staging).
- Audit secret access and implement endpoint protection measures.

Kapsaro does not impose centralized access control policies dictating secret distribution. Organizations must establish independent operational review and authorization workflows.

Plaintext compression is intentionally omitted prior to encryption to eliminate side-channel vulnerabilities associated with compression-oracle attacks (such as CRIME and BREACH).

<a id="quantum-computers-and-remaining-traditional-primitives"></a>

#### 8.8.7 Quantum Computers and Remaining Traditional Primitives

The hybrid KEM (§2.2.5) protects key delivery against collection of ciphertext for later decryption. It does not change the following:

- Mixed and X25519-only artifacts: One X25519 wrap is enough to recover the MK, so these artifacts get no post-quantum protection. The warning on writes covers mixed artifacts and any write that keeps the MK of a fully hybrid artifact while adding an X25519 wrap, including one that leaves only X25519 wraps. The latter happens when a recipient is added to a file-enc artifact, or when a key replacement in a file-enc artifact switches a recipient to an X25519 key. A kv-enc artifact regenerates the MK on a recipient addition and on a key replacement, so neither triggers such a warning. The `inspect` display shows both states, so that operators can see them.
- Git history: Earlier versions of a fully hybrid artifact can still hold X25519 wraps of the current MK, because adding recipients to a file-enc artifact and replacing keys in one keep the MK. `rewrap --rotate-key` replaces it, and the operator chooses whether to run it. It cannot protect old versions already copied by an adversary, so secrets that must not fall to a future quantum computer need their values replaced at the issuing service after migration.
- Signatures: Artifact signatures, public key self-signatures, and local trust store signatures resist forgery by a quantum computer only when every signing key a reader accepts is a composite key (§2.4.4). Whoever holds an Ed25519 signing key in `members/active/` can be impersonated, because an adversary with a quantum computer derives the private key from the public key and forges that member's signature. The key-possession MAC does not prevent this: the adversary generates its own MK, wraps it to the recipients, and computes the MAC with it. The keys a reader accepts include two exceptions: an Ed25519 key of the reader's own that remains in the local keystore, whose signatures are accepted without the approval check (§6.5), and the Ed25519 key of a signer accepted through non-member acceptance. While either exists, its forged signatures are accepted as well.
- SSH attestation: The attestation is always an SSH Ed25519 signature. An adversary with a quantum computer can derive an SSH private key from an SSH public key published on GitHub or elsewhere and build a public key statement with a forged attestation. That statement has a new `kid`, so a reader accepts it only after approving it. The only countermeasure is to compare the new `kid` with its owner through a channel separate from the repository when approving it. Signatures under an already approved `kid` are not affected.
- SSH-signature-based PrivateKey protection: This protection depends on the strength of the SSH key. An adversary with a quantum computer who obtains `private.json` can derive the SSH private key from the published SSH public key and decrypt it. `private.json` is in the local keystore and is not stored in Git. Password-based protection is not affected.
- Length of `kid`: A `kid` is the leading 160 bits of a SHA-256 digest, and approvals are recorded per `kid`. An adversary who can create another PublicKey with the same `kid` could substitute it for an approved key. A quantum search for a second preimage takes about $2^{80}$ operations, which is weaker than category 3 of the composite signature. A collision search takes a similar amount of computation even without a quantum computer (§2.10.4.2). A future version can define a longer `kid`.
- Git history: Earlier versions signed with Ed25519 remain in Git history. Kapsaro verifies the current version in the working tree, not earlier versions. Reading an earlier version after checkout requires that the reader accepts that version's signer key, which works as before.
- Implementation of ML-DSA: The ml-dsa crate has not reached 1.0, and no independent party has audited it. The composite limits the effect of a defect: a verification flaw that accepts an invalid ML-DSA signature still meets the Ed25519 verification, and a timing leak of the ML-DSA private key leaves the Ed25519 private key unaffected, because it comes from a separate seed (§2.4.4).
- Symmetric primitives: XChaCha20-Poly1305, HKDF-SHA256, and HMAC-SHA256 use 256-bit keys and are not changed.
- Compatibility: Kapsaro versions that predate the hybrid suite and the composite signature cannot read X-Wing keys, composite signing keys, `hpke-25722-1-3` wraps, or artifacts signed with `mldsa65-ed25519-sha512`. Upgrade every member and CI runner before anyone creates a new key.

---


<a id="12-audit-and-assurance-checkpoints"></a>

## 9. Audit and Operational Checks

<a id="121-highest-priority-checkpoints"></a>

### 9.1 Highest-Priority Checkpoints

Design and implementation reviews must check the following requirements because violations can invalidate the protections described in this guide.

Auditors must enforce the canonical processing sequence: structural validation → `signer_pub` validation → artifact signature verification (including `signature.mac`) → trust policy evaluation → reference consistency checks → content-key HPKE unwrap (`open`) → key-possession proof verification → plaintext decryption. For `file-enc`, confirming that the outer `sid` exactly matches the payload `sid` happens immediately after artifact signature verification and completes before trust policy evaluation. The format-specific reference consistency checks cover the format tag and the AEAD algorithm identifier.

| Review Target | Expected Implementation Behavior | Risk if Violated |
| --- | --- | --- |
| Processing Order | Strictly enforce: Structural validation → `signer_pub` validation → artifact signature verification (for `file-enc`, followed immediately by the `sid` match check) → trust policy evaluation → reference consistency checks → HPKE open → key-possession proof verification → plaintext decryption | Inverted ordering may decrypt tampered ciphertexts or untrusted payloads prior to verification |
| Signature Key Source | Rely exclusively on the embedded `signer_pub` as the verification key, rejecting any workspace or keystore lookups | Ambient state lookups shift trust boundaries and produce divergent acceptance decisions |
| Context Bindings | Strictly bind `sid`, `kid`, `k`, and `p` into HKDF info and AEAD AAD strings as specified | Omission facilitates cross-context ciphertext splicing, key reuse, and substitution attacks |
| HPKE Info / AAD Parity | Enforce identical byte representations across HPKE seal/open info strings and AEAD AAD parameters | Weakens early detection of protocol mismatches during key unwrapping |
| Key-Possession Proof | Recompute `signature.mac` using the derived artifact MAC key, verifying the ciphertext payload, signer `kid`, and content key prior to plaintext decryption. Every recipient can derive the MAC key, so a successful check shows only that someone able to use the MK made a MAC over the body and the signer's `kid`; do not use it as evidence that a particular person viewed the plaintext | The binding of the body and the signer's `kid` to the content key goes unverified |
| Duplicate JSON Member Names | Proactively reject duplicate member keys in raw JSON artifacts, PublicKeys, PrivateKeys, local trust stores, and `kv-enc` token payloads prior to typed deserialization or JCS normalization | Different JSON engines may apply "last-wins" precedence, diverging on what was signed versus executed |
| PublicKey Verification | Independently verify self-signatures and SSH attestations for both embedded `signer_pub` and workspace PublicKeys | Untrusted or tampered public keys may be admitted into the workspace |
| Trust-Source Separation | Enforce distinct boundaries: `members/active/` for authorization, `known_keys` for key-owner approval, and `recipient_sets` for write-path recipient review | Conflating roles can lead to unauthorized access or bypass of administrative review |
| Expired-Key Recovery Scope | Restrict expired-key recovery (`--allow-expired-key`, `KAPSARO_ALLOW_EXPIRED_KEY=yes`) exclusively to read/remediation operations; never permit encryption, signing, or approval via `member verify --approve` | Stale or compromised keys may be reintroduced into production circulation |
| Strict Checking Scope | Limit relaxed checking (`KAPSARO_STRICT_KEY_CHECKING=no`) strictly to explicitly requested read paths; reject `no` with an error in `encrypt`, `set`, `unset`, `import`, and `rewrap`, and never affect key-possession validation | Bypasses local trust safeguards unintentionally across routine operations |
| Secret Sanitization Boundary | Prevent exposure of MK, CEK, PrivateKey-protection IKM, raw SSH signatures, plaintext, `KAPSARO_PRIVATE_KEY`, or `KAPSARO_KEY_PASSWORD` in `--debug`, logs, tracing, panic traces, or test fixtures | Leaks high-entropy secrets and credentials through diagnostic interfaces |
| Constant-Time Comparison | Mandate constant-time comparison primitives for all MACs, AEAD authentication tags, digital signatures, and key-derived digests | Early-exit comparisons leak secret data via timing side channels |
| Local State Permissions | Enforce strict ownership and permission audits on `<KAPSARO_HOME>`; emit warnings for misconfigurations and strictly abort reads if `private.json` is accessible by other users | Multi-user host compromise allows local approval caches and credentials to be exfiltrated |
| Environment-Variable Key Loading | Permit only within trusted, isolated CI/CD environments; never execute on untrusted PRs, fork builds, or shared runners; never resolve self PublicKey from workspace | Exposes long-term automation credentials to malicious pull requests |

<a id="122-input-validation-and-dos-resistance"></a>

### 9.2 Input Validation and DoS Resistance

Parsing and deserialization logic is fail-closed and strictly bounded. The wire limits tabulated below constitute part of the wire-format contract; conforming independent implementations must successfully process documents up to these thresholds and cleanly reject anything exceeding them.

| Wire Limit | Threshold |
| --- | --- |
| Wrap items per document | 1,000 |
| KEY lines per `kv-enc` document | 10,000 |
| `kv-enc` document size | 16 MiB |
| base64url token length (except the kv-enc `:WRAP` token) | 1 MiB |
| kv-enc `:WRAP` token length | 4 MiB |
| base64url ciphertext length | 16 MiB |

The remaining thresholds serve as implementation guards. They constrain memory and CPU allocation prior to parser execution and may be calibrated without modifying wire-format specifications.

| Implementation Guard | Threshold |
| --- | --- |
| Maximum JSON nesting depth | 32 |
| JSON element allocation budget (except the local trust store) | Dynamically derived from wrap item limit |
| JSON element allocation budget (local trust store) | 350,000 |
| Maximum JSON document read size | 24 MiB |

The JSON element budget is derived dynamically rather than fixed statically, ensuring documents containing up to the maximum permitted wrap items remain parseable. A rigid budget below this boundary would erroneously reject valid documents during pre-parse inspection before wrap counts can be evaluated.

The local trust store gains a record each time you approve an encrypted file. A budget sized for one encrypted file would be reached through ordinary use, so the store has its own. Before each write, Kapsaro verifies that the content to be stored fits the limits applied when it is loaded. A change that exceeds them is not saved, and the existing approvals remain. Removing approvals you no longer need with `kapsaro trust recipients purge` or `kapsaro trust recipients remove` makes room for new ones.

Key implementation audit requirements include:

- Resource Bounding: Arbitrarily oversized inputs or deeply nested structures must not trigger unconstrained CPU or memory consumption.
- Strict Encoding Validation: base64url decoders must reject non-alphabet characters, padding characters (`=`), and unencoded whitespace or newline characters.
- Field Constraints: Fixed-length fields and algorithm identifiers must be validated for exact byte lengths and canonical representation.
- Duplicate Member Rejection: Parsers must reject duplicate JSON keys prior to typed model instantiation and RFC 8785 JCS canonicalization.

<a id="123-memory-handling-of-secrets"></a>

### 9.3 Memory Handling of Secrets

X-Wing seeds and expanded decapsulation keys, X25519 KEM private keys, signing private keys (the two composite seeds and Ed25519 keys), Master Keys (MK), Content Encryption Keys (CEK), decrypted plaintext buffers, and raw Ed25519 signature bytes consumed as IKM in SSHSIG-based PrivateKey protection should be zeroized immediately after use to the fullest extent supported by the runtime and memory allocator.

Implementations must keep sensitive values out of persistent buffers, production logs, `--debug` traces, panic diagnostics, and test snapshots. Kapsaro excludes `KAPSARO_PRIVATE_KEY` and `KAPSARO_KEY_PASSWORD` from child-process environments. Protecting the parent process from inspection remains a host and CI responsibility; environment-variable loading does not conceal credentials from a compromised runner.

Kapsaro treats memory zeroization as best-effort defense-in-depth rather than an unconditional hardware guarantee against memory disclosure.

---


<a id="appendix-b-security-operations-checklist"></a>

### 9.4 Security Operations Checklist

Use this checklist to verify the operational prerequisites described in the guide.

<a id="adoption-fit-assessment"></a>

#### 9.4.1 Adoption Fit Assessment

- Enforce rigorous Git and PR review controls on all modifications to `members/active/`.
- Validate key-statement metadata (including the `kid`) and SSH key fingerprints via out-of-band communication during initial TOFU approval.
- Rotate production secret values identified in disclosure history whenever a member is offboarded.
- Secure the local host environment (workstations, local keystores, local trust stores, and SSH agent configurations) and isolate CI/CD pipelines.
- Formally accept system boundaries regarding non-recoverable past disclosures and decentralized policy enforcement.

<a id="ssh-key-management-9"></a>

#### 9.4.2 SSH Key Management (§7)

- Enforce strong passphrases on all SSH Ed25519 private keys utilized with Kapsaro.
- Secure host endpoints and local keystore storage, recognizing host integrity as a fundamental prerequisite (§7.4).
- In CI/CD automation, utilize the password-protected exported key format (§7.3) in place of interactive SSH keys.

<a id="workspace-governance-22-10"></a>

#### 9.4.3 Workspace Governance (§1.6.2, §6)

- Require multi-party PR approval for all modifications to the active member list.
- Restrict encryption recipients strictly to `members/active/`; prospective members in `members/incoming/` cannot decrypt secrets until promoted via `rewrap`.
- Restrict workspace membership exclusively to personnel with verified operational need (§8.8.6).
- Partition secret storage into separate workspaces based on data sensitivity levels.

<a id="tofu-approval-24-134"></a>

#### 9.4.4 TOFU Approval (§1.6.4, §8.8.4)

- Confirm key-statement metadata (including the `kid`) and SSH key fingerprints via an out-of-band channel (e.g., secure call, video, or in-person) during initial key onboarding.
- Thoroughly review GitHub account identity binding data during `member verify --approve`.
- Never approve unverified keys or bypass identity validation.

<a id="key-rotation-and-member-removal-78-132-133"></a>

#### 9.4.5 Key Rotation and Member Removal (§5.8, §8.8.2, §8.8.3)

- Replace compromised member keys and exclude them from the recipient set before running `rewrap --rotate-key` on every affected artifact (§8.8.2).
- Upon offboarding a member, immediately rotate all external production credentials (database passwords, API tokens, certificates) accessible to that member.
- Inspect the disclosure history to identify all secrets requiring credential rotation.

<a id="cicd-security-pipeline-93"></a>

#### 9.4.6 CI/CD Security Pipeline (§7.3)

- Store `KAPSARO_PRIVATE_KEY` and `KAPSARO_KEY_PASSWORD` in distinct, partitioned secret vaults whenever feasible (§7.3.4).
- Restrict environment-variable key loading strictly to trusted CI runner environments (§7.3.4).
- Never expose `KAPSARO_PRIVATE_KEY` or `KAPSARO_KEY_PASSWORD` to fork pull requests, untrusted branches, `pull_request_target` workflows, or multi-tenant runners.
- Never checkout untrusted, attacker-controlled code revisions within runners holding active secrets.

<a id="local-keystore-and-local-trust-store-9-104-135"></a>

#### 9.4.7 Local Keystore and Local Trust Store (§7, §6.4, §8.8.5)

- Validate permissions and ownership across `<KAPSARO_HOME>`: directories set to `0700`, files set to `0600`, with ownership matching the current effective user.
- Ensure no directory along the path from `/` to `<KAPSARO_HOME>` is writable by other users.
- Regularly execute `kapsaro doctor` to verify local host security configurations.
- Enforce robust OS-level access controls and disk encryption across user workstations.
- Periodically execute `member verify` to re-validate active workspace members.

<a id="appendix"></a>

<a id="16-core-terminology"></a>

## Appendix A: Terminology

| Term | Operational & Cryptographic Definition |
|------|----------------------------------------|
| Embedded Signer Public Key | The complete public key document encapsulated directly within a signed artifact (`signature.signer_pub`; see §3). It serves as the exclusive source for signature verification keys, precluding external lookup fallbacks |
| Key Consistency | Cryptographic evidence proving that the creator of a public key document possesses the corresponding private key; distinct from human identity |
| Key Statement ID (`kid`) | A canonical identifier uniquely representing a specific generation of a Kapsaro key pair and its public key statement (see §2.10.4.2). Identifies keys across signing, wrap, and derivation contexts |
| Active Member List | The collection of public key documents located in `members/active/`, defining the definitive authorization set for workspace access and encryption recipients (see §6) |
| Incoming Member Candidates | Candidate public key documents placed in `members/incoming/`, awaiting administrative promotion before gaining access to workspace secrets (see §6) |
| Local Approval Cache | A workstation-local database recording previously verified key owners (`known_keys`) and approved write-path recipient sets (`recipient_sets`) to streamline TOFU workflows (see §6.4) |
| Non-Member Acceptance | An explicit, interactive, one-shot operational override permitting decryption of an artifact signed by an entity not currently in `members/active` |
| Identity Assurance | Supplementary evidence (such as SSH signatures and GitHub key linkages) assisting human operators in verifying key ownership |
| Context Binding | Cryptographic integration of ambient metadata (file UUID, key statement ID, entry key name, protocol tag) into key derivation and AEAD authentication data to prevent component transposition (see §B) |
| Disclosure History | Historical metadata tracking secret entries exposed to previously removed recipients to inform external credential rotation (see §5.7) |
| Trust Boundary | The architectural boundary separating inherently trusted local components from untrusted or potentially compromised inputs |
| Residual Risk | Exposure that persists even when the software operates strictly according to specification, or when operational prerequisites are unmet |

---


<a id="8-context-binding-and-defense-in-depth"></a>

## Appendix B: Context-Binding Reference

Kapsaro cryptographically binds every encrypted artifact to its operational context—including file identity, key generation, entry name, and protocol version. This eliminates entire classes of splicing, component transposition, and cross-protocol replay attacks. Context binding distributes ambient identifiers across key schedules, AEAD authentication data, and digital signature envelopes.

<a id="81-context-binding-identifiers"></a>

### B.1 Context-Binding Identifiers

| Binding Identifier | Formal Representation | Mitigated Attack Scenario |
|--------------------|-----------------------|---------------------------|
| File UUID (`sid`) | Canonical RFC 4122 UUID string | Splicing ciphertext blocks between different encrypted files |
| Key Statement ID (`kid`) | 32-character Crockford Base32 string | Replaying HPKE wraps across different key statements or generations |
| Entry Key Name (`k`) | UTF-8 variable name (e.g., `DATABASE_URL`) | Swapping ciphertext tokens between variables within the same document |
| Protocol Tag (`p`) | Explicit URI tag (e.g., `kapsaro:aad:kv:entry-payload@1`) | Cross-protocol confusion attacks between different Kapsaro subsystems |

<a id="82-distribution-of-context-binding-inputs"></a>

### B.2 Distribution of Context-Binding Inputs

Context-binding parameters are intentionally distributed across three independent cryptographic tiers:

| Cryptographic Tier | Mechanism | Bound Identifiers | Primary Protection Role |
|-------------------|-----------|-------------------|-------------------------|
| Key Schedule | HPKE `info` / HKDF `info` | `p`, `sid`, `kid`, `k`, `nonce` | Incorporates ambient context directly into derived key material |
| AEAD Authenticated Data | HPKE AAD / Payload AAD / Entry AAD | `p`, `sid`, `kid`, `k` | Enforces context validation during symmetric AEAD decryption |
| Digital Signature Envelope | Length-framed signature input (Ed25519 or composite) | `signature_header`, `sid`, `wrap[].kid`, `mac` | Binds the document bytes to the signing key and detects modification |

The key schedule separates key uses, AEAD authenticates the ciphertext and its context, and the digital signature binds the metadata, wraps, and payload to the signer.

<a id="83-unified-hpke-info-and-aad-construction"></a>

### B.3 Unified HPKE info and AAD Construction

In both `file-enc` and `kv-enc`, the exact same byte sequence is supplied to both HPKE `info` and HPKE `AAD`:

```
info_bytes = JCS({"kid": ..., "p": "kapsaro:hpke-info:file:wrap@1", "sid": ...})
aad_bytes  = info_bytes
```

This construction guarantees that the parameters governing key encapsulation (`info`) and authenticated data verification (`AAD`) are identical. If an implementation or external tool constructs one side incorrectly, the mismatch triggers an immediate, fail-closed HPKE open failure.

<a id="84-rationale-for-dual-layer-context-binding"></a>

### B.4 Rationale for Dual-Layer Context Binding

In `kv-enc`, the file UUID `sid` and entry key name `k` are incorporated into both CEK derivation (`info`) and entry AEAD authentication data (`AAD`):
1. CEK Derivation: Including `sid` and `k` in HKDF separates entry contexts under the KDF assumptions.
2. Entry AEAD AAD: Including `sid` and `k` in AAD ensures that the Poly1305 authenticator validates the variable name and file context during decryption.

Applying both checks adds protection against mistakes in either implementation:
- Implementation bug resilience: If a future code refactor introduces a flaw in the HKDF expansion logic, AEAD verification continues to reject invalid contexts.
- Miswiring detection: If a variable is incorrectly addressed within the CLI pipeline, AEAD verification fails immediately before unvalidated bytes reach application logic.

<a id="85-intentional-exclusion-of-recipient-lists-from-payload-aad"></a>

### B.5 Intentional Exclusion of Recipient Lists from Payload AAD

The recipient list (the array of recipient handles `rh` or public keys) is deliberately excluded from payload AEAD AAD in both formats.

<a id="architectural-rationale-5"></a>

#### B.5.1 Architectural Rationale
Excluding recipient lists from payload AAD permits adding or rewriting recipient wraps via `rewrap` without rebuilding the AAD. In `file-enc`, a new recipient can be added without re-encrypting the underlying payload. If the recipient list were embedded within payload AAD, adding a team member would invalidate the existing AAD, forcing a full payload re-encryption and destroying the efficiency of recipient addition.

Recipient list integrity is independently guaranteed by the outer digital signature, which covers the entire `protected` container (in `file-enc`) or canonical text body (in `kv-enc`).

<a id="86-comprehensive-binding-point-matrix"></a>

### B.6 Comprehensive Binding-Point Matrix

<a id="file-enc-binding-points"></a>

#### B.6.1 file-enc Binding Points

| Functional Unit | Cryptographic Input | Embedded Context Identifiers | Detection Point | Mitigated Attack Vector |
|-----------------|---------------------|------------------------------|-----------------|-------------------------|
| Recipient Wrap | HPKE `info` = `AAD` | `p = "kapsaro:hpke-info:file:wrap@1"`, `sid`, `kid` | HPKE open | Cross-file wrap replay; key-generation confusion |
| Payload AEAD | Payload AAD | `format = "kapsaro:format:file-enc:payload@1"`, `sid` | Reference check; AEAD open | Cross-file payload splicing; payload header miswiring |
| Document Signature | Length-framed signature input | `signature.alg`, `signature.kid`, `sid`, `wrap[].kid`, full payload, `mac` | Signature verification | Tampering with container metadata, wraps, payload, or proof |

<a id="kv-enc-binding-points"></a>

#### B.6.2 kv-enc Binding Points

| Functional Unit | Cryptographic Input | Embedded Context Identifiers | Detection Point | Mitigated Attack Vector |
|-----------------|---------------------|------------------------------|-----------------|-------------------------|
| Recipient Wrap | HPKE `info` = `AAD` | `p = "kapsaro:hpke-info:kv:wrap@1"`, `sid`, `kid` | HPKE open | Cross-file wrap replay; key-generation confusion |
| CEK Derivation | HKDF `info` + entry `nonce` | `p = "kapsaro:hkdf-info:kv:cek@1"`, `sid`, `k`, `nonce` | Entry AEAD open | Cross-file entry copying; nonce-misuse vulnerabilities |
| Entry AEAD | Entry AAD | `p = "kapsaro:aad:kv:entry-payload@1"`, `sid`, `k` | Entry AEAD open | Intra-file entry swapping; `sid`/`k` miswiring |
| Document Signature | Length-framed signature input | `signature.alg`, `signature.kid`, `:HEAD`, `:WRAP`, all `KEY` lines, `mac` | Signature verification | Tampering with document body, tokens, disclosure flags, or proof |

<a id="fields-excluded-from-aad"></a>

#### B.6.3 Fields Excluded from AAD

| Serialized Field | Architectural Rationale for Exclusion | Alternate Protection Mechanism |
|------------------|---------------------------------------|--------------------------------|
| Recipient Array (`wrap[]`) | Permits adding recipients to `file-enc` and replacing keys in it without re-encrypting the payload | Document signature, read-path proof verification, and write-path recipient-set review |
| Entry Nonce (`nonce`) | Consumed as an input to CEK derivation and AEAD initialization; duplicating it in AAD is redundant | Carried in entry token; protected by document signature and AEAD decryption failure |
| Disclosure History (`disclosed`) | Permits resetting disclosure history (`--clear-disclosure-history`) without re-encrypting secret values | Carried in entry token; protected by document signature |

Implementations must strictly enforce each binding point and perform context equality comparisons on canonicalized byte sequences.

---


<a id="appendix-a-high-level-key-relationship-diagram"></a>

## Appendix C: Key Relationship Diagram

```mermaid
graph TB
    subgraph user["User"]
        SSH["SSH Ed25519 key"]
    end

    subgraph kapsaro_keys["Kapsaro key pair (kid: statement ID)"]
        KEM_PK["KEM public key (X-Wing or X25519)"]
        KEM_SK["KEM private key (X-Wing seed or X25519)"]
        SIG_PK["Signing public key (composite or Ed25519)"]
        SIG_SK["Signing private key (composite or Ed25519)"]
    end

    subgraph public_key["PublicKey (workspace)"]
        PK_DOC["kapsaro:format:public-key@1<br/>self-signature + SSH attestation"]
    end

    subgraph private_key["PrivateKey (local keystore)"]
        PK_ENC["kapsaro:format:private-key@1<br/>SSH signature-based encryption"]
    end

    subgraph file_enc["file-enc"]
        FILE_MK["MK (32 bytes)"]
        FILE_WRAP["wrap item (HPKE seal output)"]
        FILE_PAYLOAD["payload (XChaCha20-Poly1305)"]
        FILE_SIG["signature (composite or Ed25519)"]
    end

    subgraph kv_enc["kv-enc"]
        MK["MK (32 bytes)"]
        KV_WRAP["WRAP line (HPKE seal output)"]
        CEK["CEK (HKDF-derived)"]
        ENTRY["entry (XChaCha20-Poly1305)"]
        KV_SIG["SIG line (composite or Ed25519)"]
    end

    SSH -->|attestation| PK_DOC
    SSH -->|IKM derivation| PK_ENC
    KEM_PK --> PK_DOC
    SIG_PK --> PK_DOC
    KEM_SK --> PK_ENC
    SIG_SK --> PK_ENC

    KEM_PK -->|HPKE seal| FILE_WRAP
    KEM_PK -->|HPKE seal| KV_WRAP
    FILE_MK --> FILE_WRAP
    FILE_MK --> FILE_PAYLOAD
    SIG_SK --> FILE_SIG

    MK --> KV_WRAP
    MK -->|HKDF| CEK
    CEK --> ENTRY
    SIG_SK --> KV_SIG

    style SSH fill:#FFB6C1
    style FILE_MK fill:#FFE4B5
    style MK fill:#FFE4B5
    style CEK fill:#90EE90
```

This diagram illustrates key derivation relationships, showing which secret material protects each cryptographic object and where signatures or HPKE wraps are applied. For precise binding formulations and verification sequences, consult §B and §9 in the main text.


<a id="14-references"></a>

## Appendix D: References

| Specification | Purpose |
| --- | --- |
| RFC 9180 - Hybrid Public Key Encryption | HPKE seal/open constructions and key wrapping |
| RFC 8439 - ChaCha20 and Poly1305 | HPKE internal AEAD cipher suite |
| draft-irtf-cfrg-xchacha - XChaCha20 and AEAD_XChaCha20_Poly1305 | Extended-nonce AEAD construction for payload, entry, and PrivateKey encryption |
| RFC 8032 - Edwards-Curve Digital Signature Algorithm (EdDSA) | Ed25519 digital signatures (PureEdDSA) |
| RFC 10073 - Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure | Composite signature of ML-DSA-65 and Ed25519 (id-MLDSA65-Ed25519-SHA512) |
| FIPS 204 - Module-Lattice-Based Digital Signature Standard | ML-DSA-65 component of the composite signature |
| RFC 9964 - ML-DSA for JOSE and COSE | JWK `AKP` key type and the storage of an ML-DSA key as a seed |
| RFC 8037 - CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JOSE | JWK OKP key representation parameters |
| RFC 7517 - JSON Web Key (JWK) | Public and private key serialization format |
| RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function (HKDF) | Cryptographic key derivation and expansion |
| RFC 9106 - Argon2 Memory-Hard Function for Password Hashing | Password-based key protection (Argon2id profile) |
| RFC 8785 - JSON Canonicalization Scheme (JCS) | Deterministic cryptographic JSON canonicalization |
| RFC 4648 - The Base16, Base32, and Base64 Data Encodings | base64url encoding rules |
| RFC 2119 - Key words for use in RFCs to Indicate Requirement Levels | Conformance requirement keywords |
| OpenSSH PROTOCOL.sshsig | SSH signature format and namespaced verification |
| draft-ietf-hpke-pq - Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE | MLKEM768-X25519 (X-Wing) KEM for HPKE |
| draft-irtf-cfrg-concrete-hybrid-kems - Concrete Hybrid PQ/T Key Encapsulation Mechanisms | Definition of MLKEM768-X25519, identical to the X-Wing construction |
| draft-reddy-cose-jose-pqc-hybrid-hpke - Post-Quantum Hybrid HPKE for JOSE and COSE | JWK `AKP` key representation for the hybrid KEM key |
| IANA HPKE Registry | Standardized HPKE algorithm suite identifiers |

---
