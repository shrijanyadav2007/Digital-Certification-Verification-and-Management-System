# Digital Certification Verification and Management System

A modular C++ console application implementing an algorithmic digital credential verification pipeline using **Hash Tables (Chaining)**, **SHA-256 Fingerprinting**, **Merkle Trees**, **Hash Sets**, **Directed Acyclic Graphs (DAG)**, **Tries**, **Red-Black Trees (`std::map`)**, and a **Hash-Chained Audit Trail**.

Built as an individual Project-Based Learning (PBL) assignment for **Data Structures and Algorithm-II (BCSE0401)** at **NIET Greater Noida**, supporting **SDG 4 — Quality Education**.

---

## Project Metadata

| Field | Details |
| :--- | :--- |
| **Project Title** | Digital Certification Verification and Management System |
| **Course** | Data Structures and Algorithm-II (`BCSE0401`) |
| **Author** | Shrijan Yadav (ERP ID: `2501331530248`) |
| **Faculty Guide** | Mr. Adnan Naseem |
| **Institution** | Noida Institute of Engineering and Technology (NIET), Greater Noida |
| **SDG Alignment** | SDG 4 — Quality Education |
| **Language** | C++17 (Zero external dependencies) |

---

## Repository Structure

```text
.
├── main.cpp            # Unified menu-driven console controller & automated test suite (TC-01 to TC-05)
├── hash_store.h        # Module 1: Chained hash table store (53 buckets) & FIPS 180-4 SHA-256 fingerprint
├── merkle_tree.h       # Module 2: Merkle tree builder, odd-node duplication, proof generator & verifier
├── revocation_set.h    # Module 3: Exact hash-set revocation list (O(1) membership, reversible)
├── trust_graph.h       # Module 4: Adjacency-list accreditation DAG, iterative DFS/BFS, Kahn's cycle check
├── audit_index.h       # Module 5: Trie name search, institution hash index, date-range RB-Tree & audit chain
├── .gitignore          # Standard C++ build artifact ignores
└── README.md           # Project documentation
```

---

## System Architecture & Verification Pipeline

Every certificate verification passes through a deliberate 5-stage pipeline ordered from cheapest to most thorough so missing or revoked credentials fail immediately:

1. **Lookup (`hash_store.h`)** — Polynomial rolling hash + separate chaining locates the record by Certificate ID in **$O(1)$ average time**.
2. **Revocation Check (`revocation_set.h`)** — Exact hash-set membership rejects withdrawn credentials in **$O(1)$ average time** before any hashing or Merkle work is spent.
3. **Integrity Check (`merkle_tree.h`)** — Recomputes the normalised SHA-256 fingerprint and verifies its **$\lceil \log_2 n \rceil$-hash Merkle proof** against the trusted Merkle root in **$O(\log n)$ time** (6 hashes for a 50-certificate batch — an 88% reduction over scanning all 50 records).
4. **Chain-of-Trust Check (`trust_graph.h`)** — Iterative DFS on the accreditation DAG traces the issuing institution back to the `Root Authority` in **$O(V + E)$ time**, with Kahn's topological ordering preventing circular accreditation.
5. **Audit Trail (`audit_index.h`)** — Appends every issue, verification, and revocation event to an append-only **hash-chained audit log** in **$O(1)$ time**, where any retroactive edit breaks the chain on $O(n)$ inspection.

---

## Data Structures & Complexity Summary

| Module | File | Data Structure / Algorithm | Time Complexity | Space Complexity |
| :--- | :--- | :--- | :--- | :--- |
| **Module 1** | `hash_store.h` | Chained Hash Table + SHA-256 | $O(1)$ avg lookup / insert / delete | $O(n)$ |
| **Module 2** | `merkle_tree.h` | Merkle Tree (level-vector) | $O(n)$ build; $O(\log n)$ proof/verify | $O(n)$ |
| **Module 3** | `revocation_set.h` | Exact Hash Set (`unordered_set`) | $O(1)$ avg insert / delete / lookup | $O(r)$ |
| **Module 4** | `trust_graph.h` | Adjacency-List DAG + DFS / BFS / Kahn | $O(V + E)$ | $O(V + E)$ |
| **Module 5** | `audit_index.h` | Trie, Hash Index, Red-Black Tree (`map`), Audit Chain | $O(L + k)$, $O(1)$, $O(\log n + k)$, $O(1)$ append | $O(n)$ |

---

## Getting Started

### Prerequisites

- A C++17 compatible compiler such as `g++` (GCC 7+) or `clang++`

### Compile

```bash
g++ -std=c++17 -Wall -Wextra -O2 main.cpp -o cert_system
```

On Windows (MinGW / MSYS2):

```powershell
g++ -std=c++17 -Wall -Wextra -O2 main.cpp -o cert_system.exe
```

### Run Interactive Console Application

```bash
./cert_system
```

### Run Automated Validation Test Suite Directly

```bash
./cert_system --test
```

---

## Validation Dataset & Test Cases

On startup, the application loads a 50-certificate sample dataset across 5 accredited institutions (`I1`–`I5`) stored in 53 hash buckets:
- **36 Valid** certificates (including `CRT-0023`)
- **8 Tampered** certificates altered after issue (including `CRT-0031`)
- **6 Revoked** certificates rejected early (including `CRT-0007` and `CRT-0019`)

| Test ID | Module(s) Tested | Scenario | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-01** | Module 1 (Hash Table, SHA-256) | 50 certificates in 53 buckets with collisions & normalisation | All 50 retrieved; no overwrites; digests reproducible |
| **TC-02** | Module 2 (Merkle Tree) | 50-leaf batch with 8 tampered records & odd intermediate levels | 52 internal hashes; 6-hash proof flags all 8 tampered, verifies 42 unaltered |
| **TC-03** | Module 3 (Revocation Set) | 6 revoked IDs mixed with valid & tampered records | All 6 rejected early before Merkle check; 36 valid, 8 tampered |
| **TC-04** | Module 4 (Trust Graph, DFS) | 8-vertex, 8-edge DAG (`I5` dual accreditation) + forged issuer `Forged-X` | All 5 institutions reach root; `Forged-X` & cyclic edges rejected |
| **TC-05** | Module 5 (Trie, Indexes, Audit) | Combined registrar query (`Shri` + `I2` + `2026` + `Valid`) & audit edit | Matching records returned; edited audit entry caught by chain check |

---

## License

Developed for academic coursework under NIET Greater Noida (`BCSE0401`). Feel free to study or extend for educational purposes.
