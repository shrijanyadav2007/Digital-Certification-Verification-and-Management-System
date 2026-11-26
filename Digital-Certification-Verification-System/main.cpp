#include <algorithm>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

#include "audit_index.h"
#include "hash_store.h"
#include "merkle_tree.h"
#include "revocation_set.h"
#include "trust_graph.h"

// ============================================================================
// Digital Certification Verification and Management System
// Course  : Data Structures and Algorithm-II (BCSE0401)
// Author  : Shrijan Yadav (ERP ID: 2501331530248), NIET Greater Noida
// Modules : hash_store.h, merkle_tree.h, revocation_set.h,
//           trust_graph.h, audit_index.h, main.cpp
// ============================================================================

enum class VerificationOutcome {
    Valid,
    NotFound,
    Revoked,
    Tampered,
    Untrusted
};

struct VerificationReport {
    VerificationOutcome outcome = VerificationOutcome::NotFound;
    std::string certId;
    std::string message;
    int hashProbes = 0;
    bool revocationChecked = false;
    bool merkleChecked = false;
    size_t proofHashesUsed = 0;
    bool trustChecked = false;
    std::vector<std::string> trustChain;
};

class CertificationSystem {
private:
    CertificateHashTable store;
    MerkleTree merkleTree;
    RevocationSet revocationSet;
    TrustGraph trustGraph;
    CertificateIndex index;
    AuditLog auditLog;
    std::string trustedMerkleRoot;

public:
    CertificationSystem() : store(53), trustGraph("Root Authority") {}

    void reset() {
        store.clear();
        merkleTree.clear();
        revocationSet.clear();
        trustGraph.clear();
        index.clear();
        auditLog.clear();
        trustedMerkleRoot.clear();
    }

    // Configures the 8-vertex, 8-edge accreditation DAG described in Section 10 / Table 4.
    void setupDefaultAccreditationGraph() {
        trustGraph.clear();
        trustGraph.addAccreditation("State Education Board", "Root Authority");
        trustGraph.addAccreditation("Affiliating University", "Root Authority");
        trustGraph.addAccreditation("I1", "State Education Board");
        trustGraph.addAccreditation("I2", "State Education Board");
        trustGraph.addAccreditation("I3", "Affiliating University");
        trustGraph.addAccreditation("I4", "Affiliating University");
        // Dual accreditation for Institution I5 (makes the hierarchy a DAG, not a tree)
        trustGraph.addAccreditation("I5", "State Education Board");
        trustGraph.addAccreditation("I5", "Affiliating University");
    }

    // Issues a new certificate: normalises fields, computes SHA-256 fingerprint,
    // stores in the chained hash table, updates indices, optionally rebuilds Merkle batch,
    // and appends to the hash-chained audit trail.
    bool issueCertificate(const std::string& certId,
                          const std::string& holderName,
                          const std::string& institutionId,
                          const std::string& issueDate,
                          bool rebuildMerkle = true,
                          bool logEvent = true) {
        if (store.search(certId) != nullptr) {
            return false; // Duplicate ID
        }
        Certificate cert;
        cert.certId = certId;
        cert.holderName = holderName;
        cert.institutionId = institutionId;
        cert.issueDate = issueDate;
        cert.status = CertStatus::Valid;
        cert.hashValue = computeCertificateFingerprint(cert);

        store.insert(cert);
        index.indexCertificate(cert);

        if (rebuildMerkle) {
            rebuildMerkleBatch();
        }
        if (logEvent) {
            auditLog.append("ISSUE", certId,
                            "Issued to " + holderName + " by " + institutionId);
        }
        return true;
    }

    void rebuildMerkleBatch() {
        auto allCerts = store.getAllSorted();
        merkleTree.build(allCerts);
        trustedMerkleRoot = merkleTree.getRoot();
    }

    bool revokeCertificate(const std::string& certId,
                           const std::string& reason = "Withdrawn by issuer") {
        Certificate* cert = store.searchMutable(certId);
        if (cert == nullptr) return false;
        revocationSet.revoke(certId, reason);
        cert->status = CertStatus::Revoked;
        auditLog.append("REVOKE", certId, reason);
        return true;
    }

    bool reinstateCertificate(const std::string& certId) {
        Certificate* cert = store.searchMutable(certId);
        if (cert == nullptr || !revocationSet.isRevoked(certId)) return false;
        revocationSet.reinstate(certId);
        cert->status = CertStatus::Valid;
        auditLog.append("REINSTATE", certId, "Revocation reversed by registrar");
        return true;
    }

    // Simulates post-issue tampering of a stored certificate without updating its fingerprint or Merkle root.
    bool simulateTampering(const std::string& certId, const std::string& alteredHolderName) {
        Certificate* cert = store.searchMutable(certId);
        if (cert == nullptr) return false;
        index.removeCertificate(*cert);
        cert->holderName = alteredHolderName;
        cert->status = CertStatus::Tampered;
        index.indexCertificate(*cert);
        return true;
    }

    // Five-step verification pipeline (Section 12):
    //   1. Lookup (Hash Table, O(1) avg)
    //   2. Revocation Check (Hash Set, O(1) avg — early exit before hashing)
    //   3. Integrity Check (SHA-256 re-fingerprint + Merkle Proof, O(log n))
    //   4. Chain-of-Trust Check (Accreditation DAG DFS, O(V + E))
    //   5. Audit Logging (Hash-Chained Audit Trail, O(1))
    VerificationReport verifyCertificate(const std::string& certId, bool recordAudit = true) {
        VerificationReport report;
        report.certId = certId;

        // Stage 1: Lookup
        const Certificate* cert = store.search(certId, &report.hashProbes);
        if (cert == nullptr) {
            report.outcome = VerificationOutcome::NotFound;
            report.message = "Rejected: Certificate ID not found in registry.";
            if (recordAudit) auditLog.append("VERIFY_FAIL", certId, report.message);
            return report;
        }

        // Stage 2: Revocation (checked before any hash/Merkle computation)
        report.revocationChecked = true;
        if (revocationSet.isRevoked(certId)) {
            report.outcome = VerificationOutcome::Revoked;
            report.message = "Rejected: Certificate has been revoked (" +
                             revocationSet.getReason(certId) + "). Merkle check skipped.";
            if (recordAudit) auditLog.append("VERIFY_REVOKED", certId, "Rejected early via revocation set");
            return report;
        }

        // Stage 3: Integrity (SHA-256 re-fingerprint + Merkle proof verification)
        report.merkleChecked = true;
        std::string recomputedFingerprint = computeCertificateFingerprint(*cert);
        auto proof = merkleTree.generateProof(certId);
        report.proofHashesUsed = proof.size();

        bool fingerprintMatches = (recomputedFingerprint == cert->hashValue);
        bool merkleMatches = MerkleTree::verifyProof(recomputedFingerprint, proof, trustedMerkleRoot);

        if (!fingerprintMatches || !merkleMatches) {
            report.outcome = VerificationOutcome::Tampered;
            report.message = "Flagged: Tampered record detected (Merkle root mismatch after " +
                             std::to_string(proof.size()) + " proof hashes).";
            if (recordAudit) auditLog.append("VERIFY_TAMPERED", certId, "Tamper alert: Merkle root mismatch");
            return report;
        }

        // Stage 4: Chain of Trust (Iterative DFS to Root Authority)
        report.trustChecked = true;
        TrustResult trust = trustGraph.verifyTrustDFS(cert->institutionId);
        if (!trust.trusted) {
            report.outcome = VerificationOutcome::Untrusted;
            report.message = "Rejected: Untrusted issuer '" + cert->institutionId +
                             "' (no valid accreditation chain to Root Authority).";
            if (recordAudit) auditLog.append("VERIFY_UNTRUSTED", certId, "Untrusted issuer: " + cert->institutionId);
            return report;
        }

        // All stages passed
        report.outcome = VerificationOutcome::Valid;
        report.trustChain = trust.chain;
        report.message = "Verified: Valid credential. Trust chain: " +
                         TrustGraph::formatChain(trust.chain) +
                         " (" + std::to_string(trust.hops) + " hops).";
        if (recordAudit) auditLog.append("VERIFY_VALID", certId, "Verified via Merkle proof & trust chain");
        return report;
    }

    // Loads the 50-certificate validation dataset from the report:
    //   - 50 certificates across 5 accredited institutions (I1..I5) in 53 buckets
    //   - 6 revoked certificates (including CRT-0007 and CRT-0019 from Table 3)
    //   - 8 post-issue tampered certificates (including CRT-0031 from Table 3)
    //   - 36 fully valid certificates (including CRT-0023 from Table 3)
    void loadSampleDataset() {
        reset();
        setupDefaultAccreditationGraph();

        const std::vector<std::string> holderNames = {
            "Aarav Sharma",     "Shrijan Yadav",    "Priya Verma",      "Rohan Gupta",      "Ananya Singh",
            "Vikram Patel",     "Sneha Joshi",      "Aditya Kumar",     "Kavya Nair",       "Rahul Mishra",
            "Pooja Tiwari",     "Shrikant Sharma",    "Arjun Chauhan",    "Meera Reddy",      "Siddharth Jain",
            "Nisha Agarwal",    "Karan Malhotra",   "Divya Pandey",     "Nikhil Saxena",    "Ritu Dubey",
            "Shristi Verma",    "Harsh Vardhan",    "Tanvi Kulkarni",   "Deepak Yadav",     "Swati Chauhan",
            "Manish Thakur",    "Riya Srivastava",  "Varun Bansal",     "Komal Rathore",    "Akash Tripathi",
            "Saurabh Singh",    "Anjali Kapoor",    "Gaurav Mehta",     "Shreya Ghosh",     "Pranav Deshmukh",
            "Neha Chaudhary",   "Abhishek Rawat",   "Simran Kaur",      "Mohit Tomar",      "Ritika Sen",
            "Vivek Kashyap",    "Pallavi Bhatt",    "Tushar Goel",      "Kriti Sinha",      "Yash Tiwari",
            "Bhavna Chauhan",   "Shriram Pandey",   "Isha Arora",       "Devansh Shukla",   "Nandini Roy"
        };

        const std::vector<std::string> institutions = {"I1", "I2", "I3", "I4", "I5"};

        for (int i = 1; i <= 50; ++i) {
            std::ostringstream idStream;
            idStream << "CRT-" << std::setw(4) << std::setfill('0') << i;

            std::string inst = institutions[(i - 1) % institutions.size()];
            int year = 2024 + ((i - 1) % 3); // 2024, 2025, 2026
            int month = ((i * 3) % 12) + 1;
            int day = ((i * 7) % 28) + 1;

            std::ostringstream dateStream;
            dateStream << year << "-"
                       << std::setw(2) << std::setfill('0') << month << "-"
                       << std::setw(2) << std::setfill('0') << day;

            // Ensure Shrijan Yadav (CRT-0002) is at Institution I2 in 2026 for registrar query demo
            if (i == 2) {
                inst = "I2";
                dateStream.str("2026-06-15");
            }
            // Ensure CRT-0023 is Valid and at Institution I3
            if (i == 23) {
                inst = "I3";
                dateStream.str("2026-03-10");
            }

            issueCertificate(idStream.str(), holderNames[i - 1], inst, dateStream.str(), false, false);
        }

        // Build the trusted Merkle tree over all 50 original fingerprints
        rebuildMerkleBatch();
        auditLog.append("BATCH_ISSUE", "CRT-0001..0050",
                        "Issued 50 certificates; Merkle root=" + trustedMerkleRoot.substr(0, 16) + "...");

        // Revoke 6 certificates (includes CRT-0007 and CRT-0019 from Table 3)
        const std::vector<std::string> revokedList = {
            "CRT-0007", "CRT-0012", "CRT-0019", "CRT-0028", "CRT-0039", "CRT-0045"
        };
        for (const std::string& id : revokedList) {
            revokeCertificate(id, "Revoked by registrar audit");
        }

        // Simulate post-issue tampering on 8 distinct records (includes CRT-0031 from Table 3)
        const std::vector<std::string> tamperedList = {
            "CRT-0004", "CRT-0011", "CRT-0018", "CRT-0025",
            "CRT-0031", "CRT-0036", "CRT-0042", "CRT-0049"
        };
        for (const std::string& id : tamperedList) {
            const Certificate* orig = store.search(id);
            if (orig != nullptr) {
                simulateTampering(id, orig->holderName + " [EDITED]");
            }
        }
    }

    // Accessors for menu actions & test suite
    const CertificateHashTable& getStore() const { return store; }
    CertificateHashTable& getStoreMutable() { return store; }
    const MerkleTree& getMerkleTree() const { return merkleTree; }
    const RevocationSet& getRevocationSet() const { return revocationSet; }
    const TrustGraph& getTrustGraph() const { return trustGraph; }
    TrustGraph& getTrustGraphMutable() { return trustGraph; }
    const CertificateIndex& getIndex() const { return index; }
    const AuditLog& getAuditLog() const { return auditLog; }
    AuditLog& getAuditLogMutable() { return auditLog; }
    const std::string& getTrustedMerkleRoot() const { return trustedMerkleRoot; }
};

// ============================================================================
// Automated Validation Test Suite (TC-01 through TC-05 from Table 6)
// ============================================================================
bool runValidationTestSuite(bool verbose = true) {
    if (verbose) {
        std::cout << "\n====================================================================\n";
        std::cout << "  AUTOMATED VALIDATION TEST SUITE (TC-01 to TC-05 — Table 6)\n";
        std::cout << "====================================================================\n";
    }

    // Sanity check: NIST FIPS 180-4 SHA-256 test vector
    bool shaOk = (SHA256::hash("abc") ==
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    CertificationSystem sys;
    sys.loadSampleDataset();

    // ------------------------------------------------------------------------
    // TC-01: Module 1 — Hash Table & Fingerprint (50 certs, collisions, reproducibility)
    // ------------------------------------------------------------------------
    bool tc01 = true;
    int retrievedCount = 0;
    for (int i = 1; i <= 50; ++i) {
        std::ostringstream oss;
        oss << "CRT-" << std::setw(4) << std::setfill('0') << i;
        if (sys.getStore().search(oss.str()) != nullptr) {
            ++retrievedCount;
        }
    }
    bool hasCollisions = sys.getStore().collisionBuckets() > 0;

    // Test normalisation reproducibility (extra spaces & different casing)
    Certificate c1{"CRT-TEST", "  Shrijan   Yadav  ", " i2 ", "2026-11-26", "", CertStatus::Valid};
    Certificate c2{"crt-test", "shrijan yadav", "I2", "2026-11-26", "", CertStatus::Valid};
    bool normReproducible = (computeCertificateFingerprint(c1) == computeCertificateFingerprint(c2));

    // Avalanche check: single-character edit produces a completely different digest
    Certificate c3{"CRT-TEST", "Shrijan Yadaa", "I2", "2026-11-26", "", CertStatus::Valid};
    bool tamperChangesHash = (computeCertificateFingerprint(c1) != computeCertificateFingerprint(c3));

    tc01 = shaOk && (retrievedCount == 50) && (sys.getStore().size() == 50) &&
           hasCollisions && normReproducible && tamperChangesHash;

    // ------------------------------------------------------------------------
    // TC-02: Module 2 — Merkle Tree (50 leaves, 8 tampered, 42 unaltered, 6-hash proof)
    // ------------------------------------------------------------------------
    int merkleValidCount = 0;
    int merkleTamperedCount = 0;
    auto allCerts = sys.getStore().getAllSorted();
    for (const auto& cert : allCerts) {
        std::string recomputed = computeCertificateFingerprint(cert);
        auto proof = sys.getMerkleTree().generateProof(cert.certId);
        bool ok = MerkleTree::verifyProof(recomputed, proof, sys.getTrustedMerkleRoot());
        if (ok) ++merkleValidCount;
        else ++merkleTamperedCount;
    }
    bool tc02 = (sys.getMerkleTree().getLeafCount() == 50) &&
                (sys.getMerkleTree().getInternalHashCount() == 52) &&
                (sys.getMerkleTree().getProofLength() == 6) &&
                (merkleTamperedCount == 8) &&
                (merkleValidCount == 42);

    // ------------------------------------------------------------------------
    // TC-03: Module 3 — Revocation Set (6 revoked rejected early before Merkle)
    // ------------------------------------------------------------------------
    int validTotal = 0, revokedEarlyTotal = 0, tamperedTotal = 0;
    for (const auto& cert : allCerts) {
        auto rep = sys.verifyCertificate(cert.certId, true);
        if (rep.outcome == VerificationOutcome::Valid) {
            ++validTotal;
        } else if (rep.outcome == VerificationOutcome::Revoked && !rep.merkleChecked) {
            ++revokedEarlyTotal;
        } else if (rep.outcome == VerificationOutcome::Tampered && rep.merkleChecked) {
            ++tamperedTotal;
        }
    }
    // Check Table 3 specific IDs
    auto r07 = sys.verifyCertificate("CRT-0007", false);
    auto r19 = sys.verifyCertificate("CRT-0019", false);
    auto r23 = sys.verifyCertificate("CRT-0023", false);
    auto r31 = sys.verifyCertificate("CRT-0031", false);

    bool tc03 = (revokedEarlyTotal == 6) &&
                (tamperedTotal == 8) &&
                (validTotal == 36) &&
                (r07.outcome == VerificationOutcome::Revoked && !r07.merkleChecked) &&
                (r19.outcome == VerificationOutcome::Revoked && !r19.merkleChecked) &&
                (r23.outcome == VerificationOutcome::Valid && r23.merkleChecked) &&
                (r31.outcome == VerificationOutcome::Tampered && r31.merkleChecked);

    // ------------------------------------------------------------------------
    // TC-04: Module 4 — Accreditation Graph, DFS & Kahn's Cycle Detection
    // ------------------------------------------------------------------------
    const auto& graph = sys.getTrustGraph();
    bool allFiveTrusted = true;
    for (const char* inst : {"I1", "I2", "I3", "I4", "I5"}) {
        auto tr = graph.verifyTrustDFS(inst);
        if (!tr.trusted || tr.hops != 2) allFiveTrusted = false;
    }
    auto i5Paths = graph.findAllTrustChains("I5");
    auto forgedCheck = graph.verifyTrustDFS("Forged-X");

    // Verify Kahn's cycle check blocks a circular accreditation edge
    TrustGraph cycleTestGraph = graph;
    bool cyclicEdgeRejected = !cycleTestGraph.addAccreditation("Root Authority", "I1", true);

    bool tc04 = (graph.vertexCount() == 8) &&
                (graph.edgeCount() == 8) &&
                graph.isAcyclic() &&
                allFiveTrusted &&
                (i5Paths.size() == 2) &&
                !forgedCheck.trusted &&
                cyclicEdgeRejected;

    // ------------------------------------------------------------------------
    // TC-05: Module 5 — Trie, Institution Index, Date Range, Audit Chain Tamper Check
    // ------------------------------------------------------------------------
    auto shriMatches = sys.getIndex().searchByNamePrefix("Shri");
    auto i2Matches = sys.getIndex().searchByInstitution("I2");
    auto combinedMatches = sys.getIndex().combinedSearch(
        sys.getStore(), "Shri", "I2", "2026-01-01", "2026-12-31", "Valid");

    bool auditIntactBefore = sys.getAuditLog().verifyChain();
    // Manually edit entry #1 to simulate audit log tampering
    sys.getAuditLogMutable().tamperEntry(1, "FORGED AUDIT ENTRY");
    int brokenIdx = -1;
    bool auditDetectsTamper = (!sys.getAuditLog().verifyChain(&brokenIdx)) && (brokenIdx == 1);

    bool tc05 = (shriMatches.size() >= 4) &&
                (i2Matches.size() == 10) &&
                (!combinedMatches.empty() && combinedMatches[0].certId == "CRT-0002") &&
                auditIntactBefore &&
                auditDetectsTamper;

    if (verbose) {
        auto printRow = [](const std::string& id, const std::string& mod,
                           const std::string& detail, bool passed) {
            std::cout << std::left << std::setw(8) << id
                      << std::setw(28) << mod
                      << std::setw(42) << detail
                      << (passed ? "[PASSED]" : "[FAILED]") << "\n";
        };
        std::cout << std::left << std::setw(8) << "Test ID"
                  << std::setw(28) << "Module(s) Tested"
                  << std::setw(42) << "Observed Result"
                  << "Status\n";
        std::cout << std::string(86, '-') << "\n";
        printRow("TC-01", "Module 1 (Hash Table)",
                 "50/50 retrieved; " + std::to_string(sys.getStore().collisionBuckets()) + " collision buckets",
                 tc01);
        printRow("TC-02", "Module 2 (Merkle Tree)",
                 "8 tampered, 42 valid; proof=6 hashes",
                 tc02);
        printRow("TC-03", "Module 3 (Revocation Set)",
                 "6 revoked early; 36 valid; 8 tampered",
                 tc03);
        printRow("TC-04", "Module 4 (Trust Graph)",
                 "5 trusted (I5: 2 paths); Forged-X denied",
                 tc04);
        printRow("TC-05", "Module 5 (Index & Audit)",
                 "Trie/Date/Inst ok; tamper @ entry #" + std::to_string(brokenIdx),
                 tc05);
        std::cout << std::string(86, '-') << "\n";
        bool allPassed = tc01 && tc02 && tc03 && tc04 && tc05;
        std::cout << "Overall Validation Result: "
                  << (allPassed ? "ALL 5 TEST CASES PASSED" : "SOME TESTS FAILED") << "\n";
    }

    return tc01 && tc02 && tc03 && tc04 && tc05;
}

// ============================================================================
// Interactive Console Helpers
// ============================================================================
static std::string readLineTrimmed(const std::string& prompt) {
    std::cout << prompt;
    std::string line;
    std::getline(std::cin, line);
    size_t start = line.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = line.find_last_not_of(" \t\r\n");
    return line.substr(start, end - start + 1);
}

static void printCertificatesTable(const std::vector<Certificate>& certs) {
    if (certs.empty()) {
        std::cout << "No matching certificates found.\n";
        return;
    }
    std::cout << "\n" << std::left
              << std::setw(12) << "Cert ID"
              << std::setw(22) << "Holder Name"
              << std::setw(8)  << "Inst"
              << std::setw(14) << "Issue Date"
              << std::setw(12) << "Status"
              << "SHA-256 Digest (prefix)\n";
    std::cout << std::string(86, '-') << "\n";
    for (const auto& c : certs) {
        std::cout << std::left
                  << std::setw(12) << c.certId
                  << std::setw(22) << c.holderName.substr(0, 20)
                  << std::setw(8)  << c.institutionId
                  << std::setw(14) << c.issueDate
                  << std::setw(12) << statusToString(c.status)
                  << c.hashValue.substr(0, 16) << "...\n";
    }
    std::cout << "Total matched: " << certs.size() << "\n";
}

static void printMenu() {
    std::cout << "\n====================================================================\n";
    std::cout << "  DIGITAL CERTIFICATION VERIFICATION & MANAGEMENT SYSTEM (BCSE0401)\n";
    std::cout << "====================================================================\n";
    std::cout << "  1. Issue a New Certificate\n";
    std::cout << "  2. Verify Certificate by ID (Full 5-Step Pipeline)\n";
    std::cout << "  3. Batch Verify All Certificates (Summary Report)\n";
    std::cout << "  4. Revoke / Reinstate a Certificate\n";
    std::cout << "  5. Inspect Merkle Tree & Generate Proof for Certificate\n";
    std::cout << "  6. Chain-of-Trust Graph Tools (DFS, All Paths, Dependents, DAG)\n";
    std::cout << "  7. Search & Filter Certificates (Trie, Institution, Date, Combined)\n";
    std::cout << "  8. View & Verify Hash-Chained Audit Trail\n";
    std::cout << "  9. Hash Table Analytics (Load Factor, Collisions vs Linear Scan)\n";
    std::cout << " 10. Run Automated Validation Test Suite (TC-01 to TC-05)\n";
    std::cout << "  0. Exit\n";
    std::cout << "--------------------------------------------------------------------\n";
}

int main(int argc, char* argv[]) {
    if (argc > 1) {
        std::string arg = argv[1];
        if (arg == "--test" || arg == "--run-tests") {
            bool ok = runValidationTestSuite(true);
            return ok ? 0 : 1;
        }
    }

    CertificationSystem system;
    system.loadSampleDataset();

    std::cout << "Loaded 50-certificate validation dataset (36 Valid, 8 Tampered, 6 Revoked).\n";
    std::cout << "Trusted Merkle Root: " << system.getTrustedMerkleRoot().substr(0, 24) << "...\n";

    while (true) {
        printMenu();
        std::string choiceStr = readLineTrimmed("Select an option (0-10): ");
        if (choiceStr.empty() && std::cin.eof()) break;

        int choice = -1;
        try {
            choice = std::stoi(choiceStr);
        } catch (...) {
            std::cout << "Invalid choice. Please enter a number from 0 to 10.\n";
            continue;
        }

        if (choice == 0) {
            std::cout << "Exiting Digital Certification Verification and Management System.\n";
            break;
        }

        switch (choice) {
            case 1: {
                std::string id = readLineTrimmed("Certificate ID (e.g., CRT-0051): ");
                std::string name = readLineTrimmed("Holder Name: ");
                std::string inst = readLineTrimmed("Institution ID (I1..I5): ");
                std::string date = readLineTrimmed("Issue Date (YYYY-MM-DD): ");
                if (id.empty() || name.empty() || inst.empty() || date.empty()) {
                    std::cout << "All fields are required.\n";
                    break;
                }
                if (system.issueCertificate(id, name, inst, date, true, true)) {
                    const Certificate* c = system.getStore().search(id);
                    std::cout << "Certificate " << id << " issued successfully.\n";
                    std::cout << "SHA-256 Fingerprint : " << c->hashValue << "\n";
                    std::cout << "Updated Merkle Root : " << system.getTrustedMerkleRoot() << "\n";
                } else {
                    std::cout << "Error: Certificate ID '" << id << "' already exists.\n";
                }
                break;
            }
            case 2: {
                std::string id = readLineTrimmed("Enter Certificate ID (e.g., CRT-0007, CRT-0023, CRT-0031): ");
                auto rep = system.verifyCertificate(id, true);
                std::cout << "\n--- Verification Trace for " << id << " ---\n";
                std::cout << "1. Hash Table Lookup : "
                          << (rep.outcome == VerificationOutcome::NotFound ? "Not Found" : "Found")
                          << " (" << rep.hashProbes << " probe(s))\n";
                if (rep.revocationChecked) {
                    std::cout << "2. Revocation Check  : "
                              << (rep.outcome == VerificationOutcome::Revoked ? "REVOKED (Stopped Early)" : "Not Revoked")
                              << "\n";
                }
                if (rep.merkleChecked) {
                    std::cout << "3. Merkle Proof Check: "
                              << (rep.outcome == VerificationOutcome::Tampered ? "ROOT MISMATCH (Tampered)" : "Root Matches")
                              << " (" << rep.proofHashesUsed << " sibling hashes)\n";
                }
                if (rep.trustChecked) {
                    std::cout << "4. Chain of Trust    : "
                              << (rep.outcome == VerificationOutcome::Valid ? "TRUSTED" : "UNTRUSTED")
                              << "\n";
                }
                std::cout << "5. Final Decision    : " << rep.message << "\n";
                break;
            }
            case 3: {
                auto all = system.getStore().getAllSorted();
                int valid = 0, revoked = 0, tampered = 0, untrusted = 0;
                for (const auto& c : all) {
                    auto rep = system.verifyCertificate(c.certId, false);
                    if (rep.outcome == VerificationOutcome::Valid) ++valid;
                    else if (rep.outcome == VerificationOutcome::Revoked) ++revoked;
                    else if (rep.outcome == VerificationOutcome::Tampered) ++tampered;
                    else if (rep.outcome == VerificationOutcome::Untrusted) ++untrusted;
                }
                std::cout << "\n--- Batch Verification Summary (" << all.size() << " certificates) ---\n";
                std::cout << "Verified (Valid)        : " << valid << "\n";
                std::cout << "Rejected (Revoked)      : " << revoked << " (stopped at O(1) hash set)\n";
                std::cout << "Flagged  (Tampered)     : " << tampered << " (caught by "
                          << system.getMerkleTree().getProofLength() << "-hash Merkle proof)\n";
                std::cout << "Rejected (Untrusted)    : " << untrusted << "\n";
                break;
            }
            case 4: {
                std::string action = readLineTrimmed("Enter 'R' to Revoke or 'U' to Reinstate: ");
                std::string id = readLineTrimmed("Certificate ID: ");
                if (action == "R" || action == "r") {
                    std::string reason = readLineTrimmed("Reason: ");
                    if (reason.empty()) reason = "Withdrawn by registrar";
                    if (system.revokeCertificate(id, reason)) {
                        std::cout << "Certificate " << id << " revoked and logged.\n";
                    } else {
                        std::cout << "Certificate ID not found.\n";
                    }
                } else if (action == "U" || action == "u") {
                    if (system.reinstateCertificate(id)) {
                        std::cout << "Certificate " << id << " reinstated and logged.\n";
                    } else {
                        std::cout << "Certificate not found or not currently revoked.\n";
                    }
                } else {
                    std::cout << "Unknown sub-option.\n";
                }
                break;
            }
            case 5: {
                system.getMerkleTree().printTreeSummary(std::cout);
                std::string id = readLineTrimmed("\nEnter Certificate ID to inspect proof (or press Enter to skip): ");
                if (!id.empty()) {
                    const Certificate* cert = system.getStore().search(id);
                    if (!cert) {
                        std::cout << "Certificate ID not found.\n";
                    } else {
                        auto proof = system.getMerkleTree().generateProof(id);
                        std::cout << "\nMerkle Proof for " << id << " (" << proof.size() << " hashes):\n";
                        for (size_t i = 0; i < proof.size(); ++i) {
                            std::cout << "  Level " << i << " [" << (proof[i].isLeftSibling ? "L" : "R")
                                      << "]: " << proof[i].siblingHash << "\n";
                        }
                        std::string recomputed = computeCertificateFingerprint(*cert);
                        bool ok = MerkleTree::verifyProof(recomputed, proof, system.getTrustedMerkleRoot());
                        std::cout << "Proof Verification: " << (ok ? "MATCHES TRUSTED ROOT" : "ROOT MISMATCH (TAMPERED)") << "\n";
                    }
                }
                break;
            }
            case 6: {
                system.getTrustGraph().printGraph(std::cout);
                std::string inst = readLineTrimmed("\nEnter Institution ID to trace (e.g., I1, I5, Forged-X): ");
                if (!inst.empty()) {
                    auto dfsRes = system.getTrustGraph().verifyTrustDFS(inst);
                    if (dfsRes.trusted) {
                        std::cout << "DFS Result : TRUSTED (" << dfsRes.hops << " hops)\n";
                        auto allPaths = system.getTrustGraph().findAllTrustChains(inst);
                        std::cout << "Valid Path(s) to Root Authority (" << allPaths.size() << "):\n";
                        for (const auto& p : allPaths) {
                            std::cout << "  * " << TrustGraph::formatChain(p) << "\n";
                        }
                    } else {
                        std::cout << "DFS Result : REJECTED (no accreditation path to Root Authority)\n";
                    }
                }
                std::string board = readLineTrimmed("Inspect dependents of an authority (e.g., State Education Board, or Enter to skip): ");
                if (!board.empty()) {
                    auto deps = system.getTrustGraph().getDependentInstitutions(board);
                    std::cout << "Dependent institutions (" << deps.size() << "): ";
                    for (size_t i = 0; i < deps.size(); ++i) {
                        if (i > 0) std::cout << ", ";
                        std::cout << deps[i];
                    }
                    std::cout << "\n";
                }
                break;
            }
            case 7: {
                std::cout << "\nLeave any field blank to skip that filter.\n";
                std::string prefix = readLineTrimmed("Holder Name Prefix (Trie, e.g., Shri): ");
                std::string inst = readLineTrimmed("Institution ID (Hash Index, e.g., I2): ");
                std::string startDate = readLineTrimmed("Start Date (YYYY-MM-DD, e.g., 2026-01-01): ");
                std::string endDate = readLineTrimmed("End Date (YYYY-MM-DD, e.g., 2026-12-31): ");
                std::string status = readLineTrimmed("Status (Valid / Revoked / Tampered / All): ");
                auto results = system.getIndex().combinedSearch(
                    system.getStore(), prefix, inst, startDate, endDate, status);
                printCertificatesTable(results);
                break;
            }
            case 8: {
                system.getAuditLog().printRecent(std::cout, 20);
                break;
            }
            case 9: {
                system.getStore().printAnalytics(std::cout);
                break;
            }
            case 10: {
                runValidationTestSuite(true);
                break;
            }
            default:
                std::cout << "Invalid choice. Please select between 0 and 10.\n";
        }
    }
    return 0;
}
