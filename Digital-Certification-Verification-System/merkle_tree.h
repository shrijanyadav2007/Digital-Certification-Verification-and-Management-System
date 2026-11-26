#ifndef MERKLE_TREE_H
#define MERKLE_TREE_H

#include "hash_store.h"
#include <iomanip>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

// ============================================================================
// Module 2: Merkle Trees and Tamper Detection
//   - Level-by-level vector storage (sibling = i ^ 1, parent = i / 2)
//   - Domain separation prefixes ("LEAF:" vs "NODE:") and fixed child ordering
//   - Odd-node duplication so every internal parent has two children
//   - O(n) build, O(log n) proof generation and verification
// ============================================================================

struct MerkleProofNode {
    std::string siblingHash;
    bool isLeftSibling; // true if sibling sits on the left, false if on the right
};

class MerkleTree {
private:
    std::vector<std::vector<std::string>> levels;
    std::unordered_map<std::string, size_t> idToLeafIndex;
    std::vector<std::string> leafCertIds;
    size_t internalHashCount = 0;

public:
    static std::string hashLeaf(const std::string& fingerprint) {
        return SHA256::hash("LEAF:" + fingerprint);
    }

    static std::string hashInternal(const std::string& leftHash, const std::string& rightHash) {
        return SHA256::hash("NODE:" + leftHash + "|" + rightHash);
    }

    void clear() {
        levels.clear();
        idToLeafIndex.clear();
        leafCertIds.clear();
        internalHashCount = 0;
    }

    // Builds the Merkle tree over a batch of certificates in O(n) time.
    void build(const std::vector<Certificate>& certs) {
        clear();
        if (certs.empty()) return;

        std::vector<std::string> leaves;
        leaves.reserve(certs.size());
        leafCertIds.reserve(certs.size());

        for (size_t i = 0; i < certs.size(); ++i) {
            leaves.push_back(hashLeaf(certs[i].hashValue));
            idToLeafIndex[certs[i].certId] = i;
            leafCertIds.push_back(certs[i].certId);
        }
        levels.push_back(std::move(leaves));

        while (levels.back().size() > 1) {
            const std::vector<std::string>& current = levels.back();
            std::vector<std::string> nextLevel;
            nextLevel.reserve((current.size() + 1) / 2);

            for (size_t i = 0; i < current.size(); i += 2) {
                const std::string& left = current[i];
                // Duplicate last node when the level has an odd number of nodes.
                const std::string& right = (i + 1 < current.size()) ? current[i + 1] : current[i];
                nextLevel.push_back(hashInternal(left, right));
                ++internalHashCount;
            }
            levels.push_back(std::move(nextLevel));
        }
    }

    bool empty() const {
        return levels.empty();
    }

    std::string getRoot() const {
        if (levels.empty() || levels.back().empty()) return "";
        return levels.back()[0];
    }

    size_t getLeafCount() const {
        return levels.empty() ? 0 : levels[0].size();
    }

    size_t getLevelCount() const {
        return levels.size();
    }

    size_t getProofLength() const {
        return levels.size() > 1 ? levels.size() - 1 : 0;
    }

    size_t getInternalHashCount() const {
        return internalHashCount;
    }

    const std::vector<std::vector<std::string>>& getLevels() const {
        return levels;
    }

    bool contains(const std::string& certId) const {
        return idToLeafIndex.find(certId) != idToLeafIndex.end();
    }

    // Generates a ceil(log2(n))-hash Merkle authentication path for certId in O(log n) time.
    std::vector<MerkleProofNode> generateProof(const std::string& certId) const {
        std::vector<MerkleProofNode> proof;
        auto it = idToLeafIndex.find(certId);
        if (it == idToLeafIndex.end() || levels.size() <= 1) {
            return proof;
        }

        size_t idx = it->second;
        for (size_t lvl = 0; lvl + 1 < levels.size(); ++lvl) {
            const auto& nodes = levels[lvl];
            size_t sibIdx = idx ^ 1;
            if (sibIdx < nodes.size()) {
                bool isLeft = (sibIdx < idx);
                proof.push_back({nodes[sibIdx], isLeft});
            } else {
                // Odd-count last node was paired with a duplicate of itself on the right.
                proof.push_back({nodes[idx], false});
            }
            idx /= 2;
        }
        return proof;
    }

    // Verifies a recomputed certificate fingerprint against a trusted Merkle root in O(log n).
    static bool verifyProof(const std::string& recomputedFingerprint,
                            const std::vector<MerkleProofNode>& proof,
                            const std::string& trustedRoot) {
        if (trustedRoot.empty()) return false;
        std::string current = hashLeaf(recomputedFingerprint);
        for (const auto& step : proof) {
            if (step.isLeftSibling) {
                current = hashInternal(step.siblingHash, current);
            } else {
                current = hashInternal(current, step.siblingHash);
            }
        }
        return current == trustedRoot;
    }

    void printTreeSummary(std::ostream& os = std::cout) const {
        os << "\n--- Module 2: Merkle Tree Structure Summary ---\n";
        if (levels.empty()) {
            os << "Merkle tree is empty.\n";
            return;
        }
        os << std::left << std::setw(18) << "Level"
           << std::setw(10) << "Nodes"
           << std::setw(24) << "Hash Operations"
           << "Odd-Node Handling\n";
        os << std::string(80, '-') << "\n";

        for (size_t l = 0; l < levels.size(); ++l) {
            size_t n = levels[l].size();
            std::string label = "Level " + std::to_string(l);
            if (l == 0) label += " (leaves)";
            else if (l + 1 == levels.size()) label += " (root)";

            std::string ops;
            if (l == 0) ops = std::to_string(n) + " fingerprints";
            else if (l + 1 == levels.size()) ops = "1 root hash";
            else ops = std::to_string(n) + " parent hashes";

            std::string oddNote;
            if (l + 1 == levels.size()) {
                oddNote = std::to_string(internalHashCount) +
                          " internal hashes total; proof length = " +
                          std::to_string(getProofLength());
            } else if (n % 2 == 1) {
                oddNote = std::to_string(n) + " is odd; last node duplicated";
            } else {
                oddNote = "Even count; no duplication needed";
            }

            os << std::left << std::setw(18) << label
               << std::setw(10) << n
               << std::setw(24) << ops
               << oddNote << "\n";
        }
        os << "\nTrusted Merkle Root: " << getRoot() << "\n";
    }
};

#endif // MERKLE_TREE_H
