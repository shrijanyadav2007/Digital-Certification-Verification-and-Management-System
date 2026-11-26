#ifndef AUDIT_INDEX_H
#define AUDIT_INDEX_H

#include "hash_store.h"
#include <algorithm>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ============================================================================
// Module 5: Advanced Indexing, Search and Audit Trail
//   - Trie for holder-name prefix search: O(L + k)
//   - Hash Index for institution-wise certificate batch lookup: O(1)
//   - Ordered Map (Red-Black Tree) for issue-date range queries: O(log n + k)
//   - Combined multi-criteria registrar query starting from smallest candidate list
//   - Append-only Hash-Chained Audit Log: O(1) append, O(n) tamper verification
// ============================================================================

class NameTrie {
private:
    struct TrieNode {
        std::unordered_map<char, std::unique_ptr<TrieNode>> children;
        std::vector<std::string> certIds;
    };

    std::unique_ptr<TrieNode> root;

    void collectSubtree(const TrieNode* node, std::vector<std::string>& results) const {
        if (node == nullptr) return;
        for (const std::string& id : node->certIds) {
            results.push_back(id);
        }
        // Sort child keys so returned results are deterministic.
        std::vector<char> keys;
        keys.reserve(node->children.size());
        for (const auto& kv : node->children) {
            keys.push_back(kv.first);
        }
        std::sort(keys.begin(), keys.end());
        for (char c : keys) {
            collectSubtree(node->children.at(c).get(), results);
        }
    }

public:
    NameTrie() : root(std::make_unique<TrieNode>()) {}

    void clear() {
        root = std::make_unique<TrieNode>();
    }

    void insert(const std::string& holderName, const std::string& certId) {
        std::string key = normalizeField(holderName);
        TrieNode* curr = root.get();
        for (char c : key) {
            auto& child = curr->children[c];
            if (!child) {
                child = std::make_unique<TrieNode>();
            }
            curr = child.get();
        }
        if (std::find(curr->certIds.begin(), curr->certIds.end(), certId) == curr->certIds.end()) {
            curr->certIds.push_back(certId);
        }
    }

    void remove(const std::string& holderName, const std::string& certId) {
        std::string key = normalizeField(holderName);
        TrieNode* curr = root.get();
        for (char c : key) {
            auto it = curr->children.find(c);
            if (it == curr->children.end()) return;
            curr = it->second.get();
        }
        auto& ids = curr->certIds;
        ids.erase(std::remove(ids.begin(), ids.end(), certId), ids.end());
    }

    // Walks L characters of the prefix, then collects k matching Certificate IDs: O(L + k).
    std::vector<std::string> searchPrefix(const std::string& prefix) const {
        std::string key = normalizeField(prefix);
        const TrieNode* curr = root.get();
        for (char c : key) {
            auto it = curr->children.find(c);
            if (it == curr->children.end()) {
                return {};
            }
            curr = it->second.get();
        }
        std::vector<std::string> results;
        collectSubtree(curr, results);
        return results;
    }
};

class CertificateIndex {
private:
    NameTrie nameTrie;
    std::unordered_map<std::string, std::vector<std::string>> institutionIndex;
    std::map<std::string, std::vector<std::string>> dateIndex; // Red-Black Tree

    static void pushUnique(std::vector<std::string>& vec, const std::string& id) {
        if (std::find(vec.begin(), vec.end(), id) == vec.end()) {
            vec.push_back(id);
        }
    }

    static void eraseId(std::vector<std::string>& vec, const std::string& id) {
        vec.erase(std::remove(vec.begin(), vec.end(), id), vec.end());
    }

public:
    void clear() {
        nameTrie.clear();
        institutionIndex.clear();
        dateIndex.clear();
    }

    void indexCertificate(const Certificate& cert) {
        nameTrie.insert(cert.holderName, cert.certId);
        pushUnique(institutionIndex[cert.institutionId], cert.certId);
        pushUnique(dateIndex[cert.issueDate], cert.certId);
    }

    void removeCertificate(const Certificate& cert) {
        nameTrie.remove(cert.holderName, cert.certId);
        auto instIt = institutionIndex.find(cert.institutionId);
        if (instIt != institutionIndex.end()) {
            eraseId(instIt->second, cert.certId);
        }
        auto dateIt = dateIndex.find(cert.issueDate);
        if (dateIt != dateIndex.end()) {
            eraseId(dateIt->second, cert.certId);
            if (dateIt->second.empty()) {
                dateIndex.erase(dateIt);
            }
        }
    }

    // Trie prefix search: O(L + k)
    std::vector<std::string> searchByNamePrefix(const std::string& prefix) const {
        return nameTrie.searchPrefix(prefix);
    }

    // Hash index lookup: O(1) to reach institution's batch
    std::vector<std::string> searchByInstitution(const std::string& institutionId) const {
        auto it = institutionIndex.find(institutionId);
        if (it == institutionIndex.end()) return {};
        return it->second;
    }

    // Red-Black Tree range query: O(log n + k)
    std::vector<std::string> searchByDateRange(const std::string& startDate,
                                               const std::string& endDate) const {
        std::vector<std::string> results;
        auto itLow = dateIndex.lower_bound(startDate);
        auto itHigh = dateIndex.upper_bound(endDate);
        for (auto it = itLow; it != itHigh; ++it) {
            for (const std::string& id : it->second) {
                results.push_back(id);
            }
        }
        return results;
    }

    // Combined registrar filter: intersects candidate lists starting from the smallest,
    // then applies status filtering last. Pass empty strings for unused filters.
    std::vector<Certificate> combinedSearch(const CertificateHashTable& store,
                                            const std::string& namePrefix,
                                            const std::string& institutionId,
                                            const std::string& startDate,
                                            const std::string& endDate,
                                            const std::string& statusFilter) const {
        std::vector<std::vector<std::string>> candidateLists;

        if (!namePrefix.empty()) {
            candidateLists.push_back(searchByNamePrefix(namePrefix));
        }
        if (!institutionId.empty()) {
            candidateLists.push_back(searchByInstitution(institutionId));
        }
        if (!startDate.empty() || !endDate.empty()) {
            std::string lo = startDate.empty() ? "0000-01-01" : startDate;
            std::string hi = endDate.empty() ? "9999-12-31" : endDate;
            candidateLists.push_back(searchByDateRange(lo, hi));
        }

        std::vector<std::string> matchedIds;
        if (candidateLists.empty()) {
            for (const auto& cert : store.getAllSorted()) {
                matchedIds.push_back(cert.certId);
            }
        } else {
            // Start from the smallest candidate list to minimise intersection work.
            std::sort(candidateLists.begin(), candidateLists.end(),
                      [](const auto& a, const auto& b) { return a.size() < b.size(); });

            matchedIds = candidateLists[0];
            for (size_t i = 1; i < candidateLists.size() && !matchedIds.empty(); ++i) {
                std::unordered_set<std::string> lookup(candidateLists[i].begin(),
                                                       candidateLists[i].end());
                std::vector<std::string> next;
                for (const std::string& id : matchedIds) {
                    if (lookup.find(id) != lookup.end()) {
                        next.push_back(id);
                    }
                }
                matchedIds = std::move(next);
            }
        }

        std::sort(matchedIds.begin(), matchedIds.end());
        std::string normStatus = normalizeField(statusFilter);

        std::vector<Certificate> results;
        for (const std::string& id : matchedIds) {
            const Certificate* cert = store.search(id);
            if (cert == nullptr) continue;
            if (!normStatus.empty() && normStatus != "all") {
                if (normalizeField(statusToString(cert->status)) != normStatus) {
                    continue;
                }
            }
            results.push_back(*cert);
        }
        return results;
    }
};

struct AuditEntry {
    size_t index = 0;
    std::string timestamp;
    std::string action;
    std::string certId;
    std::string details;
    std::string prevHash;
    std::string entryHash;
};

class AuditLog {
private:
    std::vector<AuditEntry> entries;

    static std::string currentTimestamp() {
        std::time_t now = std::time(nullptr);
        std::tm tmBuf{};
#if defined(_WIN32)
        localtime_s(&tmBuf, &now);
#else
        localtime_r(&now, &tmBuf);
#endif
        std::ostringstream oss;
        oss << std::put_time(&tmBuf, "%Y-%m-%d %H:%M:%S");
        return oss.str();
    }

    static std::string computeEntryHash(const AuditEntry& e) {
        std::string payload = std::to_string(e.index) + "|" +
                              e.timestamp + "|" +
                              e.action + "|" +
                              e.certId + "|" +
                              e.details + "|" +
                              e.prevHash;
        return SHA256::hash(payload);
    }

public:
    void clear() {
        entries.clear();
    }

    // Appends a new tamper-evident audit entry in O(1) time.
    void append(const std::string& action,
                const std::string& certId,
                const std::string& details) {
        AuditEntry entry;
        entry.index = entries.size();
        entry.timestamp = currentTimestamp();
        entry.action = action;
        entry.certId = certId;
        entry.details = details;
        entry.prevHash = entries.empty() ? std::string(64, '0') : entries.back().entryHash;
        entry.entryHash = computeEntryHash(entry);
        entries.push_back(std::move(entry));
    }

    // Verifies the entire hash chain in O(n) time.
    // Returns false and writes the first broken index if any entry was edited or deleted.
    bool verifyChain(int* brokenIndexOut = nullptr) const {
        std::string expectedPrev(64, '0');
        for (size_t i = 0; i < entries.size(); ++i) {
            const AuditEntry& e = entries[i];
            if (e.index != i || e.prevHash != expectedPrev) {
                if (brokenIndexOut) *brokenIndexOut = static_cast<int>(i);
                return false;
            }
            if (computeEntryHash(e) != e.entryHash) {
                if (brokenIndexOut) *brokenIndexOut = static_cast<int>(i);
                return false;
            }
            expectedPrev = e.entryHash;
        }
        if (brokenIndexOut) *brokenIndexOut = -1;
        return true;
    }

    // Simulates an unauthorised edit to an existing audit entry (used in TC-05).
    bool tamperEntry(size_t idx, const std::string& fakeDetails) {
        if (idx >= entries.size()) return false;
        entries[idx].details = fakeDetails;
        return true;
    }

    size_t size() const { return entries.size(); }

    const std::vector<AuditEntry>& getEntries() const { return entries; }

    void printRecent(std::ostream& os = std::cout, size_t maxCount = 15) const {
        os << "\n--- Module 5: Hash-Chained Audit Log (" << entries.size() << " entries) ---\n";
        if (entries.empty()) {
            os << "No audit entries recorded yet.\n";
            return;
        }
        size_t start = entries.size() > maxCount ? entries.size() - maxCount : 0;
        for (size_t i = start; i < entries.size(); ++i) {
            const auto& e = entries[i];
            os << "[" << std::setw(3) << e.index << "] " << e.timestamp
               << " | " << std::left << std::setw(16) << e.action
               << " | " << std::setw(10) << e.certId
               << " | " << e.details
               << " | hash=" << e.entryHash.substr(0, 12) << "...\n";
        }
        int brokenIdx = -1;
        bool intact = verifyChain(&brokenIdx);
        os << "Audit Chain Integrity: "
           << (intact ? "INTACT (all links verified)"
                      : ("BROKEN at entry #" + std::to_string(brokenIdx)))
           << "\n";
    }
};

#endif // AUDIT_INDEX_H
