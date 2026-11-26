#ifndef REVOCATION_SET_H
#define REVOCATION_SET_H

#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ============================================================================
// Module 3: Hash Sets and Revocation Management
//   - Exact hash set of revoked Certificate IDs (zero false positives)
//   - O(1) average insert, remove (reinstate), and membership check
//   - O(r) memory for r revoked credentials
// ============================================================================

class RevocationSet {
private:
    std::unordered_set<std::string> revokedIds;
    std::unordered_map<std::string, std::string> revocationReasons;

public:
    // Revokes a certificate ID in O(1) average time.
    bool revoke(const std::string& certId, const std::string& reason = "Withdrawn by issuing institution") {
        auto res = revokedIds.insert(certId);
        revocationReasons[certId] = reason;
        return res.second;
    }

    // Reinstates a mistakenly revoked certificate in O(1) average time.
    bool reinstate(const std::string& certId) {
        revocationReasons.erase(certId);
        return revokedIds.erase(certId) > 0;
    }

    // Exact membership test in O(1) average time (no false positives).
    bool isRevoked(const std::string& certId) const {
        return revokedIds.find(certId) != revokedIds.end();
    }

    std::string getReason(const std::string& certId) const {
        auto it = revocationReasons.find(certId);
        return it != revocationReasons.end() ? it->second : "";
    }

    size_t size() const {
        return revokedIds.size();
    }

    std::vector<std::string> getAllRevoked() const {
        std::vector<std::string> list(revokedIds.begin(), revokedIds.end());
        std::sort(list.begin(), list.end());
        return list;
    }

    void clear() {
        revokedIds.clear();
        revocationReasons.clear();
    }
};

#endif // REVOCATION_SET_H
