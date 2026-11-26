#ifndef HASH_STORE_H
#define HASH_STORE_H

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

// ============================================================================
// Module 1: Hashing and Hash Tables
//   - Standards-compliant SHA-256 cryptographic fingerprint routine (FIPS 180-4)
//   - Field normalisation to prevent whitespace/case false mismatches
//   - Chained Hash Table keyed by Certificate ID (default 53 buckets)
// ============================================================================

class SHA256 {
public:
    static std::string hash(const std::string& input) {
        SHA256 ctx;
        ctx.update(reinterpret_cast<const uint8_t*>(input.data()), input.size());
        return ctx.finalize();
    }

private:
    uint32_t state[8];
    uint64_t bitCount;
    uint8_t buffer[64];
    size_t bufferLen;

    static constexpr uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    SHA256() : bitCount(0), bufferLen(0) {
        state[0] = 0x6a09e667;
        state[1] = 0xbb67ae85;
        state[2] = 0x3c6ef372;
        state[3] = 0xa54ff53a;
        state[4] = 0x510e527f;
        state[5] = 0x9b05688c;
        state[6] = 0x1f83d9ab;
        state[7] = 0x5be0cd19;
    }

    static inline uint32_t rotr(uint32_t x, uint32_t n) {
        return (x >> n) | (x << (32 - n));
    }

    void transform(const uint8_t block[64]) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buffer[bufferLen++] = data[i];
            if (bufferLen == 64) {
                transform(buffer);
                bitCount += 512;
                bufferLen = 0;
            }
        }
    }

    std::string finalize() {
        uint64_t totalBits = bitCount + static_cast<uint64_t>(bufferLen) * 8;
        buffer[bufferLen++] = 0x80;

        if (bufferLen > 56) {
            while (bufferLen < 64) buffer[bufferLen++] = 0x00;
            transform(buffer);
            bufferLen = 0;
        }
        while (bufferLen < 56) buffer[bufferLen++] = 0x00;

        for (int i = 7; i >= 0; --i) {
            buffer[bufferLen++] = static_cast<uint8_t>((totalBits >> (i * 8)) & 0xFF);
        }
        transform(buffer);

        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i = 0; i < 8; ++i) {
            oss << std::setw(8) << state[i];
        }
        return oss.str();
    }
};

constexpr uint32_t SHA256::K[64];

// Trims leading/trailing whitespace, collapses internal whitespace, and converts to lowercase.
inline std::string normalizeField(const std::string& raw) {
    std::string result;
    result.reserve(raw.size());
    bool inSpace = true;
    for (unsigned char ch : raw) {
        if (std::isspace(ch)) {
            if (!inSpace) {
                result.push_back(' ');
                inSpace = true;
            }
        } else {
            result.push_back(static_cast<char>(std::tolower(ch)));
            inSpace = false;
        }
    }
    if (!result.empty() && result.back() == ' ') {
        result.pop_back();
    }
    return result;
}

enum class CertStatus {
    Valid,
    Revoked,
    Tampered
};

inline std::string statusToString(CertStatus status) {
    switch (status) {
        case CertStatus::Valid:    return "Valid";
        case CertStatus::Revoked:  return "Revoked";
        case CertStatus::Tampered: return "Tampered";
    }
    return "Unknown";
}

// Six-field certificate record schema matching Section 7 of the report.
struct Certificate {
    std::string certId;        // Unique Certificate ID (e.g., CRT-0001)
    std::string holderName;    // Holder full name
    std::string institutionId; // Issuing Institution ID (e.g., I1..I5)
    std::string issueDate;     // YYYY-MM-DD
    std::string hashValue;     // 64-character hex SHA-256 fingerprint
    CertStatus status = CertStatus::Valid;
};

// Computes the SHA-256 fingerprint from the normalised core fields (never from hashValue or status).
inline std::string computeCertificateFingerprint(const Certificate& cert) {
    std::string canonical = normalizeField(cert.certId) + "|" +
                            normalizeField(cert.holderName) + "|" +
                            normalizeField(cert.institutionId) + "|" +
                            normalizeField(cert.issueDate);
    return SHA256::hash(canonical);
}

// Chained Hash Table for O(1) average insert, search, and delete by Certificate ID.
class CertificateHashTable {
private:
    struct Node {
        Certificate data;
        Node* next;
        explicit Node(const Certificate& cert, Node* nxt = nullptr)
            : data(cert), next(nxt) {}
    };

    std::vector<Node*> buckets;
    size_t tableSize;
    size_t recordCount;

    // Polynomial rolling hash over the Certificate ID string.
    size_t hashKey(const std::string& certId) const {
        unsigned long long h = 0;
        const unsigned long long base = 31;
        for (unsigned char ch : certId) {
            h = (h * base + ch) % tableSize;
        }
        return static_cast<size_t>(h);
    }

public:
    explicit CertificateHashTable(size_t numBuckets = 53)
        : buckets(numBuckets, nullptr), tableSize(numBuckets), recordCount(0) {}

    ~CertificateHashTable() {
        clear();
    }

    CertificateHashTable(const CertificateHashTable&) = delete;
    CertificateHashTable& operator=(const CertificateHashTable&) = delete;

    void clear() {
        for (Node*& head : buckets) {
            while (head != nullptr) {
                Node* temp = head;
                head = head->next;
                delete temp;
            }
        }
        recordCount = 0;
    }

    // Inserts a new certificate at the head of its bucket chain in O(1) average time.
    // Returns true if inserted as new; false if an existing ID was updated.
    bool insert(const Certificate& cert) {
        size_t idx = hashKey(cert.certId);
        Node* curr = buckets[idx];
        while (curr != nullptr) {
            if (curr->data.certId == cert.certId) {
                curr->data = cert;
                return false;
            }
            curr = curr->next;
        }
        buckets[idx] = new Node(cert, buckets[idx]);
        ++recordCount;
        return true;
    }

    // Searches for a certificate by ID in O(1) average time.
    const Certificate* search(const std::string& certId, int* probesOut = nullptr) const {
        size_t idx = hashKey(certId);
        Node* curr = buckets[idx];
        int probes = 0;
        while (curr != nullptr) {
            ++probes;
            if (curr->data.certId == certId) {
                if (probesOut) *probesOut = probes;
                return &(curr->data);
            }
            curr = curr->next;
        }
        if (probesOut) *probesOut = probes;
        return nullptr;
    }

    // Mutable lookup used by status updates or tamper-simulation tests.
    Certificate* searchMutable(const std::string& certId, int* probesOut = nullptr) {
        size_t idx = hashKey(certId);
        Node* curr = buckets[idx];
        int probes = 0;
        while (curr != nullptr) {
            ++probes;
            if (curr->data.certId == certId) {
                if (probesOut) *probesOut = probes;
                return &(curr->data);
            }
            curr = curr->next;
        }
        if (probesOut) *probesOut = probes;
        return nullptr;
    }

    // Unlinks a certificate record from its chain in O(1) average time.
    bool remove(const std::string& certId) {
        size_t idx = hashKey(certId);
        Node* curr = buckets[idx];
        Node* prev = nullptr;
        while (curr != nullptr) {
            if (curr->data.certId == certId) {
                if (prev == nullptr) {
                    buckets[idx] = curr->next;
                } else {
                    prev->next = curr->next;
                }
                delete curr;
                --recordCount;
                return true;
            }
            prev = curr;
            curr = curr->next;
        }
        return false;
    }

    // Returns all stored certificates sorted deterministically by Certificate ID.
    std::vector<Certificate> getAllSorted() const {
        std::vector<Certificate> all;
        all.reserve(recordCount);
        for (const Node* head : buckets) {
            const Node* curr = head;
            while (curr != nullptr) {
                all.push_back(curr->data);
                curr = curr->next;
            }
        }
        std::sort(all.begin(), all.end(), [](const Certificate& a, const Certificate& b) {
            return a.certId < b.certId;
        });
        return all;
    }

    // Baseline O(n) linear scan for empirical comparison against hash-table lookup.
    const Certificate* linearScan(const std::string& certId, int* comparisonsOut = nullptr) const {
        int comparisons = 0;
        for (const Node* head : buckets) {
            const Node* curr = head;
            while (curr != nullptr) {
                ++comparisons;
                if (curr->data.certId == certId) {
                    if (comparisonsOut) *comparisonsOut = comparisons;
                    return &(curr->data);
                }
                curr = curr->next;
            }
        }
        if (comparisonsOut) *comparisonsOut = comparisons;
        return nullptr;
    }

    size_t bucketIndexFor(const std::string& certId) const {
        return hashKey(certId);
    }

    size_t size() const { return recordCount; }
    size_t bucketCount() const { return tableSize; }

    double loadFactor() const {
        return tableSize == 0 ? 0.0 : static_cast<double>(recordCount) / static_cast<double>(tableSize);
    }

    size_t nonEmptyBuckets() const {
        size_t cnt = 0;
        for (const Node* head : buckets) {
            if (head != nullptr) ++cnt;
        }
        return cnt;
    }

    size_t collisionBuckets() const {
        size_t cnt = 0;
        for (const Node* head : buckets) {
            if (head != nullptr && head->next != nullptr) ++cnt;
        }
        return cnt;
    }

    size_t maxChainLength() const {
        size_t maxLen = 0;
        for (const Node* head : buckets) {
            size_t len = 0;
            const Node* curr = head;
            while (curr != nullptr) {
                ++len;
                curr = curr->next;
            }
            if (len > maxLen) maxLen = len;
        }
        return maxLen;
    }

    double averageSearchProbes() const {
        if (recordCount == 0) return 0.0;
        long long totalProbes = 0;
        for (const Node* head : buckets) {
            int depth = 1;
            const Node* curr = head;
            while (curr != nullptr) {
                totalProbes += depth;
                ++depth;
                curr = curr->next;
            }
        }
        return static_cast<double>(totalProbes) / static_cast<double>(recordCount);
    }

    void printAnalytics(std::ostream& os = std::cout) const {
        os << "\n--- Module 1: Hash Table Analytics ---\n";
        os << "Stored Certificates  : " << recordCount << "\n";
        os << "Bucket Count         : " << tableSize << "\n";
        os << "Load Factor (alpha)  : " << std::fixed << std::setprecision(2) << loadFactor() << "\n";
        os << "Non-Empty Buckets    : " << nonEmptyBuckets() << " / " << tableSize << "\n";
        os << "Collision Buckets    : " << collisionBuckets() << " (resolved via chaining)\n";
        os << "Max Chain Length     : " << maxChainLength() << "\n";
        os << "Avg Hash Probes      : " << std::fixed << std::setprecision(2) << averageSearchProbes()
           << " probes/search (O(1) average)\n";
        double linearAvg = recordCount > 0 ? (static_cast<double>(recordCount) + 1.0) / 2.0 : 0.0;
        os << "Linear Scan Baseline : " << std::fixed << std::setprecision(1) << linearAvg
           << " comparisons/search (O(n))\n";
    }
};

#endif // HASH_STORE_H
