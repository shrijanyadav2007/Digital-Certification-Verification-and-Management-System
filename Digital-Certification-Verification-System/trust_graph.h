#ifndef TRUST_GRAPH_H
#define TRUST_GRAPH_H

#include <algorithm>
#include <iostream>
#include <queue>
#include <stack>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ============================================================================
// Module 4: Graphs and Chain of Trust
//   - Directed Acyclic Graph (DAG) stored as an adjacency list
//   - Iterative DFS with explicit stack and visited set: O(V + E)
//   - BFS for shortest accreditation chain: O(V + E)
//   - Kahn's topological sort cycle detection: O(V + E)
//   - Reverse dependency query to inspect impact of removing an authority
// ============================================================================

struct TrustResult {
    bool trusted = false;
    std::vector<std::string> chain;
    int hops = 0;
};

class TrustGraph {
private:
    std::string rootAuthority;
    std::unordered_set<std::string> vertices;
    std::unordered_map<std::string, std::vector<std::string>> adjList;

    void dfsAllPathsHelper(const std::string& current,
                           std::unordered_set<std::string>& onPath,
                           std::vector<std::string>& path,
                           std::vector<std::vector<std::string>>& results) const {
        if (current == rootAuthority) {
            results.push_back(path);
            return;
        }
        auto it = adjList.find(current);
        if (it == adjList.end()) return;

        for (const std::string& next : it->second) {
            if (onPath.find(next) == onPath.end()) {
                onPath.insert(next);
                path.push_back(next);
                dfsAllPathsHelper(next, onPath, path, results);
                path.pop_back();
                onPath.erase(next);
            }
        }
    }

public:
    explicit TrustGraph(const std::string& root = "Root Authority")
        : rootAuthority(root) {
        addVertex(rootAuthority);
    }

    void clear() {
        vertices.clear();
        adjList.clear();
        addVertex(rootAuthority);
    }

    const std::string& getRootAuthority() const {
        return rootAuthority;
    }

    void addVertex(const std::string& node) {
        vertices.insert(node);
        adjList.emplace(node, std::vector<std::string>{});
    }

    // Adds a directed accreditation edge (institution -> accreditor).
    // When enforceDAG is true, rejects edges that would introduce a cycle via Kahn's check.
    bool addAccreditation(const std::string& institution,
                          const std::string& accreditor,
                          bool enforceDAG = true) {
        addVertex(institution);
        addVertex(accreditor);

        auto& neighbors = adjList[institution];
        if (std::find(neighbors.begin(), neighbors.end(), accreditor) != neighbors.end()) {
            return true; // Edge already exists
        }

        neighbors.push_back(accreditor);
        if (enforceDAG && !isAcyclic()) {
            neighbors.pop_back();
            return false; // Rejected because it creates a circular accreditation
        }
        return true;
    }

    // Removes an accreditation edge (e.g., when an institution loses accreditation).
    bool removeAccreditation(const std::string& institution, const std::string& accreditor) {
        auto it = adjList.find(institution);
        if (it == adjList.end()) return false;
        auto& neighbors = it->second;
        auto pos = std::find(neighbors.begin(), neighbors.end(), accreditor);
        if (pos == neighbors.end()) return false;
        neighbors.erase(pos);
        return true;
    }

    // Kahn's topological ordering algorithm to confirm the graph is a valid DAG in O(V + E).
    bool isAcyclic() const {
        std::unordered_map<std::string, int> inDegree;
        for (const std::string& v : vertices) {
            inDegree[v] = 0;
        }
        for (const auto& kv : adjList) {
            for (const std::string& dest : kv.second) {
                ++inDegree[dest];
            }
        }

        std::queue<std::string> q;
        for (const auto& kv : inDegree) {
            if (kv.second == 0) {
                q.push(kv.first);
            }
        }

        size_t visitedCount = 0;
        while (!q.empty()) {
            std::string curr = q.front();
            q.pop();
            ++visitedCount;

            auto it = adjList.find(curr);
            if (it != adjList.end()) {
                for (const std::string& next : it->second) {
                    if (--inDegree[next] == 0) {
                        q.push(next);
                    }
                }
            }
        }
        return visitedCount == vertices.size();
    }

    // Iterative DFS using an explicit stack and visited set: O(V + E).
    TrustResult verifyTrustDFS(const std::string& institution) const {
        TrustResult result;
        if (vertices.find(institution) == vertices.end()) {
            return result; // Unknown / forged institution
        }
        if (institution == rootAuthority) {
            result.trusted = true;
            result.chain = {rootAuthority};
            result.hops = 0;
            return result;
        }

        std::stack<std::string> st;
        std::unordered_set<std::string> visited;
        std::unordered_map<std::string, std::string> parent;

        st.push(institution);
        visited.insert(institution);

        bool found = false;
        while (!st.empty()) {
            std::string curr = st.top();
            st.pop();

            if (curr == rootAuthority) {
                found = true;
                break;
            }

            auto it = adjList.find(curr);
            if (it != adjList.end()) {
                // Push in reverse so first-added accreditor is explored first.
                const auto& neighbors = it->second;
                for (auto rit = neighbors.rbegin(); rit != neighbors.rend(); ++rit) {
                    if (visited.find(*rit) == visited.end()) {
                        visited.insert(*rit);
                        parent[*rit] = curr;
                        st.push(*rit);
                    }
                }
            }
        }

        if (found) {
            std::string node = rootAuthority;
            while (node != institution) {
                result.chain.push_back(node);
                node = parent[node];
            }
            result.chain.push_back(institution);
            std::reverse(result.chain.begin(), result.chain.end());
            result.trusted = true;
            result.hops = static_cast<int>(result.chain.size()) - 1;
        }
        return result;
    }

    // BFS shortest chain of trust: O(V + E).
    TrustResult verifyTrustBFS(const std::string& institution) const {
        TrustResult result;
        if (vertices.find(institution) == vertices.end()) {
            return result;
        }
        if (institution == rootAuthority) {
            result.trusted = true;
            result.chain = {rootAuthority};
            result.hops = 0;
            return result;
        }

        std::queue<std::string> q;
        std::unordered_set<std::string> visited;
        std::unordered_map<std::string, std::string> parent;

        q.push(institution);
        visited.insert(institution);

        bool found = false;
        while (!q.empty()) {
            std::string curr = q.front();
            q.pop();

            if (curr == rootAuthority) {
                found = true;
                break;
            }

            auto it = adjList.find(curr);
            if (it != adjList.end()) {
                for (const std::string& next : it->second) {
                    if (visited.find(next) == visited.end()) {
                        visited.insert(next);
                        parent[next] = curr;
                        q.push(next);
                    }
                }
            }
        }

        if (found) {
            std::string node = rootAuthority;
            while (node != institution) {
                result.chain.push_back(node);
                node = parent[node];
            }
            result.chain.push_back(institution);
            std::reverse(result.chain.begin(), result.chain.end());
            result.trusted = true;
            result.hops = static_cast<int>(result.chain.size()) - 1;
        }
        return result;
    }

    // Lists all valid simple paths to the root authority (e.g., dual accreditation).
    std::vector<std::vector<std::string>> findAllTrustChains(const std::string& institution) const {
        std::vector<std::vector<std::string>> results;
        if (vertices.find(institution) == vertices.end()) return results;
        std::unordered_set<std::string> onPath{institution};
        std::vector<std::string> path{institution};
        dfsAllPathsHelper(institution, onPath, path, results);
        return results;
    }

    // Reverse-edge traversal to report all institutions depending on a given board/authority.
    std::vector<std::string> getDependentInstitutions(const std::string& authority) const {
        std::unordered_map<std::string, std::vector<std::string>> revAdj;
        for (const auto& kv : adjList) {
            for (const std::string& target : kv.second) {
                revAdj[target].push_back(kv.first);
            }
        }

        std::vector<std::string> dependents;
        if (vertices.find(authority) == vertices.end()) return dependents;

        std::queue<std::string> q;
        std::unordered_set<std::string> visited;
        q.push(authority);
        visited.insert(authority);

        while (!q.empty()) {
            std::string curr = q.front();
            q.pop();
            auto it = revAdj.find(curr);
            if (it != revAdj.end()) {
                for (const std::string& dep : it->second) {
                    if (visited.find(dep) == visited.end()) {
                        visited.insert(dep);
                        dependents.push_back(dep);
                        q.push(dep);
                    }
                }
            }
        }
        std::sort(dependents.begin(), dependents.end());
        return dependents;
    }

    size_t vertexCount() const { return vertices.size(); }

    size_t edgeCount() const {
        size_t edges = 0;
        for (const auto& kv : adjList) {
            edges += kv.second.size();
        }
        return edges;
    }

    static std::string formatChain(const std::vector<std::string>& chain) {
        std::string out;
        for (size_t i = 0; i < chain.size(); ++i) {
            if (i > 0) out += " -> ";
            out += chain[i];
        }
        return out;
    }

    void printGraph(std::ostream& os = std::cout) const {
        os << "\n--- Module 4: Accreditation DAG (V = " << vertexCount()
           << ", E = " << edgeCount() << ", Acyclic = "
           << (isAcyclic() ? "Yes" : "No") << ") ---\n";
        std::vector<std::string> sortedV(vertices.begin(), vertices.end());
        std::sort(sortedV.begin(), sortedV.end());
        for (const std::string& v : sortedV) {
            os << "  " << v << " -> ";
            auto it = adjList.find(v);
            if (it == adjList.end() || it->second.empty()) {
                os << "(none)\n";
            } else {
                for (size_t i = 0; i < it->second.size(); ++i) {
                    if (i > 0) os << ", ";
                    os << it->second[i];
                }
                os << "\n";
            }
        }
    }
};

#endif // TRUST_GRAPH_H
