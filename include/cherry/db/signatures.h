// Cherry - SQLite signature database (rules, indicators, ATT&CK mapping).
#pragma once

#include "../core/types.h"
#include "../analysis/analysis.h"
#include <string>
#include <vector>

namespace cherry::db {

struct Signature {
    i64  id = 0;
    std::string name;
    std::string rule;       // YARA-like expression (stored as text)
    std::string family;     // malware family / group
    std::string severity;
    std::string mitreId;    // e.g. T1059.001
    std::string description;
};

class SignatureDB {
public:
    SignatureDB() = default;
    ~SignatureDB();

    SignatureDB(const SignatureDB&) = delete;
    SignatureDB& operator=(const SignatureDB&) = delete;

    // Open (create if missing) a database at `path`.
    bool open(const std::string& path);
    void close();
    bool isOpen() const { return db_ != nullptr; }

    bool insert(const Signature& sig);
    std::vector<Signature> all() const;
    std::vector<Signature> byFamily(const std::string& family) const;
    std::vector<Signature> byMitre(const std::string& mitreId) const;

    // Match a set of analysis indicators against the database.
    std::vector<Signature> match(const std::vector<analysis::Indicator>& indicators) const;

    std::size_t count() const;

private:
    void* db_ = nullptr;   // sqlite3*
    bool exec(const char* sql);
};

} // namespace cherry::db
