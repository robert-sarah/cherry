// Cherry - SQLite signature database implementation.
#include "cherry/db/signatures.h"

#include <sqlite3.h>
#include <stdexcept>

namespace cherry::db {

namespace {
const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS signatures (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    rule        TEXT NOT NULL,
    family      TEXT,
    severity    TEXT,
    mitre_id    TEXT,
    description TEXT
);
CREATE INDEX IF NOT EXISTS idx_family ON signatures(family);
CREATE INDEX IF NOT EXISTS idx_mitre  ON signatures(mitre_id);
)SQL";
} // namespace

SignatureDB::~SignatureDB() { close(); }

bool SignatureDB::exec(const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec((sqlite3*)db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

bool SignatureDB::open(const std::string& path) {
    close();
    sqlite3* db = nullptr;
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) return false;
    db_ = db;
    return exec(kSchema);
}

void SignatureDB::close() {
    if (db_) {
        sqlite3_close((sqlite3*)db_);
        db_ = nullptr;
    }
}

bool SignatureDB::insert(const Signature& sig) {
    if (!db_) return false;
    const char* sql =
        "INSERT INTO signatures(name,rule,family,severity,mitre_id,description) "
        "VALUES(?,?,?,?,?,?)";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2((sqlite3*)db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, sig.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, sig.rule.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, sig.family.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, sig.severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, sig.mitreId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, sig.description.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

namespace {
Signature rowToSig(sqlite3_stmt* s) {
    Signature sig;
    sig.id          = sqlite3_column_int64(s, 0);
    sig.name        = (const char*)sqlite3_column_text(s, 1);
    sig.rule        = (const char*)sqlite3_column_text(s, 2);
    sig.family      = (const char*)sqlite3_column_text(s, 3);
    sig.severity    = (const char*)sqlite3_column_text(s, 4);
    sig.mitreId     = (const char*)sqlite3_column_text(s, 5);
    sig.description = (const char*)sqlite3_column_text(s, 6);
    return sig;
}
} // namespace

std::vector<Signature> SignatureDB::all() const {
    std::vector<Signature> out;
    if (!db_) return out;
    const char* sql =
        "SELECT id,name,rule,family,severity,mitre_id,description FROM signatures";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2((sqlite3*)db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    while (sqlite3_step(stmt) == SQLITE_ROW) out.push_back(rowToSig(stmt));
    sqlite3_finalize(stmt);
    return out;
}

std::vector<Signature> SignatureDB::byFamily(const std::string& family) const {
    std::vector<Signature> out;
    if (!db_) return out;
    const char* sql =
        "SELECT id,name,rule,family,severity,mitre_id,description "
        "FROM signatures WHERE family = ?";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2((sqlite3*)db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_text(stmt, 1, family.c_str(), -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW) out.push_back(rowToSig(stmt));
    sqlite3_finalize(stmt);
    return out;
}

std::vector<Signature> SignatureDB::byMitre(const std::string& mitreId) const {
    std::vector<Signature> out;
    if (!db_) return out;
    const char* sql =
        "SELECT id,name,rule,family,severity,mitre_id,description "
        "FROM signatures WHERE mitre_id = ?";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2((sqlite3*)db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_text(stmt, 1, mitreId.c_str(), -1, SQLITE_TRANSIENT);
    while (sqlite3_step(stmt) == SQLITE_ROW) out.push_back(rowToSig(stmt));
    sqlite3_finalize(stmt);
    return out;
}

std::vector<Signature> SignatureDB::match(
        const std::vector<analysis::Indicator>& indicators) const {
    std::vector<Signature> out;
    // Naive rule matching: a signature fires when any indicator id appears in its
    // rule text (a lightweight stand-in for a full YARA evaluation engine).
    auto sigs = all();
    for (const auto& sig : sigs) {
        for (const auto& ind : indicators) {
            if (sig.rule.find(ind.id) != std::string::npos) {
                out.push_back(sig);
                break;
            }
        }
    }
    return out;
}

std::size_t SignatureDB::count() const {
    if (!db_) return 0;
    const char* sql = "SELECT COUNT(*) FROM signatures";
    sqlite3_stmt* stmt = nullptr;
    std::size_t n = 0;
    if (sqlite3_prepare_v2((sqlite3*)db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) n = (std::size_t)sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return n;
}

} // namespace cherry::db
