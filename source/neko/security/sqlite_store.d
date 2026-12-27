module neko.security.sqlite_store;

import neko.security.state : SecurityState, ISecurityStateStore, maxTrackedRequests;
import neko.security.statecodec : encodeState, decodeState, maxStateBytes;
import std.string : toStringz;
import std.path : isAbsolute;
import std.file : exists;

// Minimal private SQLite C ABI. No handwritten cryptography. All pointer
// operations are confined to the helpers below; callers cannot supply SQL.
private extern(C) {
    struct sqlite3;
    struct sqlite3_stmt;
    int sqlite3_open_v2(const char*, sqlite3**, int, const char*);
    int sqlite3_close(sqlite3*);
    int sqlite3_exec(sqlite3*, const char*, void*, void*, char**);
    int sqlite3_prepare_v2(sqlite3*, const char*, int, sqlite3_stmt**, const char**);
    int sqlite3_step(sqlite3_stmt*);
    int sqlite3_finalize(sqlite3_stmt*);
    const(ubyte)* sqlite3_column_text(sqlite3_stmt*, int);
    int sqlite3_column_bytes(sqlite3_stmt*, int);
    int sqlite3_bind_text(sqlite3_stmt*, int, const char*, int, void function(void*) nothrow);
    int sqlite3_changes(sqlite3*);
    int sqlite3_busy_timeout(sqlite3*, int);
}
private enum OK = 0, ROW = 100, DONE = 101;
private enum READWRITE = 2, CREATE = 4, FULLMUTEX = 0x10000;

private bool validPath(string path) @safe {
    if (!path.length || !isAbsolute(path)) return false;
    foreach (c; path) if (c == '\0') return false;
    return true;
}

private bool execSql(sqlite3* db, string sql) @trusted {
    return sqlite3_exec(db, sql.toStringz, null, null, null) == OK;
}

private string queryText(sqlite3* db, string sql) @trusted {
    sqlite3_stmt* statement;
    if (sqlite3_prepare_v2(db, sql.toStringz, -1, &statement, null) != OK)
        throw new Exception("Security state query failed");
    scope(exit) sqlite3_finalize(statement);
    if (sqlite3_step(statement) != ROW) throw new Exception("Missing security state");
    auto pointer = sqlite3_column_text(statement, 0);
    auto length = sqlite3_column_bytes(statement, 0);
    if (pointer is null || length <= 0 || length > maxStateBytes)
        throw new Exception("Invalid security state row");
    auto result = (cast(const(char)*) pointer)[0 .. length].idup;
    if (sqlite3_step(statement) != DONE) throw new Exception("Unexpected security state rows");
    return result;
}

private bool writeText(sqlite3* db, string sql, string data) @trusted {
    sqlite3_stmt* statement;
    if (sqlite3_prepare_v2(db, sql.toStringz, -1, &statement, null) != OK) return false;
    scope(exit) sqlite3_finalize(statement);
    if (data.length == 0 || data.length > maxStateBytes) return false;
    // SQLITE_TRANSIENT makes SQLite copy the D-owned bytes before returning.
    alias Destructor = void function(void*) nothrow;
    if (sqlite3_bind_text(statement, 1, data.toStringz, cast(int)data.length,
        cast(Destructor) -1) != OK)
        return false;
    return sqlite3_step(statement) == DONE && sqlite3_changes(db) == 1;
}

// Owned connection. Each transaction opens independently; SQLite coordinates
// local processes at the database file. Never use a network filesystem.
private sqlite3* connect(string path, bool create) @trusted {
    sqlite3* db;
    if (sqlite3_open_v2(path.toStringz, &db, READWRITE | FULLMUTEX | (create ? CREATE : 0), null) != OK) {
        if (db !is null) sqlite3_close(db);
        throw new Exception("Security store unavailable");
    }
    try {
        if (sqlite3_busy_timeout(db, 1000) != OK ||
            queryText(db, "PRAGMA journal_mode=DELETE") != "delete" ||
            !execSql(db, "PRAGMA synchronous=EXTRA") ||
            queryText(db, "PRAGMA synchronous") != "3")
            throw new Exception("Security store configuration failed");
        return db;
    } catch (Exception e) {
        sqlite3_close(db);
        throw e;
    }
}

private void closeConnection(sqlite3* db) @trusted {
    sqlite3_close(db);
}

/// Local reference backend. Explicit provisioning is separate from open;
/// a missing database is never silently recreated by a running service.
/// Trusted deployment owns directory permissions, backup/restore and integrity.
final class SQLiteSecurityStateStore : ISecurityStateStore {
    private string path;

    this(string path) @safe {
        if (!validPath(path)) throw new Exception("Absolute trusted state path required");
        this.path = path;
    }

    /// Privileged setup only, on a dedicated new local path.
    static bool provision(string path, string policyId, string domain,
                          size_t capacity = maxTrackedRequests) @safe {
        try {
            if (!validPath(path) || exists(path)) return false;
            auto initial = SecurityState(policyId, domain, capacity);
            auto data = encodeState(initial);
            auto db = connect(path, true);
            scope(exit) closeConnection(db);
            if (!execSql(db, "BEGIN IMMEDIATE")) return false;
            bool committed;
            scope(exit) if (!committed) execSql(db, "ROLLBACK");
            if (!execSql(db, "CREATE TABLE security_state (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)") ||
                !writeText(db, "INSERT INTO security_state (id,payload) VALUES (1,?1)", data))
                return false;
            committed = execSql(db, "COMMIT");
            return committed;
        } catch (Exception) { return false; }
    }

    bool transact(scope void delegate(ref SecurityState) @safe change) @safe {
        if (change is null) return false;
        try {
            auto db = connect(path, false);
            scope(exit) closeConnection(db);
            if (!execSql(db, "BEGIN IMMEDIATE")) return false;
            bool committed;
            scope(exit) if (!committed) execSql(db, "ROLLBACK");
            auto state = decodeState(queryText(db, "SELECT payload FROM security_state WHERE id=1"));
            change(state);
            auto data = encodeState(state);
            if (!writeText(db, "UPDATE security_state SET payload=?1 WHERE id=1", data))
                return false;
            committed = execSql(db, "COMMIT");
            return committed;
        } catch (Exception) { return false; }
    }
}

@safe unittest {
    import std.file : tempDir, mkdir, rmdirRecurse, remove;
    import std.path : buildPath;
    import std.uuid : randomUUID;
    import std.conv : to;
    // A dedicated temporary local database, no network service required.
    auto dir = buildPath(tempDir(), "neko-security-" ~ randomUUID().to!string);
    mkdir(dir);
    scope(exit) rmdirRecurse(dir);
    auto path = buildPath(dir, "security.db");
    auto store = new SQLiteSecurityStateStore(path);
    bool called;
    assert(!store.transact((ref SecurityState s) @safe { called = true; }));
    assert(!called && !exists(path));
    assert(SQLiteSecurityStateStore.provision(path, "p", "d", 3));
    assert(!SQLiteSecurityStateStore.provision(path, "p", "d", 3));
    assert(store.transact((ref SecurityState s) @safe { s.clockHighWater = 123; }));
    auto reopened = new SQLiteSecurityStateStore(path);
    assert(reopened.transact((ref SecurityState s) @safe {
        assert(s.clockHighWater == 123 && !s.enabled && s.capacity == 3);
    }));
    assert(!reopened.transact((ref SecurityState s) @safe {
        s.clockHighWater = 456; throw new Exception("fixture rollback");
    }));
    assert(store.transact((ref SecurityState s) @safe { assert(s.clockHighWater == 123); }));
    remove(path);
    assert(!reopened.transact((ref SecurityState s) @safe { assert(0); }));
    assert(!exists(path));
}
