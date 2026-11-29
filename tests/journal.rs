#![cfg(feature = "sqlite")]
mod support;
use aven_crypto::*;
use support::*;

#[test]
fn sqlite_round_trip_stale_writer_and_predecessor_retention() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    let (f, mut v) = Fixture::new();
    let first = f.journal.0.borrow().current.clone().unwrap();
    v.change_password(PASSWORD, NEW_PASSWORD).unwrap();
    let second = f.journal.0.borrow().current.clone().unwrap();
    let mut a = SqliteJournal::open(&path).unwrap();
    let mut b = SqliteJournal::open(&path).unwrap();
    a.compare_and_swap(None, &first).unwrap();
    a.compare_and_swap(Some(&first), &second).unwrap();
    assert!(matches!(
        b.compare_and_swap(Some(&first), &first),
        Err(Error::Conflict)
    ));
    drop(a);
    drop(b);
    let mut reopened = SqliteJournal::open(&path).unwrap();
    assert_eq!(reopened.load().unwrap(), Some(second));
    assert_eq!(reopened.previous().unwrap(), Some(first));
}
#[test]
fn sqlite_write_failure_preserves_committed_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    let (f, mut v) = Fixture::new();
    let first = f.journal.0.borrow().current.clone().unwrap();
    v.change_password(PASSWORD, NEW_PASSWORD).unwrap();
    let second = f.journal.0.borrow().current.clone().unwrap();
    let mut journal = SqliteJournal::open(&path).unwrap();
    journal.compare_and_swap(None, &first).unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TRIGGER fail_write BEFORE UPDATE ON vault_journal BEGIN SELECT RAISE(ABORT, 'injected IO rejection'); END;").unwrap();
    assert!(journal.compare_and_swap(Some(&first), &second).is_err());
    assert_eq!(journal.load().unwrap(), Some(first));
    assert_eq!(journal.previous().unwrap(), None);
}

#[test]
fn sqlite_process_exit_before_and_after_commit() {
    for commit in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let candidate = dir.path().join("candidate.json");
        let (f, mut v) = Fixture::new();
        let first = f.journal.0.borrow().current.clone().unwrap();
        v.change_password(PASSWORD, NEW_PASSWORD).unwrap();
        let second = f.journal.0.borrow().current.clone().unwrap();
        std::fs::write(&candidate, &second).unwrap();
        let mut journal = SqliteJournal::open(&path).unwrap();
        journal.compare_and_swap(None, &first).unwrap();
        drop(journal);
        drop(v);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_worker", "--nocapture"])
            .env("AVEN_TEST_CRASH_DB", &path)
            .env("AVEN_TEST_CANDIDATE", &candidate)
            .env("AVEN_TEST_COMMIT", if commit { "yes" } else { "no" })
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let mut journal = SqliteJournal::open(&path).unwrap();
        assert_eq!(
            journal.load().unwrap(),
            Some(if commit { second } else { first })
        );
        let mut restored = Vault::load(f.id, journal, FakeBackend::new(&f.storage)).unwrap();
        restored
            .recover(if commit { NEW_PASSWORD } else { PASSWORD })
            .unwrap();
        restored
            .unlock(if commit { NEW_PASSWORD } else { PASSWORD })
            .unwrap();
    }
}
#[test]
fn crash_worker() {
    let Some(path) = std::env::var_os("AVEN_TEST_CRASH_DB") else {
        return;
    };
    let candidate = std::fs::read(std::env::var_os("AVEN_TEST_CANDIDATE").unwrap()).unwrap();
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA cache_size=1; PRAGMA synchronous=EXTRA; BEGIN IMMEDIATE;")
        .unwrap();
    // Force a multi-page write to exercise the hot journal, then install a real record.
    connection
        .execute(
            "UPDATE vault_journal SET previous=current,current=zeroblob(65536)",
            [],
        )
        .unwrap();
    connection
        .execute("UPDATE vault_journal SET current=?1", [candidate])
        .unwrap();
    if std::env::var("AVEN_TEST_COMMIT").unwrap() == "yes" {
        connection.execute_batch("COMMIT").unwrap();
    }
    // No destructors: the next process must reconcile SQLite's rollback journal.
    std::process::exit(73);
}

#[test]
fn sqlite_refuses_unrelated_or_future_databases_and_oversized_records() {
    for future in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unrelated.sqlite");
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE unrelated(value TEXT);")
            .unwrap();
        if future {
            connection.execute_batch("PRAGMA user_version=2;").unwrap();
        }
        assert!(SqliteJournal::open(&path).is_err());
        let count: i64 = connection
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='vault_journal'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.sqlite");
    let mut journal = SqliteJournal::open(&path).unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute(
            "INSERT INTO vault_journal(singleton,current) VALUES(1,zeroblob(20000))",
            [],
        )
        .unwrap();
    assert!(journal.load().is_err());
}

#[test]
fn sqlite_rejects_in_memory_uri_relative_paths_and_symlink_leaf() {
    assert!(SqliteJournal::open(":memory:").is_err());
    assert!(SqliteJournal::open("file:test?mode=memory").is_err());
    assert!(SqliteJournal::open("relative.sqlite").is_err());
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.sqlite");
        drop(SqliteJournal::open(&target).unwrap());
        let link = dir.path().join("link.sqlite");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(SqliteJournal::open(&link).is_err());
    }
}
