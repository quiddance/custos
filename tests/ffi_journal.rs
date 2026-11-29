#![cfg(feature = "sqlite")]
mod support;
use aven_crypto::ffi::*;
use std::ptr;
use support::*;

#[test]
fn c_journal_api_reads_commits_and_rejects_stale_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    let path = path.to_str().unwrap().as_bytes();
    let (f, mut v) = Fixture::new();
    let first = f.journal.0.borrow().current.clone().unwrap();
    v.change_password(PASSWORD, NEW_PASSWORD).unwrap();
    let second = f.journal.0.borrow().current.clone().unwrap();
    let mut journal = ptr::null_mut();
    let mut out = Buffer {
        data: ptr::null_mut(),
        len: 0,
    };
    // SAFETY: this test owns all handles and buffers, uses valid disjoint regions,
    // and returns each allocation exactly once through the matching SDK function.
    unsafe {
        assert_eq!(aven_crypto_has_sqlite(), 1);
        assert_eq!(
            aven_crypto_journal_open(path.as_ptr(), path.len(), &mut journal),
            0
        );
        assert_eq!(aven_crypto_journal_read(journal, 0, &mut out), 2);
        assert_eq!(
            aven_crypto_journal_cas(journal, ptr::null(), 1, first.as_ptr(), first.len()),
            10
        );
        assert_eq!(
            aven_crypto_journal_cas(journal, ptr::null(), 0, first.as_ptr(), first.len()),
            0
        );
        assert_eq!(
            aven_crypto_journal_cas(
                journal,
                first.as_ptr(),
                first.len(),
                second.as_ptr(),
                second.len()
            ),
            0
        );
        assert_eq!(
            aven_crypto_journal_cas(
                journal,
                first.as_ptr(),
                first.len(),
                second.as_ptr(),
                second.len()
            ),
            6
        );
        assert_eq!(aven_crypto_journal_read(journal, 1, &mut out), 0);
        assert_eq!(std::slice::from_raw_parts(out.data, out.len), first);
        assert_eq!(aven_crypto_journal_read(journal, 0, &mut out), 10);
        aven_crypto_buffer_free(&mut out);
        assert!(out.data.is_null());
        assert_eq!(aven_crypto_journal_read(journal, 0, &mut out), 0);
        assert_eq!(std::slice::from_raw_parts(out.data, out.len), second);
        aven_crypto_buffer_free(&mut out);
        aven_crypto_journal_free(journal);
    }
}
