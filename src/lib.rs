//! Mnemosyne: encrypted, deduplicating backups that test their own restores.
//!
//! - Files are cut into content-defined chunks (FastCDC), so an edit inside a big file
//!   stores only the chunks around it, and equal data is stored once.
//! - Chunks and snapshots are compressed (zstd) and encrypted (XChaCha20-Poly1305) with a
//!   random master key; the password only unlocks that key (Argon2id).
//! - `check --read-data` decrypts and verifies every chunk: a restore drill without
//!   writing files. Status goes to a small JSON file for dashboards.
//! - No network code at all: a repository is a directory (another disk, a USB stick,
//!   a mounted share).

pub mod app;
pub mod backup;
pub mod crypto;
pub mod desktop;
pub mod diff;
pub mod find;
pub mod maintain;
pub mod repo;
pub mod restore;
pub mod snapshot;
pub mod status;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("wrong password (or the repository's key file is damaged)")]
    WrongPassword,
    #[error("repository data is damaged: {0}")]
    Corrupt(String),
    #[error("{0}")]
    Usage(String),
    #[error("the repository is locked by {0}")]
    Locked(String),
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("encryption failed")]
    Crypto,
    #[error("the system random number generator failed")]
    Random,
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn now_rfc3339() -> String {
    rfc3339_secs(jiff::Timestamp::now())
}

/// "2026-11-15T18:30:00Z": always UTC with a Z, whole seconds (cut, not rounded).
pub fn rfc3339_secs(t: jiff::Timestamp) -> String {
    t.to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// "2026-11-15T18:30:00.120Z": always three digits, as snapshot files have had them since 0.1.
pub fn rfc3339_millis(t: jiff::Timestamp) -> String {
    let utc = t.to_zoned(jiff::tz::TimeZone::UTC);
    format!(
        "{}.{:03}Z",
        utc.strftime("%Y-%m-%dT%H:%M:%S"),
        t.subsec_millisecond()
    )
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// "1.4 GiB"
pub fn human_bytes(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < units.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

#[cfg(test)]
mod time_tests {
    #[test]
    fn rfc3339_text_is_what_chrono_wrote() {
        let t = |s: &str| s.parse::<jiff::Timestamp>().unwrap();
        // chrono's to_rfc3339_opts(Millis / Secs, true) gave exactly these
        assert_eq!(
            super::rfc3339_millis(t("2026-11-15T18:30:00.12Z")),
            "2026-11-15T18:30:00.120Z"
        );
        assert_eq!(
            super::rfc3339_millis(t("2026-11-15T18:30:00Z")),
            "2026-11-15T18:30:00.000Z"
        );
        assert_eq!(
            super::rfc3339_millis(t("2026-11-15T21:30:00.9999+03:00")),
            "2026-11-15T18:30:00.999Z"
        );
        assert_eq!(
            super::rfc3339_secs(t("2026-11-15T18:30:59.999Z")),
            "2026-11-15T18:30:59Z"
        );
        assert!(super::now_rfc3339().ends_with('Z') && super::now_rfc3339().len() == 20);
    }
}
