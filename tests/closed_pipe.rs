#![cfg(unix)]

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

#[test]
fn a_reader_that_stops_early_is_not_an_error() {
    // Nothing reads the other end, so the first write fails as it does after `head`.
    let (writer, reader) = UnixStream::pair().unwrap();
    drop(reader);
    let done = Command::new(env!("CARGO_BIN_EXE_sentinel-kit"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&done.stderr);
    assert!(!errors.contains("panicked"), "{errors}");
    assert_eq!(done.status.code(), Some(141), "{errors}");
}
