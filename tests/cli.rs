use std::process::Command;

#[test]
fn missing_arguments_cannot_report_success() {
    let output = Command::new(env!("CARGO_BIN_EXE_xfer")).output().unwrap();
    assert!(!output.status.success());
    assert!(!output.stderr.is_empty());
}
