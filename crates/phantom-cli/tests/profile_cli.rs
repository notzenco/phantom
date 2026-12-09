//! Integration tests for CLI profile flows and the fixture harness scripts.

mod common;

use std::process::Command;

use common::{repo_root, temp_path, BIN};

#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    ignore = "compiles and executes an x86-64 Linux PIE"
)]
fn protect_dynamic_pie_profile_hides_strings_and_runs() {
    protect_hello_world("dynamic-pie", &["-fPIE", "-pie"]);
}

// Position-dependent code loads string addresses as immediates
// (`mov edi, 0x402008`) rather than RIP-relative `lea`.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    ignore = "compiles and executes an x86-64 Linux non-PIE executable"
)]
fn protect_non_pie_profile_hides_strings_and_runs() {
    protect_hello_world("dynamic-no-pie", &["-fno-pie", "-no-pie"]);
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    ignore = "compiles and executes an x86-64 Linux static executable"
)]
fn protect_static_profile_hides_strings_and_runs() {
    protect_hello_world("static", &["-static", "-fno-pie", "-no-pie"]);
}

/// Compile a one-line `puts` program with `flags`, protect it with the
/// `strings` profile, and check the string is hidden and still printed.
fn protect_hello_world(label: &str, flags: &[&str]) {
    let source = temp_path(label).with_extension("c");
    let input = temp_path(label);
    let output = temp_path(&format!("{label}-protected"));
    let message = format!("{label} hello");

    std::fs::write(
        &source,
        format!("#include <stdio.h>\nint main(void) {{ puts(\"{message}\"); return 0; }}\n"),
    )
    .expect("write source");

    let compile = Command::new("cc")
        .args(flags)
        .args([
            "-O2",
            "-o",
            input.to_str().expect("utf8 input path"),
            source.to_str().expect("utf8 source path"),
        ])
        .output()
        .expect("compile fixture");
    assert!(
        compile.status.success(),
        "compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let protect = Command::new(BIN)
        .args([
            "protect",
            "-i",
            input.to_str().expect("utf8 input path"),
            "-o",
            output.to_str().expect("utf8 output path"),
            "--profile",
            "strings",
        ])
        .output()
        .expect("run phantom-cli protect");
    assert!(
        protect.status.success(),
        "{label}: protect failed: {}",
        String::from_utf8_lossy(&protect.stderr)
    );

    let protected = std::fs::read(&output).expect("read protected binary");
    assert!(
        !protected
            .windows(message.len())
            .any(|window| window == message.as_bytes()),
        "{label}: protected binary should not contain the plaintext string"
    );

    let run = Command::new(&output)
        .output()
        .expect("execute protected binary");
    assert!(
        run.status.success(),
        "{label}: protected binary failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout), format!("{message}\n"));

    let _ = std::fs::remove_file(source);
    let _ = std::fs::remove_file(input);
    let _ = std::fs::remove_file(output);
}

#[test]
fn profiles_command_lists_builtin_and_file_profiles() {
    let profile_file = temp_path("profiles").with_extension("toml");
    std::fs::write(
        &profile_file,
        "[profiles]\ncustom = [\"string_encryption\"]\n",
    )
    .expect("write profile file");

    let result = Command::new(BIN)
        .args([
            "profiles",
            "--profile-file",
            profile_file.to_str().expect("utf8 profile path"),
        ])
        .output()
        .expect("run phantom-cli profiles");

    assert!(
        result.status.success(),
        "profiles should succeed, stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );

    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("strings [built-in]: string_encryption"));
    assert!(stdout.contains("custom [file "));
    assert!(stdout.contains("string_encryption"));

    let _ = std::fs::remove_file(profile_file);
}

#[test]
fn obfuscation_matrix_script_emits_json_report() {
    if common::targets().is_empty() {
        return;
    }
    let report = temp_path("obfuscation-matrix").with_extension("json");
    let script = repo_root().join("tests/fixtures/run_obfuscation_matrix.py");

    let result = Command::new(common::PYTHON)
        .arg(script)
        .args([
            "--mode",
            "all",
            "--json-out",
            report.to_str().expect("utf8 report path"),
        ])
        .current_dir(repo_root())
        .output()
        .expect("run obfuscation matrix script");

    assert!(
        result.status.success(),
        "matrix script failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(report.exists(), "report should exist: {}", report.display());

    let json = std::fs::read_to_string(&report).expect("read report");
    assert!(json.contains("\"status\": \"passed\""));
    assert!(json.contains("\"demo\": \"banner_messages\""));
    assert!(json.contains("\"stage\": \"protected_run\""));

    let _ = std::fs::remove_file(report);
}
