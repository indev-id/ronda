//! Drives the compiled binary the way users and CI jobs do.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

fn ronda(directory: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ronda"));
    command.current_dir(directory).args(args);
    for name in ["RONDA_CONFIG", "RONDA_STATE_FILE", "RONDA_LOG"] {
        command.env_remove(name);
    }
    command.output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn init_creates_a_valid_file_and_never_overwrites() {
    let directory = tempfile::tempdir().unwrap();
    assert!(ronda(directory.path(), &["init"]).status.success());
    let validate = ronda(directory.path(), &["validate"]);
    assert!(validate.status.success(), "{}", text(&validate.stderr));
    assert!(text(&validate.stdout).contains("3 components"));
    assert_eq!(ronda(directory.path(), &["init"]).status.code(), Some(2));
}

#[test]
fn errors_go_to_stderr_with_code_2() {
    let directory = tempfile::tempdir().unwrap();
    let missing = ronda(directory.path(), &["scan"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(text(&missing.stderr).contains("ronda init"));

    let target = ronda(directory.path(), &["check", "npm:@scope/name"]);
    assert_eq!(target.status.code(), Some(2));
    assert!(text(&target.stderr).contains("must look like"));
}

#[test]
fn test_notify_delivers_email() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut output = stream.try_clone().unwrap();
        let mut reply = |line: &str| output.write_all(format!("{line}\r\n").as_bytes()).unwrap();
        let mut received = String::new();
        let mut in_data = false;
        reply("220 test");
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            received.push_str(&line);
            received.push('\n');
            match line.as_str() {
                "." if in_data => {
                    reply("250 queued");
                    break;
                }
                _ if in_data => {}
                "DATA" => {
                    in_data = true;
                    reply("354 go");
                }
                _ => reply("250 ok"),
            }
        }
        received
    });

    let directory = tempfile::tempdir().unwrap();
    let config = format!(
        "version: 1
stack: [{{repo: a/b, version: '1'}}]
notifications:
  - type: email
    smtp_host: 127.0.0.1
    smtp_port: {port}
    encryption: none
    from: ronda@example.com
    to: [ops@example.com]
"
    );
    std::fs::write(directory.path().join("ronda.yaml"), config).unwrap();
    let output = ronda(directory.path(), &["test-notify", "email"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let received = server.join().unwrap();
    assert!(received.contains("RCPT TO:<ops@example.com>"), "{received}");
    assert!(
        received.contains("Subject: Ronda: test message"),
        "{received}"
    );
}

#[test]
fn add_writes_the_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let app = directory.path().join("app");
    std::fs::create_dir(&app).unwrap();
    let empty = ronda(directory.path(), &["add", "app"]);
    assert_eq!(empty.status.code(), Some(2));
    assert!(text(&empty.stderr).contains("nothing was added"));
    assert!(!directory.path().join("ronda.yaml").exists());

    std::fs::write(app.join("Dockerfile"), "FROM nginx:1.25.3\n").unwrap();
    let added = ronda(directory.path(), &["add", "./app", "--name", "web"]);
    assert!(added.status.success(), "{}", text(&added.stderr));
    assert!(text(&added.stdout).contains("1 component"));
    let config = std::fs::read_to_string(directory.path().join("ronda.yaml")).unwrap();
    assert!(
        config.contains("- name: \"web\"\n    path: \"app\"\n"),
        "{config}"
    );
    let validate = ronda(directory.path(), &["validate"]);
    assert!(text(&validate.stdout).contains("1 repository"));
    let twice = ronda(directory.path(), &["add", "app", "--name", "web"]);
    assert!(text(&twice.stderr).contains("used twice"));
}

#[test]
fn report_saves_markdown() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    // A missing folder needs no network and must be visible in the report.
    std::fs::write(
        path.join("ronda.yaml"),
        "version: 1\nrepositories: [{path: gone}]\n",
    )
    .unwrap();
    let saved = ronda(path, &["report"]);
    assert_eq!(saved.status.code(), Some(3), "{}", text(&saved.stderr));
    let name = text(&saved.stdout);
    let name = name
        .trim_start_matches("Saved ")
        .split(": ")
        .next()
        .unwrap()
        .to_owned();
    assert!(name.starts_with("ronda-report-20") && name.ends_with(".md"));
    let markdown = std::fs::read_to_string(path.join(name)).unwrap();
    assert!(markdown.starts_with("# Ronda report\n"));
    assert!(markdown.contains("does not exist"));

    ronda(path, &["report", "--output", "mine.md"]);
    assert!(path.join("mine.md").exists());
    let printed = ronda(path, &["report", "--output", "-"]);
    assert!(text(&printed.stdout).starts_with("# Ronda report\n"));
}
