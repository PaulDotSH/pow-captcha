//! Cross-language solver tests (JS, PowerShell, bash wrapper).
//!
//! Skipped by default because they shell out and are slow. Run with:
//!
//! ```text
//! cargo test --test solvers -- --ignored
//! ```
//!
//! Each test only runs when the corresponding runtime is available and has a bcrypt
//! implementation (JS: bcryptjs/`bcrypt`; PS: none needed; bash: node/php/python3).

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{CaptchaType, Common, InMemoryStore, PowCaptcha, SolvedCaptcha};

fn challenge_json(cost: u32, size: usize, captcha_type: CaptchaType) -> String {
    let common = Common::builder()
        .cost(cost)
        .challenge_size(size)
        .ttl(Duration::from_secs(600))
        .captcha_type(captcha_type)
        .build()
        .unwrap();
    let captcha = PowCaptcha::builder()
        .common(common)
        .store(Arc::new(InMemoryStore::new()))
        .build_stored()
        .unwrap();
    serde_json::to_string(&captcha.generate().unwrap()).unwrap()
}

fn verify(solution_json: &str) -> bool {
    let solved: SolvedCaptcha = match serde_json::from_str(solution_json) {
        Ok(s) => s,
        Err(_) => return false,
    };
    pow_captcha::verify::verify_pow(
        &solved.salt,
        solved.size,
        solved.cost,
        solved.captcha_type,
        &solved,
    )
    .is_ok()
}

fn run(cmd: &str, args: &[&str], stdin: &str, extra_env: &[(&str, String)]) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in extra_env {
        c.env(k, v);
    }
    let mut child = c.spawn().ok()?;
    child.stdin.take()?.write_all(stdin.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn solver_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("solvers")
}

fn node_has_bcrypt() -> bool {
    Command::new("node")
        .args(["-e", "require('bcryptjs') || require('bcrypt')"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn node_path_env() -> Vec<(&'static str, String)> {
    let local = solver_dir().join("node_modules");
    if local.exists() {
        vec![("NODE_PATH", local.to_string_lossy().into_owned())]
    } else {
        vec![]
    }
}

#[test]
#[ignore]
fn js_solver_solves_and_verifies() {
    if !node_has_bcrypt() {
        eprintln!("skipping: node with bcryptjs/bcrypt not available");
        return;
    }
    let env = node_path_env();
    let script = solver_dir().join("solve.js");
    for ty in [CaptchaType::Exact, CaptchaType::Prefix, CaptchaType::Suffix] {
        let challenge = challenge_json(4, 1, ty);
        let solution = run("node", &[script.to_str().unwrap()], &challenge, &env)
            .expect("solve.js should succeed");
        assert!(verify(&solution), "solution must verify ({ty:?})");
    }
}

#[test]
#[ignore]
fn powershell_solver_solves_and_verifies() {
    let ps_ok = Command::new("powershell")
        .args(["-NoProfile", "-Command", "$PSVersionTable"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ps_ok {
        eprintln!("skipping: powershell not available");
        return;
    }
    let script = solver_dir().join("solve.ps1");
    let args = [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        script.to_str().unwrap(),
        "-MaxAttempts",
        "512",
    ];
    for ty in [CaptchaType::Exact, CaptchaType::Prefix, CaptchaType::Suffix] {
        let challenge = challenge_json(4, 1, ty);
        let solution = run("powershell", &args, &challenge, &[]).expect("solve.ps1 should succeed");
        assert!(verify(&solution), "solution must verify ({ty:?})");
    }
}

#[test]
#[ignore]
fn bash_solver_solves_and_verifies() {
    let has = Command::new("bash")
        .args([
            "-c",
            "command -v node || command -v php || command -v python3",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !has {
        eprintln!("skipping: bash (or node/php/python3) not available");
        return;
    }
    let env = node_path_env();
    let script = solver_dir().join("solve.sh");
    for ty in [CaptchaType::Exact, CaptchaType::Prefix, CaptchaType::Suffix] {
        let challenge = challenge_json(4, 1, ty);
        let solution = run("bash", &[script.to_str().unwrap()], &challenge, &env)
            .expect("solve.sh should succeed");
        assert!(verify(&solution), "solution must verify ({ty:?})");
    }
}
