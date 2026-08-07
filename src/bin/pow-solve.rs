//! `pow-solve`: reads a challenge JSON from stdin and prints the solution JSON to stdout.

use std::io::{self, Read};

use pow_captcha::{CaptchaChallenge, solve};

fn main() {
    let mut max_attempts: Option<u64> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--max-attempts" | "-m" => {
                let value = args
                    .next()
                    .unwrap_or_else(|| die("--max-attempts requires a value"));
                max_attempts = Some(
                    value
                        .parse()
                        .unwrap_or_else(|_| die("invalid --max-attempts")),
                );
            }
            "--help" | "-h" => {
                println!(
                    "usage: pow-solve [--max-attempts N]  (reads challenge JSON from stdin, writes solution JSON to stdout)"
                );
                return;
            }
            other => die(&format!("unknown argument: {other}")),
        }
    }

    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .unwrap_or_else(|e| die(&format!("failed to read stdin: {e}")));

    let challenge: CaptchaChallenge =
        serde_json::from_str(&buf).unwrap_or_else(|e| die(&format!("invalid challenge JSON: {e}")));

    let solved =
        solve(&challenge, max_attempts).unwrap_or_else(|e| die(&format!("failed to solve: {e}")));

    println!("{}", serde_json::to_string(&solved).unwrap());
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}
