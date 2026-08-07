# pow-captcha

A self-contained proof-of-work captcha library.

The server issues a challenge, the client brute-forces a nonce until finds a checksum satisfying the chosen condition and the server verifies by recomputing using the given info.

## Disclaimer

The project is AI-assisted, part of the documentation and code were either written or rewritten by AI, besides this it was also used for "clean code".

**Captcha types** (`CaptchaType`): `exact` (exactly `size` leading `.`, next char not a dot),
`prefix` (at least `size` leading `.`), `suffix` (at least `size` trailing `.`). Same work, so
pick whichever.

- **bcrypt** - is used the work and the verification
- **Two modes** - the challenge is recorded in a store (one-time redemption, replay
    safe). The store is the authority for "issued by this server".
  - `PowCaptcha<Signed>` - the challenge is signed with Ed25519. Stateless verification; the
    signature covers every parameter including `expires_at`. Replay within the TTL is possible, however depending on your need you could use a in memory database to store the challenge, and if deployed on multiple servers, use a load balancer that deploys a user mostly to the same server.
- **Stores** (feature-gated, all optional): Redis, Skytable, Diesel (Postgres + SQLite), sync
  and tokio-async, plus an `InMemoryStore`. Implement your own via the `Store` / `AsyncStore` traits.
- **WASM**: compiles to `wasm32-unknown-unknown`; feature `wasm` adds `generate_challenge`,
  `generate_challenge_typed`, `solve_challenge`, `verify_solution_pure` exports (and signed
  variants with `sign`).
- **Solvers** in `solvers/`: JavaScript (`solve.js`), pure PowerShell (`solve.ps1`), and a bash wrapper (`solve.sh`), all using the same JSON on stdin/stdout and all supporting every `CaptchaType`. Also a Rust solver (`pow_captcha::solve`) and CLI binaries.

## Examples

Every store backend plus both modes has a runnable example in `examples/`. Each needs its
feature flag:

```bash
cargo run --example roundtrip --features sign                  # both modes, in-memory
cargo run --example sign --features sign                       # stateless Ed25519
cargo run --example store-redis --features store-redis         # Redis (127.0.0.1:6379)
cargo run --example store-skytable --features store-skytable   # Skytable (127.0.0.1:2003)
cargo run --example store-diesel-sqlite --features diesel-sqlite
POSTGRES_URL=postgres://user:pass@host/db cargo run --example store-diesel-pg --features diesel-pg
```

```rust
use std::sync::Arc;
use pow_captcha::{solve, Common, InMemoryStore, PowCaptcha};

fn main() -> Result<(), pow_captcha::Error> {
    let common = Common::builder()
        .cost(4)              // bcrypt cost (4..=31)
        .challenge_size(1)    // leading '.' required in the checksum
        .ttl(std::time::Duration::from_secs(120))
        .build()?;

    // Stored mode (recommended for one-time captchas):
    let captcha = PowCaptcha::builder()
        .common(common.clone())
        .store(Arc::new(InMemoryStore::new()))
        .build_stored()?;

    let challenge = captcha.generate()?;       // give this JSON to the client
    let solved = solve(&challenge, None)?;     // client-side solve (also: wasm / solvers/)
    captcha.verify(&solved)?;                  // server-side; second use fails (Replay)
    Ok(())
}
```

Signed mode:

```rust
use pow_captcha::{Common, PowCaptcha, Signer};

let signer = Signer::from_base64(&secret_key)?;          // or Signer::generate()
let pubkey = signer.public_key_base64();                 // share this with verifiers

let captcha = PowCaptcha::builder()
    .common(common)
    .signer(signer)
    .build_signed()?;                                    // cannot combine with a store

let challenge = captcha.generate()?;
let solved = solve(&challenge, None)?;
captcha.verify(&solved)?;                                // stateless: no store needed
```

A second server that only has the public key can verify (but not generate):

```rust
let verifier = PowCaptcha::<pow_captcha::Signed>::with_public_key_base64(common, &pubkey)?;
verifier.verify(&solved)?;
```

## Builder

`Common::builder()` - `cost`, `challenge_size`, `ttl`, `captcha_type` (`Exact`/`Prefix`/`Suffix`),
`max_attempts`.

`PowCaptcha::builder()` - `.common(..)` plus exactly one of:
`.store(..)` / `.async_store(..)` → `build_stored()`, or `.signer(..)` → `build_signed()`.
Setting both, or neither, is a `build()` error.

## Stores

| feature | backend | notes |
|---|---|---|
| *(default)* | `InMemoryStore` | `Mutex<HashMap>`; dev/test |
| `store-redis` | redis (sync) | `SETEX` + `GETDEL` (atomic one-time), r2d2 pool |
| `store-redis-async` | redis (tokio) | multiplexed connection |
| `store-skytable` | skytable (sync) | read+delete (no transactions yet in 0.8) |
| `store-skytable-async` | skytable (tokio) | |
| `diesel-sqlite` / `diesel-pg` → `store-diesel` | diesel (sync) | `DELETE ... RETURNING` atomic; r2d2 pool |
| `store-diesel-async` | diesel-async + tokio | bb8 pool |

`Store` / `AsyncStore` give `insert`, `consume` (atomic one-time), `delete`, and
`clean_expired` (removes expired rows; also exposed as `PowCaptcha<Stored>::clean_expired`).

Each backend takes a connection string and selects its database:

```rust
use pow_captcha::{RedisStore, SkytableStore, DieselStore, AsyncStore};

// Redis - any redis:// URL.
let redis = RedisStore::new("redis://127.0.0.1:6379")?;

// Skytable - host/port/user/pass; a space+model is created on demand.
let sky = SkytableStore::new("127.0.0.1", 2003, "root", "dev-root-password-123")?;

// Diesel - the backend is chosen from the URL scheme:
//   postgres://... / postgresql://...  -> PostgreSQL (r2d2 pool, sync)
//   sqlite://... / :memory: / file.db  -> SQLite
let sqlite = DieselStore::new("sqlite://captchas.db")?;
let pg = DieselStore::new("postgres://user:pass@host:5432/captchas")?;

// Async variants use tokio:
//   RedisAsyncStore::new(url)?            (lazy multiplexed connection)
//   SkytableAsyncStore::new(h,p,u,pass).await?
//   DieselAsyncStore::new(database_url).await?   (bb8 pool)
```

PostgreSQL support is optional at build time: sync `diesel-pg` links libpq
(system-installed, or built from source when the `pq-sys` bundled feature is
active), while the async path uses pure-Rust `tokio-postgres`.

## Solvers

`solvers/` - see `solvers/README.md`. All read challenge JSON on stdin, write solution JSON
on stdout:

```bash
node solvers/solve.js < challenge.json > solution.json
powershell -File solvers/solve.ps1 < challenge.json > solution.json
bash solvers/solve.sh < challenge.json > solution.json
```

`solve.js` needs bcryptjs (`npm install bcryptjs`). `solve.ps1` is a pure PowerShell bcrypt
(no dependencies, slow - keep cost/size low). `solve.sh` delegates to node/php/python3.

## WASM

```bash
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown --features wasm
```

Exports: `generate_challenge(size, cost, ttl_secs) -> String`,
`generate_challenge_typed(size, cost, ttl_secs, "exact"|"prefix"|"suffix") -> String`,
`generate_challenge_signed(.., secret_key_b64) -> String` (requires `sign`),
`generate_challenge_signed_typed(.., secret_key_b64, type) -> String` (requires `sign`),
`solve_challenge(challenge_json, max_attempts) -> String`,
`verify_solution_pure(solution_json, public_key_b64?) -> bool`.
These are synchronous/CPU-bound - call them from a Web Worker.

## CLI

With `--features cli`:

```bash
pow-generate --cost 4 --size 1 --ttl 120 > challenge.json            # Stored-style
pow-generate --type suffix --cost 4 --size 1 --ttl 120 > challenge.json
pow-generate --sign-secret <b64> --cost 4 --size 1 > challenge.json  # Signed-style
pow-solve --max-attempts 100000 < challenge.json > solution.json
pow-verify --sign-public <b64> < solution.json                       # Signed solutions
pow-verify < solution.json                                           # unsigned: pow + expiry only
```

## Features

```
default = []
sign            ed25519-dalek (Signed mode)
wasm            wasm-bindgen exports
cli             pow-generate / pow-solve / pow-verify binaries
store-redis     redis (sync)
store-redis-async
store-skytable
store-skytable-async
diesel-sqlite | diesel-pg
store-diesel    diesel (sync)
store-diesel-async
```

`diesel-sqlite` bundles SQLite via `libsqlite3-sys/bundled`. `diesel-pg`
additionally pulls `pq-sys`; enable the `pq-sys` "bundled" feature (default in
this crate) to build libpq from source instead of requiring a system install.

## Security notes

- **Stored mode** is the one-time-use, replay-safe option. `consume` is atomic (Not the case for skytable ATM) so two simultaneous submissions cannot both pass. 
- **Signed mode** is stateless: a captured solution can be replayed within its TTL. Keep TTLs short. There is no store to sweep (`clean_expired` is not available).
- Verification recomputes the bcrypt hash and compares the checksum, then runs the difficulty predicate on the fresh computation.
- bcrypt is expensive per attempt: choose `cost`/`size` so legit clients finish in seconds (e.g. cost 4–6, size 1–2). `cost` also protects the server from verification floods.

## License

MIT
