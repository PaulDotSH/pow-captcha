# Solvers

Client-side proof-of-work solvers for `pow-captcha`. All of them read a challenge JSON from stdin and write a **solution JSON** to stdout, so they are drop-in interchangeable and can be driven by the same shell pipelines:

```bash
node  solve.js          --max-attempts 100000 < challenge.json > solution.json
bash  solve.sh          --max-attempts 100000 < challenge.json > solution.json
powershell -File solve.ps1 -MaxAttempts 100000 < challenge.json > solution.json
```

## Protocol

Challenge:

```json
{"hash":"","salt":"yR2Zhy7iMpG2k.3Gcn41Ge","captcha_type":"exact","size":1,"cost":4,"expires_at":1786104349,"token_signature":""}
```

The solver brute-forces `answer = 0, 1, 2, …`, computing
`bcrypt("{salt}:{answer}", $2b$<cost>$)`, and stops when the 31-character checksum satisfies
the challenge's `captcha_type` predicate (each `.` is index 0 in bcrypt's base64 alphabet, i.e.
6 zero bits):

- `exact` — starts with **exactly `size` `.`** characters
- `prefix` — starts with **at least `size` `.`** characters
- `suffix` — ends with **at least `size` `.`** characters

It echoes the challenge back with the winning `hash` and `answer`:

```json
{"hash":"$2b$04$...","salt":"yR2Zhy7iMpG2k.3Gcn41Ge","captcha_type":"exact","size":1,"cost":4,"expires_at":1786104349,"token_signature":"","answer":64}
```

## Files

| file | approach | performance |
|---|---|---|
| `solve.js` | uses **bcryptjs** (or the native `bcrypt` module, or a browser global) | fast - recommended |
| `solve.ps1` | **pure PowerShell** bcrypt (Blowfish + key schedule, no dependencies) | usable at `cost 4..6`, `size 1..2` |
| `solve.sh` | delegates bcrypt to **node / php / python3** (whichever is installed) | fast, but needs one of those |

### solve.js
Node: `npm install bcryptjs` then pipe a challenge to it. Browser: load `bcrypt.js`
(bcryptjs) first, then this file exposes `window.PowCaptcha.solve(challenge)`.

### solve.ps1
No dependencies
Slow. Leep `cost`/`size` low.

### solve.sh
Pure bash cannot do bcrypt fast, so the script shells out to the first available of
`node` (+bcryptjs/`bcrypt`), `php` (`crypt(3)` blowfish), or `python3` (+`bcrypt`).

## Tuning

bcrypt makes every attempt expensive, so keep the server config small for these solvers.

For heavy workloads prefer the Rust solver (`pow-captcha::solve`), the wasm export, or `solve.js`.
