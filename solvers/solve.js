#!/usr/bin/env node
/*
 * pow-captcha solver (Node.js / browser).
 *
 * Uses bcryptjs (or the native `bcrypt` module, or a browser-global bcrypt) when available.
 *
 *   npm install bcryptjs
 *   node solve.js [--max-attempts N] < challenge.json > solution.json
 *
 * Browser: load bcrypt.js first, then this file; it exposes window.PowCaptcha.solve(challenge).
 */
(function () {
  'use strict';

  function getBcrypt() {
    if (typeof require === 'function') {
      try { return require('bcryptjs'); } catch (e) { /* fall through */ }
      try { return require('bcrypt'); } catch (e) { /* fall through */ }
    }
    if (typeof window !== 'undefined') {
      if (window.bcrypt && typeof window.bcrypt.hashSync === 'function') return window.bcrypt;
      if (window.dcodeIO && window.dcodeIO.bcrypt) return window.dcodeIO.bcrypt;
    }
    return null;
  }

  // The 31-char bcrypt checksum is the tail of the `$2b$<cost>$<salt><checksum>` string.
  function extractChecksum(hash) {
    var parts = hash.split('$');
    var body = parts[parts.length - 1];
    if (body.length !== 53) return null; // 22 salt chars + 31 checksum chars
    return body.slice(22);
  }

  function leadingDots(checksum) {
    var n = 0;
    while (n < checksum.length && checksum.charCodeAt(n) === 46) n += 1; // '.'
    return n;
  }

  function trailingDots(checksum) {
    var n = 0;
    while (n < checksum.length && checksum.charCodeAt(checksum.length - 1 - n) === 46) n += 1;
    return n;
  }

  // CaptchaType predicates over the 31-char checksum:
  //   exact  — starts with exactly `size` dots, next char is not a dot
  //   prefix — starts with at least `size` dots
  //   suffix — ends with at least `size` dots
  function difficultyOk(hash, size, captchaType) {
    var checksum = extractChecksum(hash);
    if (!checksum) return false;
    if (captchaType === 'prefix') return leadingDots(checksum) >= size;
    if (captchaType === 'suffix') return trailingDots(checksum) >= size;
    var leading = leadingDots(checksum);
    if (leading !== size) return false;
    return size >= checksum.length || checksum.charCodeAt(size) !== 46;
  }

  function hashWithSalt(bcrypt, password, cost, salt) {
    // Prefer $2b$; fall back to $2a$ (identical checksums for short passwords).
    var prefixed = '$2b$' + String(cost).padStart(2, '0') + '$' + salt;
    try {
      return bcrypt.hashSync(password, prefixed);
    } catch (e) {
      return bcrypt.hashSync(password, '$2a$' + String(cost).padStart(2, '0') + '$' + salt);
    }
  }

  function solve(challenge, maxAttempts) {
    var bcrypt = getBcrypt();
    if (!bcrypt) {
      throw new Error(
        'no bcrypt implementation found; install it (npm install bcryptjs) or load bcrypt.js before this script'
      );
    }
    var salt = challenge.salt;
    var size = challenge.size;
    var cost = challenge.cost;
    var captchaType = challenge.captcha_type || 'exact';
    var nonce = 0;
    for (;;) {
      var password = salt + ':' + nonce;
      var hash = hashWithSalt(bcrypt, password, cost, salt);
      if (difficultyOk(hash, size, captchaType)) {
        return {
          hash: hash,
          salt: salt,
          captcha_type: challenge.captcha_type,
          size: size,
          cost: cost,
          expires_at: challenge.expires_at,
          token_signature: challenge.token_signature,
          answer: nonce,
        };
      }
      nonce += 1;
      if (maxAttempts && nonce > maxAttempts) {
        throw new Error('no solution within ' + maxAttempts + ' attempts');
      }
    }
  }

  // Node CLI
  if (typeof process !== 'undefined' && process.stdin && process.argv && typeof require === 'function') {
    var maxAttempts = null;
    var args = process.argv.slice(2);
    for (var i = 0; i < args.length; i++) {
      if (args[i] === '--max-attempts' || args[i] === '-m') {
        maxAttempts = parseInt(args[++i], 10);
      } else if (args[i] === '--help' || args[i] === '-h') {
        console.log('usage: node solve.js [--max-attempts N] < challenge.json > solution.json');
        process.exit(0);
      }
    }
    var chunks = [];
    process.stdin.on('data', function (c) { chunks.push(c); });
    process.stdin.on('end', function () {
      var challenge = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      var solution = solve(challenge, maxAttempts);
      process.stdout.write(JSON.stringify(solution) + '\n');
    });
  } else if (typeof window !== 'undefined') {
    window.PowCaptcha = window.PowCaptcha || {};
    window.PowCaptcha.solve = solve;
    window.PowCaptcha.difficultyOk = difficultyOk;
  }
})();
