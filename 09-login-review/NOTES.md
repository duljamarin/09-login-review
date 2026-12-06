# Auth module — code review

Reviewed as a PR going to production against the live `users` table (~40k accounts).
Findings are grouped by severity. Items marked **[fixed]** were changed in this PR;
items marked **[decision]** still need your call (see "Open decisions").

## CRITICAL

- **C1 — SQL injection in `findByEmail`.** `email` was concatenated into the SELECT
  (`WHERE email = '" + email + "'`), reachable unauthenticated from both login and signup.
  On a real driver this is a full auth-bypass / data-breach path. The INSERT already used a
  `?` placeholder, so the fix is to do the same for the SELECT. **[fixed]** — parameterized,
  with tests for a tautology payload and an assertion that the email is never inlined.
- **C2 — passwords hashed with unsalted SHA-256.** Fast, saltless hashing means a stolen
  table is cheap to crack en masse and identical passwords share a hash. **[fixed]** —
  moved to **Argon2id** (memory-hard) over the existing SHA-256 so legacy rows upgrade
  without plaintext. Legacy rows still verify, upgrade lazily on login, and a batch
  migration upgrades them all at once.

## HIGH

- **H1 — user enumeration via error messages.** Login returned different messages for
  "no such email" vs "wrong password". **[fixed]** — single `"Invalid email or password"`.
- **H2 — timing side-channel.** Login returned early (no hashing) for unknown emails.
  **[fixed]** — a dummy hash is always verified so timing does not reveal registration.
- **H3 — email case-sensitivity.** Exact string match broke login for existing mixed-case
  rows and allowed case-variant duplicate accounts. **[fixed]** — `lower(email) = ?` lookup
  and lowercase-on-signup; existing rows keep working with **no data rewrite required**.

## MEDIUM

- **M1 — no password policy.** Only non-empty was checked. **[fixed]** — min 8 / max 4096
  chars (max bounds the cost of hashing attacker-supplied input). *Min length is a
  **[decision]** — see below.*
- **M2 — null handling.** `null` email/password threw `NullPointerException` and leaked a
  stack trace. **[fixed]** — clean `AuthException`.
- **M3 — weak email regex.** Accepts/rejects some addresses incorrectly; email validation
  by regex is inherently approximate. **[decision]** — left as-is pending your call.
- **M4 — `password_hash` carried in a loose `Map`.** Internal only today; noted as an
  information-exposure hazard if rows are later returned to callers.

## LOW / clean code

- **L1** — stringly-typed `Map<String,Object>` rows; a typed row/DTO would be safer.
- **L2** — no auth auditing/logging (must avoid logging secrets).
- **L3** — no rate limiting / brute-force protection (likely belongs a layer up; online
  guessing is *not* addressed by the hashing change).
- **L4** — `AuthException` is unchecked; callers get no compiler nudge. Defensible.
- **L5** — original tests asserted none of the above; the green suite gave false confidence.
  **[fixed]** — suite expanded from 7 to 29 tests.

## What changed in this PR

- `AuthService` — parameterized lookup; Argon2id hashing via `PasswordHasher`; generic login
  error + timing equalization; null-safe, normalized (lowercased) emails; password length
  policy; lazy hash upgrade on successful login.
- `PasswordHasher` (new) — Argon2id over `sha256hex(password)`, PHC-encoded and self-
  describing; verifies legacy bare-SHA-256; `migrateSha256Hash` wraps an existing hash
  with no plaintext; `needsRehash`.
- `PasswordMigration` (new) — idempotent batch upgrade of every legacy row.
- `FakeDatabase` — now models case-insensitive lookup, `UPDATE`, and `SELECT` without
  `WHERE` so the migration and upgrade paths are testable.
- `pom.xml` — added Bouncy Castle (`bcprov-jdk18on`, pure Java, no native dependency).

Argon2id parameters: 64 MiB, t=3, p=1 (OWASP 2024 baseline). Tests use cheap parameters
for speed via the `PasswordHasher(mem,iters,par)` constructor.

## Open decisions (not actioned — your call)

1. **Run the batch migration against the 40k rows?** `PasswordMigration` is ready and
   idempotent. In production it should be a paged/transactional job. Without it, rows still
   upgrade lazily as users log in, but dormant accounts stay on SHA-256 until then.
2. **Server-side pepper?** A secret pepper mixed in before hashing would defend against the
   theoretical "password shucking" risk of wrapping a fast inner hash, and against an
   attacker who dumps the DB but not application config. Needs a key-management decision.
3. **Password minimum length** — 8 is set as a reasonable default; confirm or change.
4. **Signup-side enumeration** — signup still says "email already exists". Fully closing
   this needs an email-verification flow (out of scope here).
5. **Email regex (M3)** — tighten, replace with a library, or accept the current one.
