# Moving commonveil.online from Base44 to the Rust server

**Status: plan (task 102), decisions settled.** The move itself hasn't happened yet. Written on 5 December 2026 from the code on `main` (0.24.32); updated 10 December 2026 after review.

## Why move

- The self-hosted Rust server can carry the client core (Secure Net's Rust code as WebAssembly,
  `src/lib/crypto/core.js`); the Base44-hosted site can't without committing a built binary. So
  commonveil.online stays on the JavaScript copy until it moves.
- One codebase to run and review instead of two backends (the Rust server and `base44/shared`).
- The Secure Net relay, identity logs and cross-site work land in the Rust server first.
- No dependency on a platform the project doesn't control, in line with the project's principles.

## What makes it possible

The Rust server was built to replace the Base44 backend: it reads the same entity schemas
(`base44/entities/*.jsonc`) and stores the same records (in SQLite, `rust/commonveil-server/src/store.rs`).
So the move is a copy of records, not a conversion. In particular:

- **Accounts and sign-in** (`CvAccount`, `CvPasskey`, `CvDevice`, `CvRefresh`) are Commonveil's
  own, not Base44's, so passwords, passkeys and devices carry over. Passkeys are tied to the
  domain, so they keep working as long as the site stays at `commonveil.online`.
- **Except accounts that still sign in only with an email.** Accounts made before Commonveil
  sign-in (`CvAccount.kind` "platform") sign in through Base44's email sign-in
  (`link_platform` in `base44/shared/handlers/identity.ts`). Those without a password or a passkey
  have no way in on the Rust server, which has no email sign-in (its `link_platform` always answers
  `SIGN_IN_REQUIRED`). They have to add one before the switch: see step 1b.
- **Site secrets** (`CvSecret`: session signing, push keys and so on) are records too. Copying them
  keeps sessions valid and push notifications working.
- **Federation identity** (`FedKey`, `FedSite` and the rest) carries over, so other sites go on
  trusting this one.
- **Messages and files** are end-to-end encrypted on people's devices, so the move copies
  ciphertext and nothing becomes readable to anyone new.

## Decisions

Michael delegated these on 10 December 2026 ("don't wait for approval from me"), so they're
settled as below. Buying the server, pointing DNS and the switch itself still need someone with the
accounts to do them.

1. **Where it runs.** A small VPS in the UK or EU, for data protection: 1 GB of memory and a few
   GB of disk serve a few hundred people (the self-hosting guide). The provider is chosen, by
   current price, when it's bought.
2. **When.** Only once step 1b's count of email-only accounts without a password or passkey is
   zero, then in a quiet hour for the final copy; expect about 30 to 60 minutes read-only.
3. **The Base44 app afterwards.** Kept read-only and unpublished for 14 days as the way back,
   then deleted.
4. **Announcing it.** A notice in the app a week before, and on the day.

## Steps

### 1. Build an import command (code, reviewed like any other change)

Add `commonveil-server import-base44 <folder>` to `rust/commonveil-server/src/cli.rs`:

- Reads one JSON file per entity, as exported from Base44 (every record, with its `id`,
  `created_date`, `updated_date` and `created_by`).
- Refuses to run on a site that already has accounts, so it can't merge into live data.
- Writes records as they are, keeping their ids, through the store (no access rules skipped
  silently: it runs as the service role, as Base44's export does).
- Downloads files referenced by `Attachment` and other file fields into the server's file store
  and rewrites the references, checking each file's size and hash.
- Prints a count per entity and a hash per entity, so the copy can be compared with the source.
  Export and import hash the same thing: each record as canonical JSON (keys sorted, no spaces),
  with every file reference replaced by `sha256:<hex>` of the file's bytes, then SHA-256 over
  those lines in id order. The rewritten file addresses never enter the hash, so a correct copy
  gives the same value on both sides, and a file that changed or went missing in transit doesn't.

The export runs in the host owner's browser, from Site moderation, "Read-only mode", "Download
the export" (`src/lib/hostingExport.js`, with the owner-only actions in
`base44/shared/handlers/exportData.ts`). It pages through every entity, fetches each attachment's
file, and downloads one `.tar` holding that folder, with the same counts and hashes in
`manifest.json`. A script would need a long-lived secret to stay signed in, because access tokens
last 15 minutes; the browser renews them itself. It only works while the site is read-only, and it
leaves out short-lived records (sign-in sessions and challenges, push codes, call passes, nonces,
caches and maintenance runs), so people sign in again on the new host.

The Base44 site's **site-wide read-only switch** is in the same place
(`base44/shared/readOnly.ts`). While it's on, every write a backend function makes is refused with
`READ_ONLY` and the owner's notice, whatever the action, and the app shows that notice; reads carry
on; sign-ins and scheduled tidying pause. Only the switch itself can still be changed. One gap:
an entity people may write to straight from the browser (Resource) isn't covered, because those
writes never reach a function; the app doesn't write to it that way.

### 1b. Give every email-only account a Commonveil sign-in

Before the rehearsal, and again before the switch:

1. Count the accounts with `kind` "platform", an email, no password and no passkey. The site
   already lets these accounts set a password (`set_password` in the account settings) and add a
   passkey; nothing new is needed for that.
2. Show those people a notice in the app asking them to set a password or add a passkey, with the
   date of the switch.
3. Count separately those who also have no owner key (`owner_pub` empty, recovery phrase never
   confirmed). Recovery on the Rust server needs a username and a registered owner key, so a
   recovery phrase is no way back in for them.
4. A week before the switch, count again. After the switch, someone still without a password or
   passkey can get in only if a device is still signed in when the switch happens: sessions carry
   over (the `access-tokens` secret and `CvRefresh` are copied), and a live session can still set
   a password, with one condition: if the account has an active encryption device, the server
   also asks for a proof signed by that device (`proven_change` for `account.set_password` in
   `rust/commonveil-server/src/identity.rs`). So it has to be that device's browser, still holding
   its keys, that sets the password; a session on any other browser is refused. Once that session ends, someone with no owner key **is locked out** for good, and
   someone with one needs their recovery phrase. So the switch waits until the count is zero (decision 2).

### 2. Rehearse on a copy

1. Install a new server with `deploy/install.sh` on a temporary name (for example
   `move-test.commonveil.online`, with its own DNS record).
2. Export from Base44 and import. Compare the counts and hashes.
3. Check: an email-only account that set a password in step 1b signs in with its username and
   password, and one that didn't is refused with `SIGN_IN_REQUIRED`. Also check that a session
   started on Base44 before the copy still works on the new server and can set a password, both
   for an account with no encryption device and, signed by that device, for one with one; and that
   the same request from another browser of an account with a device is refused. An existing account can sign in with its password and with a passkey (passkeys won't
   work on the temporary name, so this part waits for the real cutover), message history loads
   and decrypts on a device that already has the keys, server channels and roles look right, a
   push notification arrives, and another Commonveil site still sees this one.
4. Use a test account for the checks, and delete it permanently afterwards.
5. Time how long the export and import take: that's the read-only window.

### 3. Prepare the switch

- Lower the DNS records' TTL for `commonveil.online` and `*.commonveil.online` to 5 minutes, at
  least 48 hours ahead.
- Make sure the new server's image is the release that matches what's running on Base44, so
  browsers don't see a different app version.
- Take a Base44 checkpoint.

### 4. The switch

1. Turn on the site-wide read-only switch on the Base44 site.
2. Final export, import, compare counts and hashes.
3. Point DNS at the new server; Caddy gets the HTTPS certificates.
4. Check sign-in (including passkeys), messages, push and federation, as in the rehearsal.
5. Announce that it's done.

### 5. The way back

If anything important fails in the first hours: point DNS back to Base44 and turn read-only mode
off. Anything written on the new server in the meantime would need copying back, which is why the
checks come straight after the switch and before the announcement.

## Risks

- **Records Base44 adds that the Rust server doesn't expect** (platform fields): the import keeps
  only fields in the schemas plus the standard ones, and the rehearsal shows anything dropped.
- **Browsers holding the old app** in their service worker: same origin, so the normal update path
  applies, but the app must be the same release on both sides at the switch.
- **Push subscriptions**: they belong to the browser and the push service, so with `CvSecret`'s
  push keys copied they keep working; if not, people's devices re-subscribe the next time they
  open the app.
- **Running a server is now on the project**: updates (the updater container), backups
  (`commonveil-server backup`) and monitoring. The self-hosting guide covers the first two;
  monitoring still needs choosing.

## After the move

- Build commonveil.online's image with the client core, as self-hosted sites already do (task 95).
- Remove the Base44 backend code (`base44/shared` and the Base44 build) once nothing uses it.
- Update `docs/SELF_HOSTING.md`, which today says there's no move from the hosted site, and the
  release notes.
