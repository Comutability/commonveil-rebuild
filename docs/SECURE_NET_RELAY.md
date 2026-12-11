# Independent Secure Net inbox/outbox trial in Commonveil Rust

**Status: experimental, unaudited, disabled by default.** The hosted
Commonveil application does not offer this service. It has not passed a
real third-party interoperability or independent security assessment.

This separate Rust module stores independent CVP-017 actors and encrypted
messages in a separate SQLite database named
`secure-net-relay-experimental.sqlite`. It does not use or change
Commonveil accounts, existing `commonveil/1` federation, rooms, sessions,
private histories or inboxes. Commonveil remains an adopting application,
not Secure Net's mandatory server or identity authority.

## Docker controls

Both settings are disabled or empty for ordinary self-hosted installations:

```env
EXPERIMENTAL_SECURE_NET_RELAY=false
SECURE_NET_RELAY_ADMIN=
```

**Test on an isolated disposable server and independent data volume only.**
Set a long, random, URL-safe operator token of at least 32 characters to
enable manual actor registration and site-key pinning. Keep the token
private. Docker operators can inspect container environment secrets.

## Independent actor and endpoint operations

| Method | Prototype URL | Who may call it |
| --- | --- | --- |
| GET | `/cvp/v2/relay/site` | Read public experimental site key, sealed relay keys and endpoints |
| POST | `/cvp/v2/relay/admin/actors` | Operator registers signed independent CVP-017 actor documents |
| POST | `/cvp/v2/relay/admin/choose` | Operator records the person's decision on a fork: the head this site follows |
| POST | `/cvp/v2/relay/admin/trust` | Operator manually pins another site's Ed25519 and PQ relay keys |
| GET | `/cvp/v2/actor/{actor}` | Fetch a signed, discoverable actor document |
| POST | `/cvp/v2/actor/update` | Actor credential sends a newer version 2 document and identity log (SNIP-0013) |
| GET | `/cvp/v2/actor/{actor}/log` | Public: a version 2 identity's log, this site's receipts and its receipt key |
| POST | `/cvp/v2/actor/{actor}/log` | Anyone: up to 50 signed operations for an identity hosted here (stored and receipted, append-only) |
| POST | `/cvp/v2/prekeys` | Actor credential publishes independently signed public device prekeys |
| GET | `/cvp/v2/prekeys/{actor}/{device}` | Public, atomically consumes one-time device prekeys |
| POST | `/cvp/v2/outbox` | Local actor credential submits bounded recipient/envelope entries |
| GET | `/cvp/v2/mailbox?device={device}` | Site-local actor credential retrieves opaque encrypted mail |
| POST | `/cvp/v2/mailbox/ack` | Actor credential acknowledges specific device mail |
| POST | `/cvp/v2/deliver` | Remote site, manually pinned keys, both signed and PQ sealed |
| POST | `/cvp/v2/outbox/flush` | Operator initiates queued remote deliveries |

The admin actor registration API takes a **genuinely signed** independent
actor document under a single `document` property. The operator must
authenticate its owner through a trusted channel. The site issues a random
site-local actor credential **once**, and stores only its SHA-256 digest.
This is not a cryptographic proof that a specific recipient device holds
a private decryption key.

An outbox request uses the CVP-019 list shape:

```json
{
  "items": [
    {
      "host": "recipient.example",
      "to": "recipient-actor-id",
      "envelope": {
        "v": 2,
        "mode": "direct",
        "device": "recipient-device-id",
        "message": {
          "v": 2,
          "h": "base64url-header",
          "c": "base64url-ciphertext"
        }
      }
    }
  ]
}
```

These are **shape placeholders, not valid credentials or encrypted
messages**. The site validates the complete envelope and destination.
This prototype supports version 1 and 2 encrypted **direct** envelopes
only. Other audience, group and public modes are rejected until their
separate membership and signed-content rules are implemented.

## Site-to-site authentication and queues

The operator pins a peer site's Ed25519 public signing key and CVP-015
post-quantum relay public keys. Unknown sites and unexpected key changes
are refused. Deliveries use a CVP-005 signed request and its ML-DSA-65
signature, with the body sealed using P-256 + ML-KEM-768 and AES-256-GCM.
The destination checks the site, date, nonce, digest, signatures and
sealing **before** accepting an envelope.

Mailboxes and replay records are kept in private SQLite transactions
with a full-synchronous write policy. A nonce is consumed durably so a
replayed request after server restart fails. One-time signed public
prekeys are atomically consumed. Mailbox reads do not delete entries
until a valid acknowledgement or the 30-day retention period expires.

Remote messages are durably queued. The operator invokes the experimental
flush operation to attempt delivery; a failed delivery stays queued.
Only a validated sealed acknowledgement permits removal of the queued
message. **No automatic retry worker is included.**

```text
Independent app A          Site A                 Site B          Independent app B
device-sealed message -> outbox queue -> signed + PQ sealed deliver -> mailbox
                                                                    |
                                                              device decrypts
```

## Instance federation policy

The experimental relay follows its self-hosted operator's
[SITE_POLICY.md](SITE_POLICY.md) choices before placing remote ciphertext
in its outbox, accepting a signed remote delivery or flushing the queued
messages. A suspended or unapproved remote hostname cannot circumvent
the host's policy by choosing these trial endpoints. The relay remains
disabled by default and unaudited.

## Lasting identities (draft SNIP-0013)

The relay also hosts version 2 Secure Net identities: a signed log of a
person's keys, handles and home sites, whose id stays the same when keys
change. Registration is the same operator call with
`{"document": <v2 actor document>, "log": {"ops": [...], "receipts": [...]}}`.

- The person holds every key. The site checks the log, never signs for the
  person, and refuses a log whose `hosts` don't include this site.
- The site signs a receipt (`actor.receipt`) for each operation it hasn't
  seen before, with its own hybrid receipt key, created once and kept with
  the site's other federation keys. `/cvp/v2/relay/site` publishes the
  public half under `identity_log.receipt_key`.
- The site pins the log head it accepted. A rollback is refused. A recovery
  fork needs receipts from three independent sites; one relay only has its
  own, so a contested recovery is **not** accepted here automatically. The
  log keeps both branches and serves them, so other sites can decide.
- Storage follows SNIP-0013's host rules: one main chain (extensions of
  the head this site follows, first come first kept) plus at most a few
  recovery branches of up to 32 operations. A recovery from before a
  takeover always has room. Nothing stored is ever removed.
- Anyone may post signed operations for an identity hosted here, so an
  owner whose credential or device a thief has can still get a recovery
  stored and receipted. Valid extensions of the head move it; a recovery
  branch is only followed once the operator records the person's decision
  with `POST /cvp/v2/relay/admin/choose` (`{"actor", "head"}`). The holder
  then sends an actor document for that head. A valid end stops relaying.
  Operators should rate limit the public route at their proxy.
- When the site refuses a valid operation at a point of its main chain
  (say, a sibling signed with a stolen key), it still signs one receipt
  for the first such operation at each point, so it can witness the
  attempt when other sites judge a recovery.
- A person can move their primary handle to another domain with their own
  credential; only the operator can give them a different name on this site.
- Ending an identity deletes its credential, prekeys, mail and queued
  outbox items. The log stays public so other sites can see it ended.
- With the relay on, `/.well-known/webfinger` answers `acct:` handles of
  discoverable version 2 identities with a link to their actor document.
- A version 1 actor can't yet move to version 2 here under the same handle;
  the operator has to remove the version 1 registration first.

## Deliberate limitations

- No production-wide CVP-019 feature advertisement. The trial site
  document has an empty advertised feature set and is **not** the
  proposed brand-neutral well-known discovery endpoint of SNIP-0008.
- No independent external-app security audit, automated site discovery
  or independently verified real HTTPS exchange between separate vendor
  implementations. A Rust HTTP integration test now exercises two separate
  server processes, private SQLite databases, manual mutual site trust,
  authenticated post-quantum sealed delivery, the opaque recipient mailbox
  and the source's signed receipt. Both servers use the **same Rust
  implementation**, local test HTTP transport and a structural ciphertext
  fixture. This does not constitute two independent implementations or an
  actual end-to-end decrypted conversation.
- No Commonveil user-login integration. The actor bearer authenticates
  an actor, not the physical presence of a particular device. Never
  confuse it with a private recipient KEM-key possession proof.
- No public or audience/group envelope delivery, production group
  membership management, key-package distribution or full actor migration.
- Manual trust is operator-authorised. Backups, abuse controls, host
  authenticity, independent threat-model and real cross-provider audit
  are necessary before wider deployment.
- No history-key transport, full inbox cutover or source-account erasure.

See the independent
[Secure Net CVP-019 specification](https://github.com/Comutability/secure-net/blob/main/spec/CVP-019-delivery.md),
[CVP-015](https://github.com/Comutability/secure-net/blob/main/spec/CVP-015-quantum-resistance.md),
[SNIP-0008](https://github.com/Comutability/secure-net/blob/main/snips/SNIP-0008.md)
and [Comutability documentation](https://comutability.org/docs).
