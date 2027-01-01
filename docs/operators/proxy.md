# Running the proxy

This guide is for an **operator**: someone who runs a service that other people's software calls, such as a notes service or an inference node. It covers `freehold proxy`, the piece of Freehold an operator runs.

A few words used throughout:

- An **end-user** is the person whose data it is.
- Their **agent** is the software that acts for them and calls your service.
- **MCP** (the Model Context Protocol) is the protocol the agent calls your service with.
- **Terms** are the end-user's own rules for what may be done with what the agent sends: how long it may be kept, whether it may be used for training, and so on. Terms are a list of **rules**, and each rule governs a **scope**, a named part of the end-user's data such as `notes`.
- **S-PAL** is the language terms are written in. Its specification is under [`spec/`](../../spec/).

## What the proxy does

The proxy stands in front of your MCP server. For each request an agent makes under terms, it:

1. **Checks** the terms against your **tolerance**, the strictest terms you are able to serve under.
2. **Refuses** the request if you cannot serve under those terms, or passes it on to your server.
3. **Tells your server** what you have committed to for that request.
4. **Signs a receipt** with your key and returns it with the result. The receipt is your signature on what you committed to.
5. **Writes** each step to your audit record.

Everything else passes through as plain MCP.

## What the proxy does not do

**It does not make your server keep the commitment.** The proxy refuses and signs. If it signs a receipt that says "kept no longer than an hour, never used for training", then keeping to that is your server's job. A server that ignores the commitment leaves you having signed for something you do not do.

It also does not:

- **End TLS.** It speaks plain HTTP. Put it behind whatever handles HTTPS for you (a reverse proxy or load balancer), set up as [TLS in front of the proxy](#tls-in-front-of-the-proxy) says.
- **Check who is calling.** Authentication stays with your server or with whatever sits in front of the proxy.
- **Speak to a server over stdio.** The server behind must be reachable over HTTP.

## What you need

- **An MCP server reachable over HTTP** (MCP's "streamable HTTP" transport) **that speaks MCP 2026-07-28.** The proxy tells agents what you serve under by adding to your server's answer to `server/discover`, a request that revision introduced. A server on an older revision never gets to say it.
- **Agents that speak MCP 2026-07-28 too.** The proxy learns that an agent understands terms from what that revision has the agent send with every request. An older client counts as sending no terms.
- **The `freehold` binary.** From a checkout, `make build` writes `bin/freehold`. Or build the container image: `docker build -f cmd/freehold/Dockerfile -t freehold .`

The image runs as an unprivileged user (uid 65532) and keeps its key and audit record in `/var/lib/freehold`. [`demo/operator/compose.yml`](../../demo/operator/compose.yml) shows it running.

## 1. Make your signing key

```bash
freehold key new operator.pem
```

This writes a new signing key (Ed25519) to `operator.pem`, readable by you alone, and prints its identifier, a `did:key`:

```
did:key:z6Mk...
```

The command writes the key and the directory that holds it to disk before it returns, so that the key survives a power cut. You must be able to read that directory, and the disk must be able to sync a file. The command makes no key if it cannot do this. On Windows, and on storage that cannot sync a folder, the folder is not written to disk, so a new key can still be lost in a power cut: see [the limits](#limits-to-know-about).

The identifier is how end-users know a receipt is yours. Give it to the people whose agents will call you.

Keep the file safe and keep a copy. Whoever holds it can sign as you, a lost key cannot be made again, and the command never writes over a file that is already there.

**The proxy will not start if anyone but the file's owner can read the key.** That matters most in a container: a key made on your machine belongs to you, not to the user the image runs as, and a secret mounted with the usual read-for-all permissions is refused. Make the key with the image, on the volume it will be read from, as the demo does, or give the file to uid 65532 with owner-only permissions.

## 2. Write the configuration

The configuration is a TOML file. A commented example is in [`cmd/freehold/testdata/proxy.toml`](../../cmd/freehold/testdata/proxy.toml).

```toml
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:9000"
key_file = "operator.pem"
audit_file = "audit.jsonl"
terms = "required"

[tolerance]
custody = "federated_operator"
retention_min_seconds = 0
training = "forbidden"
aggregation = "forbidden"
resale = "forbidden"
```

| Key | What it says |
|---|---|
| `listen` | The address the proxy listens on. |
| `upstream` | The URL of your MCP server. `http` or `https`, with no user name or password in it. |
| `key_file` | Your signing key. |
| `audit_file` | Your audit record. It is made if it is not there, and only ever added to. The proxy must be able to read the directory that holds it, because it writes that directory to disk at each start so that a new record survives a power cut. It does not start if it cannot. |
| `batch_dir` | Optional for the proxy, which does not use it. The directory `freehold audit batch` saves your batches in ([step 6](#6-save-a-batch-each-day)). |
| `terms` | `"required"`: no tool call, resource read or prompt is served without terms. `"optional"`: such a request is served as plain MCP, with no receipt. That includes a request from an older client that sent terms the proxy could not see. |
| `max_body_bytes` | Optional. The largest request, and the largest single response message, the proxy reads. 4 MiB if not set. |

A path in the file that is not absolute is taken from the directory the file is in.

### The tolerance

The tolerance is a limit on what you agree to. It can only cause a refusal. It is never what you commit to for a request: that is always what the end-user's rule says, and what their rule does not say, it does not permit. The one exception is custody: a receipt always states your own custody level.

Every key must be stated. None has a default.

| Key | What it says |
|---|---|
| `custody` | Your custody level: whose hands the data is in when it is with you. One of `device_only`, `owned_hardware`, `community_node`, `federated_operator`, `attested_enclave` or `any`. A request whose rule does not let data go as far as your level is refused. |
| `retention_min_seconds` | The shortest time you need to keep what you are sent for. `0` says you need to keep nothing. A rule that allows less time than this is refused. |
| `training`, `aggregation`, `resale` | The least a rule must permit for you to serve under it. `"forbidden"` serves whatever the rule says. |

The values each of these may take are in the S-PAL specification.

Two things about custody that may surprise you:

- **A rule that says nothing about custody lets data go no further than the end-user's own hardware.** An operator at `community_node` or beyond refuses a request under such a rule.
- **A rule that requires attestation is always refused**, whatever your level. The proxy cannot yet prove what hardware it runs on, so it does not sign for it.

### The file is read strictly

A limit you meant and that was never applied is worse than a proxy that does not start. So the proxy refuses to start on a key it does not know (most likely a misspelling), on a tolerance limit left unstated, or on a value it cannot use. It reports as many of these as it can at once, not one per run.

## 3. Run it

```bash
freehold proxy --config proxy.toml
```

Four flags stand in place of the file's values, for what tends to differ from machine to machine: `--listen`, `--upstream`, `--key-file` and `--audit-file`. A path given by a flag is taken from the directory you run the command in, as any command's is.

On starting, the proxy prints one line to standard output:

```
listening on 127.0.0.1:8080 as did:key:z6Mk...
```

It logs to standard error. The first log line gives your identifier and your tolerance, so you can see what the proxy is answering with. If the upstream is plain `http` on another machine, it warns you: what end-users send would travel to your server in the clear.

To stop it, interrupt it or send it SIGTERM. It takes no new requests, gives those in flight five seconds, then closes what is still open. A second interrupt stops it at once.

## 4. Make your server keep the commitment

On every request the proxy passes on under terms, it adds what you have committed to, in the request's `_meta`:

```json
"_meta": {
  "earth.freehold/commitment": {
    "request_id": "0195c1f2-5c1e-7a52-9d2f-3f6f6f1f7a10",
    "terms_hash": "<64 lowercase hex characters>",
    "context_scope": "notes/2026/meeting-notes",
    "custody": "federated_operator",
    "retention_seconds": 3600,
    "training": "forbidden",
    "aggregation": "forbidden",
    "resale": "forbidden"
  }
}
```

Your server reads this and holds whatever it stores, logs or learns from the request to it. `request_id` is the handle on the receipt and on your audit lines, so you can tie what your server did to what you signed.

Two rules make it safe to rely on:

- **Only the proxy writes it.** The proxy removes a commitment that a request arrives with. A request that reaches your server without one was not made under terms.
- **Only the proxy may reach your server.** Anything that can call your server directly can write a commitment of its own, and the proxy has no way to prove to your server that a request came from it. So your server must listen only where the proxy alone can connect: a private container network, or a machine nothing else runs on. A loopback address on a machine other software shares does not meet this.

[`demo/operator/server`](../../demo/operator/server/main.go) is a small MCP server, written with the official Go SDK, that shows where a tool reads the commitment.

## 5. Read your audit record

The audit record is a file of JSON lines. A file the proxy makes is readable by you alone; a file that was already there keeps the permissions it had.

A line holds the request's method, the hash of its terms, its scope, its nonce (the one-time number the agent sent with it), and what you committed to. It never holds the request's arguments or the answer.

| `outcome` | What it says |
|---|---|
| `accepted` | You took the request on, under the conditions the line gives. It is written before the request is passed on. |
| `served` | The request was answered. The line holds the receipt you signed, and it is written before the receipt is sent. |
| `failed` | An accepted request ended with no result, and so with no receipt. You were still sent it, and the conditions still bind. |
| `refused` | You refused the request. The line gives the reason. |

A refused request looks like this:

```json
{"time":"2026-11-20T21:18:36.880985673Z","outcome":"refused","method":"tools/call","reason":"terms_required"}
```

One kind of request leaves no line: a request without terms from a client that does not speak the terms extension, turned away because you require terms.

**If the record cannot be written, no new request is served under terms.** The proxy writes the `accepted` line first and passes a request on only once that line is on disk. After one failed write the proxy records nothing more, and answers every new request under terms with an error, **until you restart it**. Freeing disk space alone does not bring it back. Watch the disk the record is on.

A request that was already accepted when the write failed gets an error in place of its answer, and no receipt. The proxy gives out no receipt that is not in the record. How that request ended may be missing from the record, or cut short. The proxy's log says so when it happens.

## 6. Save a batch each day

A receipt says when you signed it, but only in your own words. Freehold's answer is to timestamp your receipts on Cardano: once a day, one hash that stands for that day's receipts is written to the chain. An end-user can then show that a receipt existed by that block, and so that it was not written later. The specification is [`audit-anchor.md`](../../spec/protocols/audit-anchor.md).

The first half of that is yours to run today. `freehold audit batch` reads the receipts the proxy has recorded since the last run and saves them as one **batch**. Writing the batch's hash to Cardano, and handing an end-user the proof for a receipt, are not built yet.

Name a directory for the batches in the configuration. Put the line with the other top-level settings, above `[tolerance]`. Below that heading it would be read as a tolerance limit and refused.

```toml
batch_dir = "batches"
```

Then run the command once a day, at a time you keep to, from whatever schedules jobs on your machine:

```bash
freehold audit batch --config proxy.toml
```

```
saved batch 000001 with 214 receipts
```

`--audit-file` and `--batch-dir` stand in place of the file's values. The command reads only `audit_file` and `batch_dir`, so it also runs from a file that holds nothing else. The directory that holds `batch_dir` must already be there. Keep it private to your account as well: an account that can write to it could swap `batch_dir` for an empty one. The command must be able to read that directory, because it writes it to disk on every run so that a new `batch_dir` survives a power cut. On Linux and macOS the command refuses a `batch_dir` that belongs to another account, or that its group or everyone can write to, because another account could then add or remove batches. Run the command as the account that owns the directory, and `chmod 700` it.

What to know about it:

- **It is safe to run while the proxy runs.** It only reads the audit record. A receipt the proxy is still writing is picked up by the next run.
- **Every run saves a batch**, also when there was nothing new to read. A day with no receipts then looks the same from outside as a day with up to 1,024. A batch of more than 1,024 receipts shows its size, rounded up to a power of two.
- **Each batch is a numbered directory**, and each run picks up where the newest one stopped. Keep every batch, and do not rename or edit one: a batch that is gone or changed can no longer back the proofs of its receipts.
- **Keep your own files out of `batch_dir`.** The command removes any directory there whose name starts with `.batch-`, because that is what a run that was cut short leaves behind, and it stops on a file named like a batch.
- **A batch holds secrets.** Its `batch.json` is what keeps one end-user's proof from showing anything about another end-user's receipt. The directory is readable by you alone. Back it up as carefully as your signing key, and do not publish it.
- **Two runs at once cannot collide.** The second stops and says the batches are in use.
- **What it skips or rejects, it reports** on standard error. It still saves the batch, and then ends with an error, so that whatever schedules the command flags the run. The next run starts after that batch and is not affected. It skips a line of the audit record that is not an audit line, such as one a full disk cut short. It rejects a receipt that is malformed or that its signature does not cover. A rejected receipt is in no batch, and the command says which one it was, counted among the receipts that run read, and why.

**Do not rotate the audit record.** Nothing moves it aside or starts a new one for you, and there is no routine for doing so yet. If a log rotation tool moves or shortens the file, every later run stops as described next, and no new receipt is put in a batch until you repair it.

**If the audit record is not the one the last run read, the command stops and saves nothing.** It remembers the last line it read. If that line is no longer where it was, because the file was replaced, shortened or restored from an older copy, it reports that the audit record is not the one that was read before. Nothing overrides this. The check looks at that one line only. It does not notice a change to the lines before it, so check a record you have restored yourself before you run the command on it. Put back the record the earlier batches were made from. If you cannot, keep the old directory and name a new, empty `batch_dir`: the command then reads the record you have from its start. A receipt that is in an old batch and still in the record lands in a new batch as well. That is a repair and not a routine, because a receipt is meant to be in exactly one batch.

## What an agent sees

To an agent, the proxy is your server.

- **What you serve under.** The answer to MCP's `server/discover` request gains an entry, `capabilities.extensions["earth.freehold/spal"]`, with your identifier, your tolerance and whether you require terms.
- **A receipt.** The result of a request made under terms carries `_meta["earth.freehold/receipt"]`.
- **A refusal.** An MCP error (a JSON-RPC error) with code `4030`, whose `data["earth.freehold/refusal"].reason` is one of:

| Reason | What it says |
|---|---|
| `terms_required` | The request carries no terms, and you serve nothing without them. |
| `cannot_honour` | You cannot keep a condition of the rule that governs the request. The refusal names the condition. |
| `condition_not_understood` | The terms ask for something the proxy does not understand. |
| `scope_not_governed` | No rule in the terms governs the data the request concerns. |
| `terms_unknown` | The request names terms by their hash, and the proxy does not hold them. The agent sends them again. |
| `terms_mismatch` | The terms sent do not have the hash the request names. |
| `terms_malformed` | What the request carries about its terms is not well formed. |

A client that does not speak the terms extension (the part of MCP that carries terms and receipts, `earth.freehold/spal`) gets MCP's own error for a missing capability (`-32021`) when you require terms.

The full protocol is in [`spec/protocols/mcp-terms-extension.md`](../../spec/protocols/mcp-terms-extension.md).

## TLS in front of the proxy

Whatever ends TLS for you must accept TLS 1.3 only, with a key exchange that pairs a classical exchange with ML-KEM ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). The requests carry an end-user's prompts and context. Traffic recorded today under a classical key exchange can be decrypted once a quantum computer exists, and a paired exchange stays private if either half is later broken.

An end-user's agent connects with TLS 1.3 and offers only `SecP384r1MLKEM1024`, `X25519MLKEM768` and `SecP256r1MLKEM768`. An endpoint that accepts none of them cannot be reached at all.

With nginx on OpenSSL 3.5 or later, these two lines do it ([`ssl_ecdh_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve)). The first group is in a tuple of its own, which makes nginx ask for it from any client that supports it:

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve "SecP384r1MLKEM1024 / X25519MLKEM768:SecP256r1MLKEM768";
```

To check an endpoint, connect with OpenSSL 3.5 or later and read the group it reports. The second command offers only a classical exchange and must fail:

```bash
openssl s_client -connect notes.example:443 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"
openssl s_client -connect notes.example:443 -groups X25519 </dev/null
```

The hop from that endpoint to the proxy is plain HTTP, so keep the two on one machine or on a network nobody else can read.

## Limits to know about

- A request body may be up to `max_body_bytes` and take up to thirty seconds to arrive.
- The proxy holds the terms it has been sent in memory, up to 1024 of them, and forgets them when it stops. An agent whose terms are no longer held is told `terms_unknown` and sends them again.
- One proxy answers for one operator, with one key and one tolerance.
- `freehold audit batch` reads the whole of what is new in the audit record into memory, which is a few hundred bytes for each receipt.
- Some storage, such as some network shares, cannot write a folder's own entry to disk on request. A new key, a new audit record or a new batch there can be lost if the machine loses power just after it is made. Each audit line is still written to disk before its receipt is given out. Keep the key, the audit record and `batch_dir` on a local disk if you can. On Windows this holds on a local disk as well, because Windows offers no way to ask for it.
- On Windows, a file's permissions do not keep other accounts out the way they do on Linux and macOS. Keep the key, the audit record and `batch_dir` in a folder only your account can open. On Windows `freehold audit batch` also needs permission to write to the audit record, though it writes nothing, because Windows flushes a file to disk only for a writer.

## Try it

[`demo/operator`](../../demo/operator/) runs the proxy in front of the example server with Docker Compose, with a script that calls it as an agent would. See its [README](../../demo/operator/README.md).
