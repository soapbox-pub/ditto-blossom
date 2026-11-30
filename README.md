# ditto-blossom

A [Blossom](https://github.com/hzrd149/blossom) server for Nostr clients,
built to replace blossom.ditto.pub's blossom-server.

Against blossom-server 6.3.1, same four cores, production's data:

| | ditto-blossom | blossom-server | |
| --- | ---: | ---: | ---: |
| GET 1 KB | 321k/s | 1.9k/s | 170x |
| GET 64 KB | 147k/s (9 GB/s) | 1.8k/s | 80x |
| 404 | 403k/s | 4.3k/s | 95x |
| production's last day of requests, replayed | 21.7 GB/s, p99 106 ms | 0.47 GB/s, p99 4.6 s | 46x |
| uploads, 1 KB, 64 at once | 1,755/s | 299/s (and 503s) | 5.9x |
| uploads, 1 MB, 64 at once | 222 MB/s | 101 MB/s (and 503s) | 2.2x |

Uploads are durable before they're acknowledged.

## What it serves

- BUD-01: `GET`/`HEAD /<sha256>[.ext]`, ranges, conditional requests, CORS,
  `X-Reason` on errors
- BUD-02: `PUT /upload`
- BUD-04: `PUT /mirror`, public addresses only
- BUD-06: `HEAD /upload`
- BUD-08: NIP-94 tags in descriptors
- BUD-09: `PUT /report`
- BUD-11: Nostr auth tokens
- BUD-12: `DELETE /<sha256>` by owner, and `GET /list/<pubkey>` (off by
  default)

Not BUD-05 or BUD-07.

Compressible blobs are served brotli or gzip. All blobs are served with
`nosniff` and, except PDFs, `Content-Security-Policy: sandbox`.

## How it's built

- hyper, HTTP/1.1; large blobs sent with sendfile(2).
- LMDB for metadata; blobs up to 16 KiB inline, larger ones as files under
  `blobs/ab/cd/`.
- One writer thread commits each batch in one durable transaction.
- Reads write nothing; last-read days are folded in every five minutes.

## Running it

Use **ext4 or xfs**. On ZFS, use an ext4 zvol, not a dataset, and run
`fstrim` on a timer.

```sh
cargo build --release
cp target/release/ditto-blossom /usr/local/bin/
cp contrib/ditto-blossom.toml /etc/ditto-blossom.toml   # set data and public_url
useradd --system --home /var/lib/ditto-blossom ditto-blossom
cp contrib/ditto-blossom.service /etc/systemd/system/
systemctl enable --now ditto-blossom
```

If `data` isn't `/var/lib/ditto-blossom`, change `ReadWritePaths` in the
unit. Logs are JSON lines on stdout.

### Limits

`[upload] max_size` caps a blob's size, `per_minute` the uploads and
mirrors one address (one /64 for IPv6) may start a minute, and
`bytes_per_hour` how much they may bring in an hour (1 GiB unless set). An
upload is counted by its Content-Length before it's read, a mirror by the
other server's Content-Length, or by what arrived if it sent none; blobs
already here and named by `X-SHA-256` cost nothing. A blob larger than the
hour's allowance goes through only when none of it is spent, and uses up
the hours after it. Past the allowance, clients get 429 with
`Retry-After`. Pubkeys in `exempt`, hex, skip all three, but not bans,
when they sign the request's auth token:

```toml
[upload]
exempt = ["<hex>"]
```

## Taking over from blossom-server

```sh
ditto-blossom import -c /etc/ditto-blossom.toml \
  --sqlite /path/to/blossom-server/data/sqlite.db \
  --blobs /path/to/blossom-server/data/blobs
```

Hard-links files in (`--copy` to copy instead), adds missing owners, and
can be rerun. `--verify` hash-checks every file.

Run `import`, `remove` and `ban` as the server's user
(`sudo -u ditto-blossom …`); they can run beside the server.

`ditto-blossom remove SHA256...` deletes blobs, whoever owns them.

## Banning

```sh
ditto-blossom ban -c /etc/ditto-blossom.toml \
  [--reason TEXT] [--hold] [--pubkey HEX]... [SHA256]...
```

A banned blob is deleted and can't be stored again by anyone. A banned
pubkey can't upload or mirror, and the blobs only it owns are
**suspended**, not deleted: they're no longer served or listed, and their
uploader can't delete them, but they're kept, file and owners, and lifting
the ban brings them back. Blobs others also own are left alone.

`--hold` keeps the blobs it names where they are as evidence of child
sexual abuse material instead of deleting them (see [Evidence](#evidence)),
and records the uploaders' suspended blobs as their context.

`unban` lifts bans, and a pubkey's suspended blobs come back (unless
another of their owners is banned); `bans` lists them.

```toml
protected = ["<hex>"]
```

No ban can name a **protected** pubkey: not `ban --pubkey`, the dashboard,
or a scan match, which takes only the matching blob. Protect keys that
upload for many people, like another server's (Spinster signs every upload
with one key). Keys in `upload.exempt` are protected too.

```sh
ditto-blossom restore -c /etc/ditto-blossom.toml \
  [--owner HEX]... [--except SHA256]... [--verify] DIR
```

puts back blobs a ban deleted by mistake, from copies kept in DIR (as
bans did before blobs were held in place): each is unbanned, linked back into
place and given back to the owners its `<sha256>.json` names, or
`--owner`, and its copy removed. `--except` leaves the blobs it names, the
ones really banned, where they are.

### Sharing bans with other servers

Servers can follow each other's bans and unbans, however they were made:
`ban`, the dashboard, Shield or the explicit-media scanner.

```toml
[moderation]
# Tokens, a line each (32+ characters), that peers read this server's
# decisions with.
tokens_file = "/etc/ditto-blossom-moderation-tokens"
pull_every = 60

[[moderation.peers]]
url = "https://blossom.example.org"
token_file = "/etc/ditto-blossom-peer-example"   # the token it gave you
skip = ["scan:"]   # don't follow bans whose reasons start with these
```

A peer's ban is carried out as one made here: what's stored of it is
deleted, a CSAM ban's preserved first in `admin.preserve`, and a banned
pubkey taken off blobs others own too. Keys in `upload.exempt` aren't
banned. For each blob or pubkey, the latest decision wins, wherever it
was made, so an unban on either server lifts the ban on both, and
decisions coming back from a peer change nothing. `skip = ["scan:"]`
leaves out the explicit-media scanner's refusals, for a server that
doesn't refuse explicit media itself.

Decisions are served at `GET /moderation/decisions` to holders of a token,
with `Cache-Control: no-store`.

## Admin dashboard

```toml
[admin]
listen = "127.0.0.1:3001"
pubkeys = ["<hex>"]
# url = "https://admin.example.com"   # if not reached at http://<listen>
# preserve = "/var/lib/ditto-blossom/evidence"
# cdn = "Cloudflare"
# labels = "/var/lib/ditto-blossom/labels.json"
# embeddings = "/var/lib/ditto-blossom/embeddings.jsonl"
```

Sign in with a NIP-07 extension (one NIP-98 event, signed for `url`). The
session lasts 12 hours and ends on restart.

Reach it by SSH tunnel (`ssh -L 3001:127.0.0.1:3001`), or proxy its own
host name to it over https and set `url`; plain http is only allowed on
loopback. A page that gets your extension
to sign a kind 27235 event for that URL can sign in as you, so have the
extension ask before signing.

It has Review (new media one at a time), Reports, Bans, Evidence, a Media
grid, Usage, and search by blob or pubkey. Media is blurred by default,
and shown as thumbnails the server makes, a video's from its first frame
(by `[scan] ffmpeg`), so a page of it doesn't come full size through
whatever is in front of `public_url`; opening one fetches the original.
Uploaders' names and pictures come from their Nostr profiles, which your
browser asks `admin.relays` for.

With `cdn` set, each deletion's URLs are listed under **Purge**, to purge
from the CDN.

With scanning on and `labels` and `embeddings` set, **Looks fine** and **Not
allowed** label the file clean or explicit for `train`, and save its
embeddings so it can be trained on after it's deleted.

### Child sexual abuse material

**Child abuse…** bans the blob and its uploaders (but protected keys),
holding it as evidence and suspending all else they uploaded, recorded as
its context (see [Evidence](#evidence)). The Evidence tab lists each blob
held, with its report to NCMEC: **Report to NCMEC** files it (see
[Reporting to NCMEC](#reporting-to-ncmec)), **Preview report** shows what
would be sent, and **Legal hold** keeps it past its year. Without a
CyberTipline login, **Copy details** gives what NCMEC's web form asks, and
the report's number can be entered by hand. The dashboard's Help covers the
rest.

### Evidence

Child sexual abuse material isn't deleted when it's banned, nor copied
anywhere: it's **held** where it is in the store. A held blob is never
served, listed or shown (not even as a dashboard thumbnail), and can't be
deleted by its uploader, `remove`, or another ban. Its record is kept in
the database: size, type, when it was uploaded, its uploaders, user
reports, why it was banned, what found it (`detections`) and its report to
NCMEC. A year after the report is made (18 U.S.C. § 2258A(h)), the blob is
deleted, unless it's on a legal hold; its record and its ban stay. What was
done (bans, matches, reports, holds, deletions) is kept in the database's
history (`GET /api/history` on the dashboard).

Unbanning the blob itself releases it: a person's decision that it isn't
what it was banned as. Unbanning its uploader doesn't.

```sh
ditto-blossom migrate-evidence -c /etc/ditto-blossom.toml [DIR]
```

brings an evidence folder from before (`admin.preserve`, `data/evidence`,
`scan.evidence`, or DIR: `<sha256>` copies and `<sha256>.json` records) into
the store, held, and the database, moving the copies into place.

## Refusing explicit media

Off by default. With `[scan]` enabled and `model` and `head` set, uploads
and mirrors that are images, video, pages or PDFs are scored, and refused (403) at or above the
threshold. The bytes decide what a file is, not its declared type.
Encrypted and other non-media files pass unscanned.

The score is a linear head, trained on your labels, over CLIP ViT-B/32
embeddings.

```sh
contrib/clip-model.py /var/lib/ditto-blossom/clip-b32.onnx
ditto-blossom train -c /etc/ditto-blossom.toml --labels labels.json \
  --out /var/lib/ditto-blossom/head.json --catch 0.99
```

`labels.json` is `{"<sha256>": "explicit" | "clean"}`. A few thousand is
enough. The threshold is chosen by cross-validation to catch `--catch` of
the explicit. `--cache FILE` keeps embeddings so removed blobs can still
be trained on. A head only loads with the encoder it was trained on.

Scans look at: EXIF-rotated images; long images in square pieces;
transparency over white and black; frames across animations; keyframes of
every video stream (via ffmpeg, also for AVIF, HEIC, JPEG XL); data-URI
images in HTML and SVG; images in PDFs. The highest score counts.

Media that can't be decoded or fully examined is refused (422) by default.
A refused blob is banned with its score as the reason; `unban` lifts it.

### Background scanning

With `background = true`, uploads are stored at once and scanned after; a
refused blob is then deleted. With `hold` (default on) blobs return 503
until scanned. Past 1,000 waiting, uploads are scanned before storing.
Each address has at most four scans at once (429 beyond).

Stored blobs aren't rescanned. To check them (given files, `scan` scores
them; given none, it asks Shield instead):

```sh
ditto-blossom scan -c /etc/ditto-blossom.toml --refused /var/lib/ditto-blossom/blobs
```

Blobs of 16 KiB or less are in LMDB and aren't covered.

### Cost and ffmpeg

About 8 images a second per worker, ~380 MB for the encoder. CPU only.

Use a static ffmpeg build. It runs with a 60-second limit, no new
privileges, 4 GiB of memory, Landlock (Linux 5.13+) limiting it to the blob
and system libraries, and no network: its own network namespace, or under
the systemd unit (which forbids namespaces) Landlock on Linux 6.7+. The
`ffmpeg_sandbox` log line at startup says what it got. Without both, the
server won't start (nor `scan` of files, or `train`), unless
`require_sandbox = false` lets ffmpeg run as confined as the kernel allows.
`ffmpeg = ""` passes those formats unscanned.

### Limits

- Encrypted blobs can't be scanned.
- **This is not CSAM detection.** That needs hash matching: see
  [Scanning](#scanning).
- The encoder sees 224x224 pixels.
- Not looked at: EXIF thumbnails, archives, PDF attachments, images a page
  links to.

## Scanning

With `[scan]` enabled and Shield's `username` and `password` set, each new image is
checked against known CSAM with
[Arachnid Shield](https://shield.projectarachnid.com/docs/), the Canadian
Centre for Child Protection's free API. The server hashes the image with
[PDQ](https://github.com/facebook/ThreatExchange/tree/main/pdq) itself and
sends only the hash, so resized and recompressed copies of known images
match too, and no image leaves the server. JPEG, PNG, WebP, GIF (its first
frame) and BMP are hashed; video and other formats aren't yet.

A match is dealt with as the dashboard's **Child abuse…** deals with
CSAM: held as evidence (one refused on upload is stored, held), and banned
with its uploaders (protected keys lose the blob but keep their key and
the rest), whose other blobs are suspended and recorded as its context.
Its record gains a detection: when, how it came (`upload`, `mirror`,
`retry` or `scan`), who sent it and from what address, its PDQ and what
Shield said. With `ncmec.auto`, its report to NCMEC is queued.
`alert_command` is run with the match (JSON) on stdin, to tell someone.
The server answers 403. A US provider must report what it finds to
[NCMEC](https://report.cybertip.org/) and preserve it for a year.

If Shield can't be asked, the image is kept and queued, and asked about
again every `retry_every` seconds, so an outage doesn't stop uploads. A
match found then is dealt with the same way.

```sh
sudo -u ditto-blossom ditto-blossom scan -c /etc/ditto-blossom.toml [--dry-run]
```

given no files, asks about every image already stored, a hundred hashes a
request, beside the running server. It logs `scan_progress` with the seq
it's reached; if it stops, `--from SEQ` carries on; `--limit N` stops after
N blobs, to time a slice first. `--dry-run` lists matches and touches nothing.
`ditto-blossom pdq FILE...` prints the hashes it would send.

## Reporting to NCMEC

```toml
[ncmec]
username = "..."   # the CyberTipline login NCMEC gives a registered provider
password = "..."
auto = true             # report what this server finds without being asked
report_harmful = true   # Shield's "harmful-abusive-material" too
first_name = "..."      # who reports, as NCMEC shows it
last_name = "..."
email = "abuse@example.com"
phone = "..."
platform = "blossom.example.com"
company_template = "Who you are, how to serve legal process, how long evidence is kept."
# url = "https://exttest.cybertip.org/ispws"   # NCMEC's test environment
```

Reports go by NCMEC's [API](https://report.cybertip.org/ispws/documentation/).
Each says where the blob was served, who uploaded it from what address,
that the account is banned, what found it (Shield's verdict, the PDQ) and
that no one here viewed it, with the blob and its SHA-256 and MD5. NCMEC's
report number is noted on its record, which starts its year.

The server files what's queued every 30 seconds: with `auto`, each blob
banned as CSAM here (a Shield match, or **Child abuse…**), but not what a
peer found, which is theirs to report; and whatever an admin asks for on
the dashboard. A report that fails is withdrawn and tried again, waiting
longer each time (up to six hours); after three failures `alert_command`
is told.

```sh
ditto-blossom report -c /etc/ditto-blossom.toml [--all] [--dry-run] [SHA256]...
```

files them by hand: those named, or with `--all`, each not yet reported.
`--dry-run` prints what would be sent.

Logins, Shield's and NCMEC's, can be given as `username` and `password` in
the config (keep it readable by the server alone), or as `credentials_file`,
a file holding `username:password`.

## Developing

```sh
cargo clippy --all-targets
cargo test
```

Scanning tests use a stand-in model that flags red; video tests need
`ffmpeg` on the path. Benchmark against the real model:

```sh
NSFW_MODEL=clip-b32.onnx NSFW_HEAD=head.json NSFW_IMAGES=some/pictures \
  cargo test --release bench_uploads -- --ignored --nocapture
```

License: AGPL-3.0-or-later.
