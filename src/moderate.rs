//! `ditto-blossom ban`, `unban` and `bans`: keep blobs and uploaders out.
//!
//! A ban removes only the blobs it names, or for child sexual abuse
//! material, holds them where they are as evidence: never served, never
//! deleted until a year after their report to NCMEC (unless under a legal
//! hold), their records in the database's `evidence`. A banned uploader's
//! other blobs are suspended, not deleted: hidden, but kept, so a ban made
//! by mistake is undone by lifting it. Protected keys (`Config::protected`) can't be
//! banned at all. Safe beside a running server, as `remove` is: the writer checks
//! the bans in the transaction that would store a blob, so nothing banned
//! gets in once the ban is committed. The server bans the same way, through
//! its writer, when a scan finds a match.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::blobs::Files;
use crate::config::Config;
use crate::hash::Hash;
use crate::lmdb::RwTxn;
use crate::store::{Ban, Banned, Record, Store, flag};
use crate::upload::now;

/// Ban each target and take out what it names: a blob, or an uploader's
/// blobs (see `ban_txn`). With `hold`, the blobs named are held as evidence
/// rather than deleted.
pub fn ban(config: &Config, targets: &[Banned], reason: &str, hold: bool) -> Result<()> {
    let store = Store::open(&config.data)?;
    let files = Files::open(&config.data, 1, false)?;
    ban_in(&store, &files, targets, reason, hold, &config.protected()).map(|_| ())
}

/// Keys a ban never names: see `Config::protected`.
pub type Protected = HashSet<[u8; 32]>;

/// The records of the blobs it took out of view (removed, held or
/// suspended): what a cache in front may still hold copies of.
pub fn ban_in(
    store: &Store,
    files: &Files,
    targets: &[Banned],
    reason: &str,
    hold: bool,
    protected: &Protected,
) -> Result<Vec<Record>> {
    ban_with(store, files, targets, reason, hold, false, protected).map(|(gone, _)| gone)
}

/// `ban_in`, and with `uploaders`, the owners of the blobs named too (see
/// `ban_txn_with`). And how many uploaders that was.
fn ban_with(
    store: &Store,
    files: &Files,
    targets: &[Banned],
    reason: &str,
    hold: bool,
    uploaders: bool,
    protected: &Protected,
) -> Result<(Vec<Record>, usize)> {
    let mut txn = store.write_txn()?;
    let done = ban_txn_with(
        store,
        &mut txn,
        targets,
        reason,
        hold,
        now(),
        uploaders,
        protected,
    )?;
    txn.commit()?;
    let mut gone = Vec::new();
    for (seq, rec) in done.removed {
        files.remove(seq, &rec.hash)?;
        crate::info!("removed", "blob": rec.hash.hex(), "size": rec.size);
        gone.push(rec);
    }
    gone.extend(done.held);
    gone.extend(done.suspended);
    Ok((gone, done.uploaders))
}

/// Ban blobs as child sexual abuse material, with everyone who uploaded
/// them (but protected keys) and any `accounts` named besides: the blobs
/// are held as evidence, and those accounts' other blobs suspended and
/// recorded as its context. A blob that isn't stored is banned all the
/// same, so it can't be uploaded. The records of the blobs taken out of
/// view, and how many uploaders were banned.
pub fn ban_csam(
    store: &Store,
    files: &Files,
    hashes: &[Hash],
    accounts: &[[u8; 32]],
    protected: &Protected,
) -> Result<(Vec<Record>, usize)> {
    if hashes.is_empty() {
        bail!("CSAM is banned by the blob that's CSAM");
    }
    let targets: Vec<Banned> = hashes
        .iter()
        .copied()
        .map(Banned::Blob)
        .chain(accounts.iter().copied().map(Banned::Pubkey))
        .collect();
    ban_with(store, files, &targets, "CSAM", true, true, protected)
}

/// Take blobs out entirely, whoever owns them, without banning them. The
/// records of those that were here. Not a blob held as evidence.
pub fn remove_in(store: &Store, files: &Files, hashes: &[Hash]) -> Result<Vec<Record>> {
    let mut removed = Vec::new();
    for hash in hashes {
        let mut txn = store.write_txn()?;
        let Some(seq) = store.seq_of(&txn, hash)? else {
            crate::info!("remove_absent", "blob": hash.hex());
            continue;
        };
        let rec = store
            .record(&txn, seq)?
            .context("a blob without its record")?;
        if rec.has(flag::HELD) {
            bail!("{} is held as evidence, and can't be removed", hash.hex());
        }
        store.remove(&mut txn, seq, &rec)?;
        txn.commit()?;
        files.remove(seq, hash)?;
        crate::info!("removed", "blob": hash.hex(), "size": rec.size);
        removed.push(rec);
    }
    Ok(removed)
}

/// What a ban did: the blobs it removed, their files for the caller to
/// remove once it commits; those it held as evidence, and suspended; how
/// many uploaders of the named blobs it found and banned.
pub struct Done {
    pub removed: Vec<(u64, Record)>,
    pub held: Vec<Record>,
    pub suspended: Vec<Record>,
    pub uploaders: usize,
}

/// A ban's work within `txn` (see `Done`). A blob named is removed, or with
/// `hold` kept where it is as evidence, its record in `evidence`. A banned
/// uploader's other blobs that no one else unbanned owns are suspended:
/// hidden, kept, and back when the ban is lifted; with `hold`, recorded as
/// the named blobs' context. If a protected key is named, nothing is done.
#[allow(clippy::too_many_arguments)]
pub fn ban_txn(
    store: &Store,
    txn: &mut RwTxn<'_>,
    targets: &[Banned],
    reason: &str,
    hold: bool,
    at: u64,
    protected: &Protected,
) -> Result<Done> {
    ban_txn_with(store, txn, targets, reason, hold, at, false, protected)
}

/// `ban_txn`, and with `uploaders`, the owners of the blobs named too (but
/// protected ones), found in the same transaction, so none who uploads one
/// meanwhile is missed.
#[allow(clippy::too_many_arguments)]
fn ban_txn_with(
    store: &Store,
    txn: &mut RwTxn<'_>,
    targets: &[Banned],
    reason: &str,
    hold: bool,
    at: u64,
    uploaders: bool,
    protected: &Protected,
) -> Result<Done> {
    for t in targets {
        if let Banned::Pubkey(pk) = t
            && protected.contains(pk)
        {
            bail!(
                "{} is protected (in protected or upload.exempt): take it out of the config to ban it",
                hex::encode(pk)
            );
        }
    }
    // The blobs named, as against the rest of an uploader's, kept as context.
    let flagged: Vec<Hash> = targets
        .iter()
        .filter_map(|t| match t {
            Banned::Blob(h) => Some(*h),
            Banned::Pubkey(_) => None,
        })
        .collect();
    let mut targets = targets.to_vec();
    let mut found = BTreeSet::new();
    if uploaders {
        for hash in &flagged {
            if let Some(seq) = store.seq_of(txn, hash)? {
                for pk in store.owners_of(txn, seq)? {
                    if protected.contains(&pk) {
                        crate::info!("ban_spared_protected", "pubkey": hex::encode(pk), "blob": hash.hex());
                    } else {
                        found.insert(pk);
                    }
                }
            }
        }
        for pk in &found {
            if !targets.contains(&Banned::Pubkey(*pk)) {
                targets.push(Banned::Pubkey(*pk));
            }
        }
    }
    let banned: BTreeSet<[u8; 32]> = targets
        .iter()
        .filter_map(|t| match t {
            Banned::Pubkey(pk) => Some(*pk),
            Banned::Blob(_) => None,
        })
        .collect();
    let mut named: BTreeMap<u64, Record> = BTreeMap::new();
    let mut suspend: BTreeMap<u64, Record> = BTreeMap::new();
    for target in &targets {
        let seqs = match target {
            Banned::Blob(h) => store.seq_of(txn, h)?.into_iter().collect(),
            Banned::Pubkey(pk) => store.owned(txn, pk)?,
        };
        crate::info!("banned", "target": describe(target), "blobs": seqs.len());
        for seq in seqs {
            let Some(rec) = store.record(txn, seq)? else {
                continue;
            };
            if matches!(target, Banned::Blob(_)) {
                named.insert(seq, rec);
                continue;
            }
            let others = store
                .owners_of(txn, seq)?
                .iter()
                .any(|o| !banned.contains(o));
            if !others && !rec.has(flag::SUSPENDED) && !rec.has(flag::HELD) {
                suspend.insert(seq, rec);
            }
        }
    }
    suspend.retain(|seq, _| !named.contains_key(seq));
    for target in &targets {
        store.ban(txn, &entry_for(*target, at, reason))?;
    }
    let mut done = Done {
        removed: Vec::new(),
        held: Vec::new(),
        suspended: Vec::new(),
        uploaders: found.len(),
    };
    for (seq, mut rec) in named {
        store.ban(txn, &entry_for(Banned::Blob(rec.hash), at, reason))?;
        if hold {
            let owners = store.owners_of(txn, seq)?;
            let reports = store.reports_of(txn, &rec.hash)?;
            note(store, txn, &rec, &owners, &reports, at, reason, &[], true)?;
            rec.flags = (rec.flags | flag::HELD) & !flag::SUSPENDED;
            store.update(txn, seq, &rec)?;
            done.held.push(rec);
        } else if rec.has(flag::HELD) {
            // Already kept as evidence: banned again, still kept.
            done.held.push(rec);
        } else {
            store.remove(txn, seq, &rec)?;
            done.removed.push((seq, rec));
        }
    }
    let why = match reason {
        "" => "uploader banned".to_string(),
        r => format!("uploader banned: {r}"),
    };
    for (seq, mut rec) in suspend {
        if hold && !flagged.is_empty() {
            let owners: Vec<[u8; 32]> = store
                .owners_of(txn, seq)?
                .into_iter()
                .filter(|o| banned.contains(o))
                .collect();
            let reports = store.reports_of(txn, &rec.hash)?;
            note(
                store, txn, &rec, &owners, &reports, at, &why, &flagged, false,
            )?;
        }
        rec.flags |= flag::SUSPENDED;
        store.update(txn, seq, &rec)?;
        done.suspended.push(rec);
    }
    store.log(
        txn,
        at,
        json!({
            "event": "ban",
            "targets": targets.iter().map(describe).collect::<Vec<_>>(),
            "reason": reason,
            "held": done.held.iter().map(|r| r.hash.hex()).collect::<Vec<_>>(),
            "removed": done.removed.len(),
            "suspended": done.suspended.len(),
        }),
    )?;
    if !done.suspended.is_empty() {
        crate::info!("suspended", "blobs": done.suspended.len());
    }
    Ok(done)
}

/// Keep, or add to, the evidence record of a blob: held as evidence itself
/// (`context_of` empty), or recorded as context of those it names. A blob
/// once held as evidence stays so, whatever else it's later named in.
#[allow(clippy::too_many_arguments)]
fn note(
    store: &Store,
    txn: &mut RwTxn<'_>,
    rec: &Record,
    owners: &[[u8; 32]],
    reports: &[Vec<u8>],
    at: u64,
    reason: &str,
    context_of: &[Hash],
    held: bool,
) -> Result<()> {
    let reports: Vec<Value> = reports
        .iter()
        .map(|r| {
            serde_json::from_slice(r)
                .unwrap_or_else(|_| String::from_utf8_lossy(r).into_owned().into())
        })
        .collect();
    let mut e = store.evidence_of(txn, &rec.hash)?.unwrap_or_else(|| {
        json!({
            "sha256": rec.hash.hex(),
            "size": rec.size,
            "type": rec.mime,
            "uploaded": rec.uploaded,
            "owners": [],
            "reports": [],
            "banned": at,
            "reason": reason,
            "context_of": [],
            "suspended": false,
            "held": false,
        })
    });
    add_owners(&mut e, owners);
    if !reports.is_empty() {
        e["reports"] = reports.into();
    }
    let is_context = e["context_of"].as_array().is_some_and(|c| !c.is_empty());
    if held {
        // Held as evidence itself, now if not before.
        if is_context || !e["held"].as_bool().unwrap_or(false) {
            e["banned"] = at.into();
            e["reason"] = reason.into();
        }
        e["context_of"] = json!([]);
        e["held"] = true.into();
        e["suspended"] = false.into();
    } else if is_context || !e["held"].as_bool().unwrap_or(false) {
        let mut ctx: Vec<Value> = e["context_of"].as_array().cloned().unwrap_or_default();
        for h in context_of {
            let v = Value::from(h.hex());
            if !ctx.contains(&v) {
                ctx.push(v);
            }
        }
        e["context_of"] = ctx.into();
        e["suspended"] = true.into();
    }
    store.put_evidence(txn, &rec.hash, &e)
}

fn add_owners(e: &mut Value, owners: &[[u8; 32]]) {
    if !e["owners"].is_array() {
        e["owners"] = json!([]);
    }
    let known = e["owners"].as_array_mut().expect("an array");
    for pk in owners {
        let hex = Value::from(hex::encode(pk));
        if !known.contains(&hex) {
            known.push(hex);
        }
    }
}

/// Note on the evidence record of `hash` who else sent it, and with
/// `detection`, what found it this time (its `detections`, oldest first: a
/// scan match's when, how, from whom and where, and what Shield said).
pub fn add_detection(
    store: &Store,
    hash: &Hash,
    owners: &[[u8; 32]],
    detection: Option<Value>,
) -> Result<()> {
    let at = now();
    update(store, hash, |e, txn| {
        add_owners(e, owners);
        if let Some(d) = detection {
            if !e["detections"].is_array() {
                e["detections"] = json!([]);
            }
            e["detections"]
                .as_array_mut()
                .expect("an array")
                .push(d.clone());
            store.log(
                txn,
                at,
                json!({ "event": "detection", "blob": hash.hex(), "detection": d }),
            )?;
        }
        Ok(())
    })
    .map(|_| ())
}

/// Change the evidence record of `hash` with `f`, in one transaction.
pub fn update(
    store: &Store,
    hash: &Hash,
    f: impl FnOnce(&mut Value, &mut RwTxn<'_>) -> Result<()>,
) -> Result<Value> {
    let mut txn = store.write_txn()?;
    let mut e = store
        .evidence_of(&txn, hash)?
        .with_context(|| format!("No evidence is kept of {}", hash.hex()))?;
    f(&mut e, &mut txn)?;
    store.put_evidence(&mut txn, hash, &e)?;
    txn.commit()?;
    Ok(e)
}

/// Every evidence record, newest ban first.
pub fn evidence(store: &'static Store) -> Result<Vec<Value>> {
    let mut all = store.all_evidence()?;
    all.sort_by_key(|r| std::cmp::Reverse(r["banned"].as_u64().unwrap_or(0)));
    Ok(all)
}

/// Whether a record is of a blob banned as CSAM itself, rather than kept
/// as another's context.
pub fn flagged(rec: &Value) -> bool {
    rec["context_of"].as_array().is_none_or(Vec::is_empty)
}

/// Queue a report to NCMEC of a blob held as evidence, unless it's been
/// made, or is on its way.
pub fn queue_report(store: &Store, hash: &Hash, why: &str) -> Result<bool> {
    let at = now();
    let mut queued = false;
    update(store, hash, |e, txn| {
        if !e["reported"].is_null() || e["report_state"]["status"] == "queued" {
            return Ok(());
        }
        e["report_state"] =
            json!({ "status": "queued", "queued_at": at, "attempts": 0, "next_try": at });
        store.log(
            txn,
            at,
            json!({ "event": "report_queued", "blob": hash.hex(), "why": why }),
        )?;
        queued = true;
        Ok(())
    })?;
    Ok(queued)
}

/// Note on a banned blob's record, and on those kept as its context, the
/// CyberTipline report that names it, made `at`: the year they're kept for
/// counts from then. How many records it was noted on.
pub fn reported(store: &Store, hash: &Hash, id: &str, at: u64) -> Result<usize> {
    let hex = hash.hex();
    let mut txn = store.write_txn()?;
    let mut noted = 0;
    for mut rec in store.evidence_in(&txn)? {
        let ours = rec["sha256"] == hex.as_str()
            || rec["context_of"]
                .as_array()
                .is_some_and(|c| c.iter().any(|h| h == hex.as_str()));
        if !ours {
            continue;
        }
        rec["reported"] = json!({ "id": id, "at": at });
        if let Some(o) = rec.as_object_mut() {
            o.remove("report_state");
        }
        let h = Hash::parse(rec["sha256"].as_str().unwrap_or_default().as_bytes())
            .context("A record's hash is corrupt")?;
        store.put_evidence(&mut txn, &h, &rec)?;
        noted += 1;
    }
    store.log(
        &mut txn,
        at,
        json!({ "event": "reported", "blob": hex, "report": id }),
    )?;
    txn.commit()?;
    Ok(noted)
}

/// Set or lift a legal hold: kept past its year until it's lifted.
pub fn legal_hold(store: &Store, hash: &Hash, on: bool, by: Option<&str>) -> Result<()> {
    let at = now();
    update(store, hash, |e, txn| {
        e["legal_hold"] = on.into();
        store.log(txn, at, json!({ "event": if on { "legal_hold" } else { "legal_hold_lifted" }, "blob": hash.hex(), "by": by }))
    })
    .map(|_| ())
}

/// How long evidence is kept after its report: 18 U.S.C. § 2258A(h).
pub const KEEP_FOR: u64 = 365 * 86400;

/// Delete what's held as evidence whose report was made `KEEP_FOR` before
/// `now`, and what's held as its context, unless under a legal hold. The
/// record and the ban stay, noting when. What's never been reported is
/// kept. The hashes deleted.
pub fn expire(store: &Store, files: &Files, now: u64) -> Result<Vec<String>> {
    let mut txn = store.write_txn()?;
    let all = store.evidence_in(&txn)?;
    let due = |r: &Value| {
        flagged(r)
            && !r["legal_hold"].as_bool().unwrap_or(false)
            && r["reported"]["at"]
                .as_u64()
                .is_some_and(|at| at + KEEP_FOR <= now)
    };
    let gone_flagged: HashSet<String> = all
        .iter()
        .filter(|r| due(r) || (flagged(r) && r["deleted"].is_u64()))
        .filter_map(|r| r["sha256"].as_str().map(String::from))
        .collect();
    let mut unlink = Vec::new();
    let mut gone = Vec::new();
    for mut rec in all {
        if rec["deleted"].is_u64() || rec["legal_hold"].as_bool().unwrap_or(false) {
            continue;
        }
        let go = if flagged(&rec) {
            due(&rec)
        } else {
            rec["held"].as_bool().unwrap_or(false)
                && rec["context_of"].as_array().is_some_and(|c| {
                    c.iter()
                        .all(|h| h.as_str().is_some_and(|h| gone_flagged.contains(h)))
                })
        };
        if !go {
            continue;
        }
        let Some(h) = rec["sha256"]
            .as_str()
            .and_then(|h| Hash::parse(h.as_bytes()))
        else {
            continue;
        };
        if let Some(seq) = store.seq_of(&txn, &h)?
            && let Some(r) = store.record(&txn, seq)?
            && r.has(flag::HELD)
        {
            store.remove(&mut txn, seq, &r)?;
            unlink.push((seq, h));
        }
        rec["deleted"] = now.into();
        rec["held"] = false.into();
        store.put_evidence(&mut txn, &h, &rec)?;
        store.log(
            &mut txn,
            now,
            json!({ "event": "deleted", "blob": h.hex(), "why": "a year after its report" }),
        )?;
        crate::info!("evidence_expired", "blob": h.hex());
        gone.push(h.hex());
    }
    txn.commit()?;
    for (seq, h) in unlink {
        files.remove(seq, &h)?;
    }
    Ok(gone)
}

/// Bring copies kept in an evidence folder (from before evidence was held
/// in place: `<sha256>` and `<sha256>.json`) into the store, held, with
/// their records in `evidence`. Copies are linked into place, then taken
/// out of `dir`. How many records, and blobs.
pub fn migrate(store: &Store, files: &Files, dir: &Path) -> Result<(usize, usize)> {
    let mut names = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("Could not read {}", dir.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "json") {
            names.push(path);
        }
    }
    names.sort();
    let (mut records, mut blobs) = (0, 0);
    for chunk in names.chunks(200) {
        let mut txn = store.write_txn()?;
        let mut done = Vec::new();
        for path in chunk {
            let mut rec: Value = serde_json::from_slice(&std::fs::read(path)?)
                .with_context(|| format!("{} isn't a record", path.display()))?;
            let Some(h) = rec["sha256"]
                .as_str()
                .and_then(|h| Hash::parse(h.as_bytes()))
            else {
                continue;
            };
            let copy = dir.join(h.hex());
            let has_copy = copy.exists();
            if has_copy {
                let owners: Vec<[u8; 32]> = rec["owners"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|o| hex::decode(o.as_str()?).ok()?.try_into().ok())
                    .collect();
                match store.seq_of(&txn, &h)? {
                    Some(seq) => {
                        let mut r = store
                            .record(&txn, seq)?
                            .context("a blob without its record")?;
                        r.flags |= flag::HELD;
                        store.update(&mut txn, seq, &r)?;
                    }
                    None => {
                        let size = std::fs::metadata(&copy)?.len();
                        let small = size as usize <= crate::store::INLINE_MAX;
                        let body = if small {
                            Some(std::fs::read(&copy)?)
                        } else {
                            None
                        };
                        if small && Hash::of(body.as_deref().unwrap_or_default()) != h {
                            bail!("The copy of {} doesn't hash to it", h.hex());
                        }
                        if !small {
                            files.adopt(&copy, &h, false)?;
                        }
                        let r = Record {
                            hash: h,
                            size,
                            uploaded: rec["uploaded"]
                                .as_u64()
                                .or_else(|| rec["banned"].as_u64())
                                .unwrap_or(0),
                            mime: rec["type"].as_str().map(String::from),
                            flags: flag::HELD | if small { flag::INLINE } else { 0 },
                            br_size: 0,
                        };
                        let seq = store.next_seq(&txn)?;
                        store.insert(&mut txn, seq, &r, body.as_deref())?;
                        for pk in &owners {
                            store.add_owner(&mut txn, seq, r.uploaded, pk)?;
                        }
                    }
                }
                blobs += 1;
            }
            rec["held"] = has_copy.into();
            if store.evidence_of(&txn, &h)?.is_none() {
                store.put_evidence(&mut txn, &h, &rec)?;
                records += 1;
            }
            done.push((path.clone(), has_copy.then_some(copy)));
        }
        files.sync()?;
        store.log(&mut txn, now(), json!({ "event": "migrated", "from": dir.display().to_string(), "records": done.len() }))?;
        txn.commit()?;
        for (json, copy) in done {
            if let Some(c) = copy {
                std::fs::remove_file(c)?;
            }
            std::fs::remove_file(json)?;
        }
    }
    Ok((records, blobs))
}

/// What following a page of a peer's decisions came to.
#[derive(Default)]
pub struct Followed {
    pub banned: usize,
    pub unbanned: usize,
    pub removed: Vec<Record>,
}

/// Carry out a page of a peer's decisions (see `peers`), each that's newer
/// than this server's own on its target, as of when the peer made it: a ban
/// as `ban_in` would, holding what it names as evidence if it's for CSAM
/// (noting it was found by the peer, so it isn't reported from here); an
/// unban as `unban_in`. Not a ban whose reason starts with one of `skip`,
/// nor a ban of a protected key. In one commit with how far it got.
#[allow(clippy::too_many_arguments)]
pub fn follow(
    store: &Store,
    files: &Files,
    decisions: &[crate::store::Decision],
    peer: &str,
    skip: &[String],
    protected: &Protected,
) -> Result<Followed> {
    let mut txn = store.write_txn()?;
    let mut out = Followed::default();
    let mut doomed = Vec::new();
    for d in decisions {
        if store
            .decided_at(&txn, d.target)?
            .is_some_and(|at| at >= d.at)
        {
            continue;
        }
        let Some(ban) = &d.ban else {
            if store.unban_at(&mut txn, &d.target, d.at)? {
                let back = match d.target {
                    Banned::Pubkey(pk) => unsuspend(store, &mut txn, &pk)?,
                    Banned::Blob(_) => 0,
                };
                crate::info!("peer_unbanned", "peer": peer, "target": describe(&d.target), "unsuspended": back);
                out.unbanned += 1;
            }
            continue;
        };
        if skip.iter().any(|p| ban.reason.starts_with(p.as_str())) {
            continue;
        }
        if let Banned::Pubkey(pk) = d.target
            && protected.contains(&pk)
        {
            crate::info!("peer_ban_protected", "peer": peer, "target": describe(&d.target));
            continue;
        }
        let stored = match d.target {
            Banned::Blob(h) => store.seq_of(&txn, &h)?.is_some(),
            Banned::Pubkey(pk) => !store.owned(&txn, &pk)?.is_empty(),
        };
        if stored {
            crate::info!("peer_banned", "peer": peer, "target": describe(&d.target), "reason": ban.reason);
            let hold = ban.reason.starts_with("CSAM");
            let done = ban_txn_with(
                store,
                &mut txn,
                &[d.target],
                &ban.reason,
                hold,
                d.at,
                false,
                protected,
            )?;
            for r in &done.held {
                if let Some(mut e) = store.evidence_of(&txn, &r.hash)? {
                    e["found_by_peer"] = peer.into();
                    store.put_evidence(&mut txn, &r.hash, &e)?;
                }
            }
            doomed.extend(done.removed);
            out.removed.extend(done.held);
            out.removed.extend(done.suspended);
        } else {
            store.ban(&mut txn, &entry_for(d.target, d.at, &ban.reason))?;
        }
        out.banned += 1;
    }
    if let Some(last) = decisions.last() {
        store.set_peer_cursor(&mut txn, peer, &last.cursor)?;
    }
    txn.commit()?;
    for (seq, rec) in doomed {
        files.remove(seq, &rec.hash)?;
        crate::info!("removed", "blob": rec.hash.hex(), "size": rec.size);
        out.removed.push(rec);
    }
    Ok(out)
}

/// Lift bans. An uploader's suspended blobs come back, unless another of
/// their owners is still banned; the blobs named in its ban stay banned.
/// Lifting a blob's own ban releases it if it was held as evidence: a
/// person's decision that it isn't.
pub fn unban(config: &Config, targets: &[Banned]) -> Result<()> {
    unban_in(&Store::open(&config.data)?, targets).map(|_| ())
}

/// How many blobs came back.
pub fn unban_in(store: &Store, targets: &[Banned]) -> Result<usize> {
    let mut txn = store.write_txn()?;
    let mut back = 0;
    for target in targets {
        let was = store.unban(&mut txn, target)?;
        let n = match target {
            Banned::Pubkey(pk) => unsuspend(store, &mut txn, pk)?,
            Banned::Blob(h) => release(store, &mut txn, h)?,
        };
        store.log(
            &mut txn,
            now(),
            json!({ "event": "unban", "target": describe(target), "was_banned": was, "back": n }),
        )?;
        crate::info!("unbanned", "target": describe(target), "was_banned": was, "unsuspended": n);
        back += n;
    }
    txn.commit()?;
    Ok(back)
}

/// Release a blob held as evidence: served again. Whether it was held.
fn release(store: &Store, txn: &mut RwTxn<'_>, h: &Hash) -> Result<usize> {
    let Some(seq) = store.seq_of(txn, h)? else {
        return Ok(0);
    };
    let Some(mut rec) = store.record(txn, seq)? else {
        return Ok(0);
    };
    if !rec.has(flag::HELD) {
        return Ok(0);
    }
    rec.flags &= !flag::HELD;
    store.update(txn, seq, &rec)?;
    if let Some(mut e) = store.evidence_of(txn, h)? {
        e["held"] = false.into();
        e["released"] = now().into();
        store.put_evidence(txn, h, &e)?;
    }
    Ok(1)
}

/// Bring back a pubkey's suspended blobs, but those another banned owner
/// keeps suspended. How many came back.
fn unsuspend(store: &Store, txn: &mut RwTxn<'_>, pk: &[u8; 32]) -> Result<usize> {
    let mut n = 0;
    for seq in store.owned(txn, pk)? {
        let Some(mut rec) = store.record(txn, seq)? else {
            continue;
        };
        if !rec.has(flag::SUSPENDED) {
            continue;
        }
        let mut still = false;
        for o in store.owners_of(txn, seq)? {
            still |= store.banned(txn, None, Some(&o))?;
        }
        if !still {
            rec.flags &= !flag::SUSPENDED;
            store.update(txn, seq, &rec)?;
            n += 1;
        }
    }
    Ok(n)
}

/// Every ban, a line each: `blob|pubkey <hex> <unix seconds> <reason>`.
pub fn list(config: &Config) -> Result<()> {
    let store: &'static Store = Box::leak(Box::new(Store::open(&config.data)?));
    for b in store.bans()? {
        let (kind, hex) = match b.target {
            Banned::Blob(h) => ("blob", h.hex()),
            Banned::Pubkey(pk) => ("pubkey", hex::encode(pk)),
        };
        println!("{kind}\t{hex}\t{}\t{}", b.at, b.reason);
    }
    Ok(())
}

fn entry_for(target: Banned, at: u64, reason: &str) -> Ban {
    Ban {
        target,
        at,
        reason: reason.to_string(),
    }
}

fn describe(target: &Banned) -> String {
    match target {
        Banned::Blob(h) => format!("blob:{}", h.hex()),
        Banned::Pubkey(pk) => format!("pubkey:{}", hex::encode(pk)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(store: &Store, data: &[u8], pk: [u8; 32]) -> Hash {
        let h = Hash::of(data);
        let mut txn = store.write_txn().unwrap();
        let seq = store.next_seq(&txn).unwrap();
        let rec = Record {
            hash: h,
            size: data.len() as u64,
            uploaded: 1,
            mime: None,
            flags: flag::INLINE,
            br_size: 0,
        };
        store.insert(&mut txn, seq, &rec, Some(data)).unwrap();
        store.add_owner(&mut txn, seq, 1, &pk).unwrap();
        txn.commit().unwrap();
        h
    }

    #[test]
    fn evidence_goes_a_year_after_its_report_and_not_before() {
        let dir = tempfile::tempdir().unwrap();
        let store: &'static Store = Box::leak(Box::new(Store::open(dir.path()).unwrap()));
        let files = Files::open(dir.path(), 1, false).unwrap();
        let (a, b, c) = (
            put(store, b"reported", [1; 32]),
            put(store, b"never reported", [2; 32]),
            put(store, b"on legal hold", [3; 32]),
        );
        ban_csam(store, &files, &[a, b, c], &[], &Default::default()).unwrap();
        let held = |h: &Hash| {
            store
                .find(h, false)
                .unwrap()
                .is_some_and(|f| f.record.has(flag::HELD))
        };
        assert!(held(&a) && held(&b) && held(&c));
        reported(store, &a, "123", 1000).unwrap();
        reported(store, &c, "124", 1000).unwrap();
        legal_hold(store, &c, true, None).unwrap();
        assert!(
            expire(store, &files, 1000 + KEEP_FOR - 1)
                .unwrap()
                .is_empty()
        );
        assert_eq!(expire(store, &files, 1000 + KEEP_FOR).unwrap(), [a.hex()]);
        assert!(store.find(&a, false).unwrap().is_none());
        assert!(store.is_banned(Some(&a), None).unwrap(), "the ban stays");
        let rec = store
            .read(|t| store.evidence_of(t, &a))
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(rec["deleted"].is_u64() && rec["reported"]["id"] == "123");
        // Unreported, or on a legal hold, it's kept however long it's been.
        assert!(expire(store, &files, u64::MAX / 2).unwrap().is_empty());
        assert!(held(&b) && held(&c));
        assert!(
            remove_in(store, &files, &[b]).is_err(),
            "held blobs can't be removed"
        );
        // Unbanning the blob itself releases it.
        unban_in(store, &[Banned::Blob(b)]).unwrap();
        assert!(!held(&b));
        assert!(!store.history(None, 100).unwrap().is_empty());
    }
}
