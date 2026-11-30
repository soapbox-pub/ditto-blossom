//! The one thread that writes the store.
//!
//! Requests send it jobs and await its replies. It takes whatever is queued
//! and does it all in one transaction, one durable commit: a commit costs a
//! couple of flushes whatever it holds, so under load uploads share them
//! (64 a commit is 24x the uploads a second). New files are put
//! in place and flushed, the batch's together with one `syncfs`, before the
//! commit that makes them visible: a blob the database knows of is always
//! whole on disk.

use std::sync::mpsc;

use anyhow::{Context, Result};
use tokio::sync::oneshot;

use crate::blobs::{Files, TempFile};
use crate::hash::Hash;
use crate::store::{Ban, Banned, INLINE_MAX, Record, Store, flag};

/// The most jobs one commit takes.
const MAX_BATCH: usize = 256;

/// The ban a scan's refusal is kept as: the same as an operator's, lifted
/// the same way (`ditto-blossom unban`).
fn scan_ban(hash: Hash, score: f32) -> Ban {
    Ban {
        target: Banned::Blob(hash),
        at: crate::upload::now(),
        reason: format!("scan: scored {score:.3}"),
    }
}

/// A received blob, hashed and (unless small) written to a temp file.
pub struct Ingested {
    pub hash: Hash,
    pub size: u64,
    pub mime: Option<String>,
    pub body: IngestedBody,
    /// To be stored now and scanned after.
    pub unscanned: bool,
}

pub enum IngestedBody {
    Inline(Vec<u8>),
    File(TempFile),
}

pub struct Stored {
    pub record: Record,
    /// Whether it's new, or was here already (201 or 200, BUD-02).
    pub created: bool,
}

pub enum Deleted {
    /// Gone entirely: no one owns it now.
    Removed,
    /// The pubkey no longer owns it; others still do.
    Disowned,
    /// Not here, or not theirs.
    NotOwned,
}

/// The blob, or the pubkey it would belong to, is banned: an insert's or
/// new owner's error, found with `downcast_ref`.
#[derive(Debug)]
pub struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("banned")
    }
}

impl std::error::Error for Refused {}

/// A brotli copy, made in the background (see `compress`).
pub enum BrotliCopy {
    Inline(Vec<u8>),
    File(TempFile, u64),
    /// Tried, and not worth keeping.
    None,
}

/// The blobs a ban took out of view (removed, or held as evidence), and
/// those it suspended.
pub type BanDone = (Vec<Hash>, Vec<Hash>);

/// A ban for the writer to carry out: what, why, and whether what it names
/// is held as evidence rather than removed.
pub struct BanJob {
    pub targets: Vec<Banned>,
    pub reason: String,
    pub hold: bool,
    /// Keys it mustn't name (see `Config::protected`).
    pub protected: crate::moderate::Protected,
}

enum Job {
    Insert(Insert, oneshot::Sender<Result<Stored>>),
    AddOwner(Hash, [u8; 32], oneshot::Sender<Result<Option<Record>>>),
    Delete(Hash, [u8; 32], oneshot::Sender<Result<Deleted>>),
    Brotli(u64, Hash, BrotliCopy),
    /// A background scan's result: refused (with its score, if it had one).
    Scanned(u64, Hash, Option<Option<f32>>),
    /// An upload refused before it was stored.
    Refuse(Hash, f32, oneshot::Sender<Result<()>>),
    Report(Vec<Hash>, [u8; 32], Vec<u8>, oneshot::Sender<Result<()>>),
    Ban(BanJob, oneshot::Sender<Result<BanDone>>),
    Unqueue(Hash),
}

struct Insert {
    blob: Ingested,
    owner: Option<[u8; 32]>,
    now: u64,
    /// Kept without Shield's say: queue it to be asked again.
    unasked: bool,
    /// Kept as evidence, whatever's banned: a match refused on upload.
    hold: bool,
}

#[derive(Clone)]
pub struct Writer {
    tx: mpsc::Sender<Job>,
}

impl Writer {
    pub fn start(store: &'static Store, files: &'static Files) -> Writer {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("writer".into())
            .spawn(move || run(store, files, rx))
            .expect("the writer thread starts");
        Writer { tx }
    }

    async fn ask<T>(&self, make: impl FnOnce(oneshot::Sender<Result<T>>) -> Job) -> Result<T> {
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(make(reply))
            .ok()
            .context("the writer has stopped")?;
        answer.await.context("the writer has stopped")?
    }

    /// Keep a blob, owned by `owner` if given, uploaded `now`; if
    /// `unasked`, queued for Shield.
    pub async fn insert(
        &self,
        blob: Ingested,
        owner: Option<[u8; 32]>,
        now: u64,
        unasked: bool,
    ) -> Result<Stored> {
        let job = Insert {
            blob,
            owner,
            now,
            unasked,
            hold: false,
        };
        self.ask(|r| Job::Insert(job, r)).await
    }

    /// Keep a blob that's not to be served, as evidence: a match refused on
    /// upload, banned next. Stored whatever's banned already.
    pub async fn hold(&self, blob: Ingested, owner: Option<[u8; 32]>, now: u64) -> Result<Stored> {
        let job = Insert {
            blob,
            owner,
            now,
            unasked: false,
            hold: true,
        };
        self.ask(|r| Job::Insert(job, r)).await
    }

    /// Ban, as `ditto-blossom ban` does: the blobs removed, and suspended.
    pub async fn ban(&self, job: BanJob) -> Result<BanDone> {
        self.ask(|r| Job::Ban(job, r)).await
    }

    /// Take a blob off the queue for Shield; nobody waits on it.
    pub fn unqueue(&self, hash: Hash) {
        let _ = self.tx.send(Job::Unqueue(hash));
    }

    /// Give an existing blob another owner; `None` if it isn't here.
    pub async fn add_owner(&self, hash: Hash, owner: [u8; 32]) -> Result<Option<Record>> {
        self.ask(|r| Job::AddOwner(hash, owner, r)).await
    }

    pub async fn delete(&self, hash: Hash, owner: [u8; 32]) -> Result<Deleted> {
        self.ask(|r| Job::Delete(hash, owner, r)).await
    }

    pub async fn report(&self, hashes: Vec<Hash>, event_id: [u8; 32], json: Vec<u8>) -> Result<()> {
        self.ask(|r| Job::Report(hashes, event_id, json, r)).await
    }

    /// Record a blob scanned after it was stored: take it out if it was
    /// refused (`Some`, with its score if it had one, which bans its hash),
    /// else serve it. Nobody waits on it.
    pub fn scanned(&self, seq: u64, hash: Hash, refused: Option<Option<f32>>) {
        let _ = self.tx.send(Job::Scanned(seq, hash, refused));
    }

    /// Ban a hash a scan refused, by the score it was refused at, so it's
    /// refused from its hash alone by the time the refusal is answered.
    pub async fn refuse(&self, hash: Hash, score: f32) -> Result<()> {
        self.ask(|r| Job::Refuse(hash, score, r)).await
    }

    /// Record a brotli copy; nobody waits on it.
    pub fn brotli(&self, seq: u64, hash: Hash, copy: BrotliCopy) {
        let _ = self.tx.send(Job::Brotli(seq, hash, copy));
    }
}

/// What a batch owes once it's committed (or failed).
enum Reply {
    Insert(oneshot::Sender<Result<Stored>>, Result<Stored>),
    AddOwner(
        oneshot::Sender<Result<Option<Record>>>,
        Result<Option<Record>>,
    ),
    Delete(oneshot::Sender<Result<Deleted>>, Result<Deleted>),
    Report(oneshot::Sender<Result<()>>, Result<()>),
    Ban(oneshot::Sender<Result<BanDone>>, Result<BanDone>),
    Refuse(oneshot::Sender<Result<()>>, Result<()>),
}

fn run(store: &'static Store, files: &'static Files, rx: mpsc::Receiver<Job>) {
    while let Ok(first) = rx.recv() {
        let mut jobs = vec![first];
        while jobs.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }
        batch(store, files, jobs);
    }
}

fn batch(store: &'static Store, files: &'static Files, jobs: Vec<Job>) {
    let mut replies = Vec::with_capacity(jobs.len());
    let mut placed: Vec<(Hash, bool)> = Vec::new();
    let mut unlink: Vec<(u64, Hash)> = Vec::new();
    let mut txn = match store.write_txn() {
        Ok(t) => t,
        Err(e) => return fail_all(jobs, &e),
    };
    for job in jobs {
        match job {
            Job::Insert(job, reply) => {
                let r = insert(store, files, &mut txn, job, &mut placed);
                replies.push(Reply::Insert(reply, r));
            }
            Job::Ban(job, reply) => {
                let r = crate::moderate::ban_txn(
                    store,
                    &mut txn,
                    &job.targets,
                    &job.reason,
                    job.hold,
                    crate::upload::now(),
                    &job.protected,
                )
                .map(|done| {
                    let mut gone: Vec<Hash> = done
                        .removed
                        .into_iter()
                        .map(|(seq, rec)| {
                            unlink.push((seq, rec.hash));
                            rec.hash
                        })
                        .collect();
                    gone.extend(done.held.iter().map(|r| r.hash));
                    (gone, done.suspended.iter().map(|r| r.hash).collect())
                });
                replies.push(Reply::Ban(reply, r));
            }
            Job::Unqueue(hash) => {
                if let Err(e) = store.unqueue_unscanned(&mut txn, &hash) {
                    crate::warn!("unqueue_failed", "blob": hash.hex(), "error": format!("{e:#}"));
                }
            }
            Job::AddOwner(hash, owner, reply) => {
                let r = (|| -> Result<Option<Record>> {
                    if store.banned(&txn, Some(&hash), Some(&owner))? {
                        return Err(Refused.into());
                    }
                    let Some(seq) = store.seq_of(&txn, &hash)? else {
                        return Ok(None);
                    };
                    let rec = store
                        .record(&txn, seq)?
                        .context("a blob without its record")?;
                    store.add_owner(&mut txn, seq, rec.uploaded, &owner)?;
                    Ok(Some(rec))
                })();
                replies.push(Reply::AddOwner(reply, r));
            }
            Job::Delete(hash, owner, reply) => {
                let r = (|| -> Result<Deleted> {
                    let Some(seq) = store.seq_of(&txn, &hash)? else {
                        return Ok(Deleted::NotOwned);
                    };
                    let rec = store
                        .record(&txn, seq)?
                        .context("a blob without its record")?;
                    // Kept for whoever lifts or reviews the ban, not its uploader.
                    if rec.has(flag::SUSPENDED) || rec.has(flag::HELD) {
                        return Ok(Deleted::NotOwned);
                    }
                    if !store.remove_owner(&mut txn, seq, rec.uploaded, &owner)? {
                        return Ok(Deleted::NotOwned);
                    }
                    if store.owner_count(&txn, seq)? > 0 {
                        return Ok(Deleted::Disowned);
                    }
                    store.remove(&mut txn, seq, &rec)?;
                    if !rec.has(flag::INLINE) || rec.br_size as usize > INLINE_MAX {
                        unlink.push((seq, hash));
                    }
                    Ok(Deleted::Removed)
                })();
                replies.push(Reply::Delete(reply, r));
            }
            Job::Scanned(seq, hash, refused) => {
                let r = (|| -> Result<()> {
                    // Deleted, or the seq reused, while it was scanned.
                    let Some(mut rec) = store.record(&txn, seq)? else {
                        return Ok(());
                    };
                    if rec.hash != hash {
                        return Ok(());
                    }
                    if let Some(score) = refused {
                        // A score is a judgement; an unreadable blob may
                        // read next time, so isn't banned.
                        if let Some(s) = score {
                            store.ban(&mut txn, &scan_ban(hash, s))?;
                        }
                        store.remove(&mut txn, seq, &rec)?;
                        if !rec.has(flag::INLINE) || rec.br_size as usize > INLINE_MAX {
                            unlink.push((seq, hash));
                        }
                    } else {
                        rec.flags &= !flag::UNSCANNED;
                        store.update(&mut txn, seq, &rec)?;
                    }
                    Ok(())
                })();
                if let Err(e) = r {
                    crate::error!("scan_record_failed", "blob": hash.hex(), "error": format!("{e:#}"));
                }
            }
            Job::Refuse(hash, score, reply) => {
                let r = store.ban(&mut txn, &scan_ban(hash, score));
                replies.push(Reply::Refuse(reply, r));
            }
            Job::Brotli(seq, hash, copy) => {
                if let Err(e) = brotli(store, files, &mut txn, seq, hash, copy, &mut placed) {
                    crate::warn!("brotli_store_failed", "blob": hash.hex(), "error": format!("{e:#}"));
                }
            }
            Job::Report(hashes, id, json, reply) => {
                let r = (|| -> Result<()> {
                    for h in &hashes {
                        store.put_report(&mut txn, h, &id, &json)?;
                    }
                    Ok(())
                })();
                replies.push(Reply::Report(reply, r));
            }
        }
    }
    let flushed = match placed.is_empty() {
        true => Ok(()),
        false => files.sync().context("Could not flush new blobs to disk"),
    };
    let committed = flushed.and_then(|()| Ok(txn.commit()?));
    let failed = committed.err().map(|e| format!("{e:#}"));
    match &failed {
        Some(e) => {
            crate::error!("commit_failed", "error": e);
            // Nothing knows of the files placed for it; take them back out.
            for (hash, brotli) in placed {
                let _ = std::fs::remove_file(files.path(&hash, brotli));
            }
        }
        None => {
            for (seq, hash) in unlink {
                if let Err(e) = files.remove(seq, &hash) {
                    crate::warn!("unlink_failed", "blob": hash.hex(), "error": e.to_string());
                }
            }
        }
    }
    // Every answer waits on the commit: nothing is promised until it's durable.
    fn settle<T>(r: Result<T>, failed: &Option<String>) -> Result<T> {
        match failed {
            Some(e) => Err(anyhow::anyhow!("{e}")),
            None => r,
        }
    }
    for reply in replies {
        match reply {
            Reply::Insert(tx, r) => drop(tx.send(settle(r, &failed))),
            Reply::AddOwner(tx, r) => drop(tx.send(settle(r, &failed))),
            Reply::Delete(tx, r) => drop(tx.send(settle(r, &failed))),
            Reply::Report(tx, r) => drop(tx.send(settle(r, &failed))),
            Reply::Ban(tx, r) => drop(tx.send(settle(r, &failed))),
            Reply::Refuse(tx, r) => drop(tx.send(settle(r, &failed))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn insert(
    store: &Store,
    files: &Files,
    txn: &mut crate::lmdb::RwTxn<'_>,
    job: Insert,
    placed: &mut Vec<(Hash, bool)>,
) -> Result<Stored> {
    let Insert {
        blob,
        owner,
        now,
        unasked,
        hold,
    } = job;
    if !hold && store.banned(txn, Some(&blob.hash), owner.as_ref())? {
        return Err(Refused.into());
    }
    if let Some(seq) = store.seq_of(txn, &blob.hash)? {
        let mut record = store
            .record(txn, seq)?
            .context("a blob without its record")?;
        if hold && !record.has(flag::HELD) {
            record.flags |= flag::HELD;
            store.update(txn, seq, &record)?;
        }
        if let Some(pk) = owner {
            store.add_owner(txn, seq, record.uploaded, &pk)?;
        }
        return Ok(Stored {
            record,
            created: false,
        });
    }
    let inline = matches!(blob.body, IngestedBody::Inline(_));
    let record = Record {
        hash: blob.hash,
        size: blob.size,
        uploaded: now,
        mime: blob.mime,
        flags: if inline { flag::INLINE } else { 0 }
            | if blob.unscanned { flag::UNSCANNED } else { 0 }
            | if hold { flag::HELD } else { 0 },
        br_size: 0,
    };
    let seq = store.next_seq(txn)?;
    match blob.body {
        IngestedBody::Inline(bytes) => store.insert(txn, seq, &record, Some(&bytes))?,
        IngestedBody::File(tmp) => {
            files
                .place(tmp, &blob.hash, false)
                .context("Could not put the blob in place")?;
            placed.push((blob.hash, false));
            store.insert(txn, seq, &record, None)?;
        }
    }
    if let Some(pk) = owner {
        store.add_owner(txn, seq, record.uploaded, &pk)?;
    }
    if unasked {
        store.queue_unscanned(txn, &record.hash, now)?;
    }
    Ok(Stored {
        record,
        created: true,
    })
}

#[allow(clippy::too_many_arguments)]
fn brotli(
    store: &Store,
    files: &Files,
    txn: &mut crate::lmdb::RwTxn<'_>,
    seq: u64,
    hash: Hash,
    copy: BrotliCopy,
    placed: &mut Vec<(Hash, bool)>,
) -> Result<()> {
    // Deleted while it was being compressed: nothing to do.
    let Some(mut rec) = store.record(txn, seq)? else {
        return Ok(());
    };
    rec.flags |= flag::BROTLI_CHECKED;
    match copy {
        BrotliCopy::None => {}
        BrotliCopy::Inline(bytes) => {
            store.put_brotli(txn, seq, &bytes)?;
            rec.flags |= flag::BROTLI;
            rec.br_size = bytes.len() as u64;
        }
        BrotliCopy::File(tmp, size) => {
            files.place(tmp, &hash, true)?;
            placed.push((hash, true));
            rec.flags |= flag::BROTLI;
            rec.br_size = size;
        }
    }
    store.update(txn, seq, &rec)
}

fn fail_all(jobs: Vec<Job>, e: &anyhow::Error) {
    for job in jobs {
        let err = anyhow::anyhow!("{e:#}");
        match job {
            Job::Insert(.., r) => drop(r.send(Err(err))),
            Job::AddOwner(.., r) => drop(r.send(Err(err))),
            Job::Delete(.., r) => drop(r.send(Err(err))),
            Job::Report(.., r) | Job::Refuse(.., r) => drop(r.send(Err(err))),
            Job::Ban(_, r) => drop(r.send(Err(err))),
            Job::Brotli(..) | Job::Scanned(..) | Job::Unqueue(_) => {}
        }
    }
}
