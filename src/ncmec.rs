//! Reporting to NCMEC's CyberTipline by its API
//! (<https://report.cybertip.org/ispws/documentation/>), as US law has a
//! provider report apparent CSAM it finds (18 U.S.C. § 2258A).
//!
//! A report is made of a blob held as evidence (see `moderate`): its record
//! says who uploaded it, when, from what address and what found it. The
//! report is opened with that, the blob uploaded with its details, and the
//! report finished; NCMEC's number for it is then noted on the record, which
//! starts the year the evidence is kept for. If anything fails before it's
//! finished, the report is withdrawn, and tried again later.
//!
//! The server files what's queued (see `moderate::queue_report`): by
//! itself with `ncmec.auto`, or when an admin asks on the dashboard.
//!
//! Nobody here looks at the file: the report says so (`fileViewedByEsp`),
//! and says what matched it instead.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::blobs::Files;
use crate::config::Config;
use crate::hash::Hash;
use crate::store::Store;

pub const PRODUCTION: &str = "https://report.cybertip.org/ispws";
const INCIDENT: &str = "Child Pornography (possession, manufacture, and distribution)";
const TIMEOUT: Duration = Duration::from_secs(300);

pub struct Client {
    url: String,
    user: String,
    password: String,
    http: reqwest::Client,
}

/// What a report says of who makes it.
pub struct Reporter {
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: Option<String>,
    pub platform: String,
    pub company_template: Option<String>,
    pub public_url: String,
}

impl Reporter {
    pub fn of(config: &Config) -> Result<Reporter> {
        let n = &config.ncmec;
        let need = |v: &Option<String>, what: &str| {
            v.clone()
                .filter(|s| !s.trim().is_empty())
                .with_context(|| format!("ncmec needs {what}"))
        };
        Ok(Reporter {
            first_name: need(&n.first_name, "first_name")?,
            last_name: need(&n.last_name, "last_name")?,
            email: need(&n.email, "email")?,
            phone: n.phone.clone(),
            platform: n.platform.clone().unwrap_or(config.domain()?),
            company_template: n.company_template.clone(),
            public_url: config.public_url.clone(),
        })
    }
}

impl Client {
    /// `None` if no login is set.
    pub fn open(config: &Config) -> Result<Option<Client>> {
        let n = &config.ncmec;
        let Some(creds) =
            crate::config::credentials(&n.username, &n.password, &n.credentials_file)?
        else {
            return Ok(None);
        };
        let (user, password) = creds
            .trim()
            .split_once(':')
            .context("CyberTipline credentials should be username:password")?;
        crate::install_crypto();
        Ok(Some(Client {
            url: config
                .ncmec
                .url
                .clone()
                .unwrap_or_else(|| PRODUCTION.into())
                .trim_end_matches('/')
                .to_string(),
            user: user.to_string(),
            password: password.to_string(),
            http: reqwest::Client::builder()
                .user_agent(concat!("ditto-blossom/", env!("CARGO_PKG_VERSION")))
                .timeout(TIMEOUT)
                .no_proxy()
                .build()?,
        }))
    }

    async fn send(&self, req: reqwest::RequestBuilder, what: &str) -> Result<String> {
        let resp = req
            .basic_auth(&self.user, Some(&self.password))
            .send()
            .await
            .with_context(|| format!("The CyberTipline couldn't be reached to {what}"))?;
        let status = resp.status();
        let request_id = resp
            .headers()
            .get("request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp.text().await?;
        let code = tag(&body, "responseCode");
        if !status.is_success() || code.as_deref() != Some("0") {
            bail!(
                "The CyberTipline refused to {what} ({status}, code {}, request {request_id}): {}",
                code.unwrap_or_default(),
                tag(&body, "responseDescription")
                    .unwrap_or_else(|| body.chars().take(300).collect())
            );
        }
        Ok(body)
    }

    /// Whether the credentials work: the server's own words.
    pub async fn status(&self) -> Result<String> {
        let body = self
            .send(
                self.http.get(format!("{}/status", self.url)),
                "check the login",
            )
            .await?;
        Ok(tag(&body, "responseDescription").unwrap_or_default())
    }

    async fn submit(&self, xml: String) -> Result<String> {
        let body = self
            .send(
                self.http
                    .post(format!("{}/submit", self.url))
                    .header("content-type", "text/xml; charset=utf-8")
                    .body(xml),
                "open the report",
            )
            .await?;
        tag(&body, "reportId").context("The CyberTipline gave no report id")
    }

    async fn upload(&self, id: &str, name: String, bytes: Vec<u8>) -> Result<(String, String)> {
        let form = reqwest::multipart::Form::new()
            .text("id", id.to_string())
            .part(
                "file",
                reqwest::multipart::Part::bytes(bytes).file_name(name),
            );
        let body = self
            .send(
                self.http
                    .post(format!("{}/upload", self.url))
                    .multipart(form),
                "take the file",
            )
            .await?;
        Ok((
            tag(&body, "fileId").context("The CyberTipline gave no file id")?,
            tag(&body, "hash").unwrap_or_default(),
        ))
    }

    async fn fileinfo(&self, xml: String) -> Result<()> {
        self.send(
            self.http
                .post(format!("{}/fileinfo", self.url))
                .header("content-type", "text/xml; charset=utf-8")
                .body(xml),
            "take the file's details",
        )
        .await
        .map(|_| ())
    }

    async fn finish(&self, id: &str) -> Result<()> {
        let form = reqwest::multipart::Form::new().text("id", id.to_string());
        self.send(
            self.http
                .post(format!("{}/finish", self.url))
                .multipart(form),
            "finish the report",
        )
        .await
        .map(|_| ())
    }

    async fn retract(&self, id: &str) -> Result<()> {
        let form = reqwest::multipart::Form::new().text("id", id.to_string());
        self.send(
            self.http
                .post(format!("{}/retract", self.url))
                .multipart(form),
            "withdraw the report",
        )
        .await
        .map(|_| ())
    }

    /// File a report of the blob `rec` describes, with its `bytes`. NCMEC's
    /// report id.
    pub async fn file(&self, reporter: &Reporter, rec: &Value, bytes: Vec<u8>) -> Result<String> {
        let hex = rec["sha256"]
            .as_str()
            .context("A record without its hash")?;
        if Hash::of(&bytes).hex() != hex {
            bail!("The copy of {hex} doesn't hash to it");
        }
        let id = self.submit(report_xml(reporter, rec)?).await?;
        crate::info!("ncmec_opened", "blob": hex, "report": id);
        let rest = async {
            let name = format!("{hex}.{}", crate::mime::extension(rec["type"].as_str()));
            let md5 = md5_hex(&bytes);
            let (file_id, got) = self.upload(&id, name, bytes).await?;
            if !got.is_empty() && !got.eq_ignore_ascii_case(&md5) {
                bail!("The CyberTipline got the file with MD5 {got}, not {md5}");
            }
            self.fileinfo(file_xml(reporter, rec, &id, &file_id, &md5)?)
                .await?;
            self.finish(&id).await
        };
        if let Err(e) = rest.await {
            if let Err(r) = self.retract(&id).await {
                crate::error!("ncmec_retract_failed", "report": id, "error": format!("{r:#}"));
            }
            return Err(e.context(format!("Report {id} was withdrawn")));
        }
        crate::info!("ncmec_reported", "blob": hex, "report": id);
        Ok(id)
    }
}

/// The text of the first `<name>` in `xml`.
fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{name}>"))? + start;
    Some(xml[start..end].trim().to_string())
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\n' | '\t' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// `<name>text</name>`, escaped.
fn el(out: &mut String, name: &str, text: &str) {
    let _ = write!(out, "<{name}>{}</{name}>", esc(text));
}

/// Unix seconds as an ISO 8601 time in UTC.
pub fn iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn detections(rec: &Value) -> Vec<&Value> {
    rec["detections"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Whether the blob was served before it was banned: a match on upload
/// never was.
fn was_public(rec: &Value) -> bool {
    detections(rec)
        .iter()
        .any(|d| !matches!(d["via"].as_str(), Some("upload" | "mirror")))
}

/// When it reached the server: when it was uploaded if it was kept, else
/// when it was refused.
fn when(rec: &Value) -> u64 {
    let refused = detections(rec)
        .iter()
        .filter(|d| matches!(d["via"].as_str(), Some("upload" | "mirror")))
        .filter_map(|d| d["at"].as_u64())
        .min();
    refused
        .or_else(|| rec["uploaded"].as_u64())
        .or_else(|| rec["banned"].as_u64())
        .unwrap_or(0)
}

fn url(reporter: &Reporter, rec: &Value) -> String {
    let hex = rec["sha256"].as_str().unwrap_or_default();
    format!(
        "{}/{hex}.{}",
        reporter.public_url,
        crate::mime::extension(rec["type"].as_str())
    )
}

/// A sentence for each thing that found it.
fn found_by(rec: &Value) -> String {
    let mut out = Vec::new();
    for d in detections(rec) {
        if d["via"] == "report" {
            let who = d["by"]
                .as_str()
                .unwrap_or("")
                .trim_end_matches(" abuse report");
            let mut s = match who {
                "" => "Named in an abuse report to our host".to_string(),
                w => format!("Named in an abuse report to our host ({w})"),
            };
            if let Some(at) = d["at"].as_u64() {
                let _ = write!(s, ", acted on at {}", iso(at));
            }
            s.push('.');
            out.push(s);
            continue;
        }
        let mut s = format!("Found by {}", d["by"].as_str().unwrap_or("a scan"));
        if let Some(c) = d["classification"].as_str() {
            let _ = write!(s, ": classified \"{c}\"");
            if let Some(m) = d["match_type"].as_str() {
                let _ = write!(s, " ({m} match to a known file)");
            }
        }
        match d["via"].as_str() {
            Some("upload" | "mirror") => {
                s.push_str(", when it was uploaded; it was refused and never served")
            }
            Some("scan") => s.push_str(", scanning files already stored"),
            Some("retry") => s.push_str(", shortly after upload"),
            _ => {}
        }
        if let Some(at) = d["at"].as_u64() {
            let _ = write!(s, ", at {}", iso(at));
        }
        if let Some(p) = d["pdq"].as_str() {
            let _ = write!(s, ". PDQ hash (base64): {p}");
        }
        s.push('.');
        out.push(s);
    }
    out.join(" ")
}

/// The `<report>` that opens a report of a blob.
pub fn report_xml(r: &Reporter, rec: &Value) -> Result<String> {
    let hex = rec["sha256"]
        .as_str()
        .context("A record without its hash")?;
    let mut x = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<report xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:noNamespaceSchemaLocation=\"https://report.cybertip.org/ispws/xsd\">",
    );
    x.push_str("<incidentSummary>");
    el(&mut x, "incidentType", INCIDENT);
    el(&mut x, "platform", &r.platform);
    el(&mut x, "incidentDateTime", &iso(when(rec)));
    el(
        &mut x,
        "incidentDateTimeDescription",
        "When the file was uploaded to our media server.",
    );
    x.push_str("</incidentSummary>");
    x.push_str("<internetDetails><webPageIncident>");
    el(&mut x, "url", &url(r, rec));
    el(
        &mut x,
        "additionalInfo",
        if was_public(rec) {
            "Where the file was served on our Blossom media server. It has been removed and is banned from being stored again."
        } else {
            "Where the file would have been served on our Blossom media server. It was refused on upload, never stored or served, and is banned."
        },
    );
    x.push_str("</webPageIncident></internetDetails>");
    x.push_str("<reporter><reportingPerson>");
    el(&mut x, "firstName", &r.first_name);
    el(&mut x, "lastName", &r.last_name);
    if let Some(p) = &r.phone {
        el(&mut x, "phone", p);
    }
    el(&mut x, "email", &r.email);
    x.push_str("</reportingPerson>");
    if let Some(t) = &r.company_template {
        el(&mut x, "companyTemplate", t);
    }
    x.push_str("</reporter>");
    let banned = rec["banned"].as_u64();
    for owner in rec["owners"].as_array().into_iter().flatten() {
        let Some(pk) = owner.as_str() else { continue };
        x.push_str("<personOrUserReported>");
        el(&mut x, "espIdentifier", pk);
        el(&mut x, "espService", &r.platform);
        for d in detections(rec) {
            let uploaded_it = d["uploaders"]
                .as_array()
                .is_some_and(|u| u.iter().any(|u| u == pk));
            if let (true, Some(ip)) = (uploaded_it, d["ip"].as_str()) {
                x.push_str("<ipCaptureEvent>");
                el(&mut x, "ipAddress", ip);
                el(&mut x, "eventName", "Upload");
                if let Some(at) = d["at"].as_u64() {
                    el(&mut x, "dateTime", &iso(at));
                }
                x.push_str("</ipCaptureEvent>");
            }
        }
        if let Some(at) = banned {
            let _ = write!(
                x,
                "<accountPermanentlyDisabled disabledDate=\"{}\" userNotified=\"false\">true</accountPermanentlyDisabled>",
                iso(at)
            );
        }
        el(
            &mut x,
            "additionalInfo",
            "This user is identified by a Nostr public key (hex), which signed the upload. Nostr is an open protocol: the key is the account, used across many apps and relays. The key is banned from our server.",
        );
        x.push_str("</personOrUserReported>");
    }
    let mut info = format!(
        "Reported by the operator of {}, a Blossom media server for Nostr apps. {} The file was not viewed by any person here. SHA-256: {hex}.",
        r.platform,
        found_by(rec)
    );
    if rec["owners"].as_array().is_none_or(Vec::is_empty) {
        info.push_str(" Its uploader wasn't recorded.");
    }
    if let Some(ctx) = rec["context_files"].as_u64().filter(|n| *n > 0) {
        let _ = write!(
            info,
            " {ctx} other files from the same uploader are preserved and can be provided."
        );
    }
    el(&mut x, "additionalInfo", &info);
    x.push_str("</report>");
    Ok(x)
}

/// The `<fileDetails>` of the uploaded blob.
pub fn file_xml(r: &Reporter, rec: &Value, id: &str, file_id: &str, md5: &str) -> Result<String> {
    let hex = rec["sha256"]
        .as_str()
        .context("A record without its hash")?;
    let mut x = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<fileDetails xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:noNamespaceSchemaLocation=\"https://report.cybertip.org/ispws/xsd\">",
    );
    el(&mut x, "reportId", id);
    el(&mut x, "fileId", file_id);
    el(
        &mut x,
        "originalFileName",
        &format!("{hex}.{}", crate::mime::extension(rec["type"].as_str())),
    );
    el(&mut x, "uploadedToEspTimestamp", &iso(when(rec)));
    el(&mut x, "locationOfFile", &url(r, rec));
    el(&mut x, "fileViewedByEsp", "false");
    el(&mut x, "exifViewedByEsp", "false");
    el(
        &mut x,
        "publiclyAvailable",
        if was_public(rec) { "true" } else { "false" },
    );
    el(&mut x, "fileRelevance", "Reported");
    let _ = write!(
        x,
        "<originalFileHash hashType=\"SHA256\">{hex}</originalFileHash>"
    );
    let _ = write!(
        x,
        "<originalFileHash hashType=\"MD5\">{md5}</originalFileHash>"
    );
    let ip = detections(rec)
        .into_iter()
        .find_map(|d| Some((d["ip"].as_str()?, d["at"].as_u64())));
    if let Some((ip, at)) = ip {
        x.push_str("<ipCaptureEvent>");
        el(&mut x, "ipAddress", ip);
        el(&mut x, "eventName", "Upload");
        if let Some(at) = at {
            el(&mut x, "dateTime", &iso(at));
        }
        x.push_str("</ipCaptureEvent>");
    }
    let pdq: Vec<&str> = detections(rec)
        .iter()
        .filter_map(|d| d["pdq"].as_str())
        .collect();
    if let Some(p) = pdq.first() {
        x.push_str("<details type=\"HASH\"><nameValuePair>");
        el(&mut x, "name", "PDQ (base64)");
        el(&mut x, "value", p);
        x.push_str("</nameValuePair></details>");
    }
    el(&mut x, "additionalInfo", &found_by(rec));
    x.push_str("</fileDetails>");
    Ok(x)
}

fn md5_hex(bytes: &[u8]) -> String {
    use md5::{Digest, Md5};
    hex::encode(Md5::digest(bytes))
}

/// The bytes of a blob held as evidence.
pub fn held_bytes(store: &'static Store, files: &Files, hash: &Hash) -> Result<Vec<u8>> {
    let found = store
        .find(hash, false)?
        .with_context(|| format!("{} isn't kept any more", hash.hex()))?;
    match found.body {
        Some(b) => Ok(b.to_vec()),
        None => std::fs::read(files.path(hash, false))
            .with_context(|| format!("The file of {} is missing", hash.hex())),
    }
}

/// A record with what a report adds to it: how many other files of its
/// uploaders are kept as its context.
fn for_report(records: &[Value], rec: &Value) -> Value {
    let hex = rec["sha256"].as_str().unwrap_or_default();
    let mut rec = rec.clone();
    rec["context_files"] = (records
        .iter()
        .filter(|o| {
            o["context_of"]
                .as_array()
                .is_some_and(|c| c.iter().any(|h| h == hex))
        })
        .count() as u64)
        .into();
    rec
}

/// What would be sent for a blob held as evidence: its report and file
/// details, as XML, the report and file ids left to fill in.
pub fn preview(config: &Config, store: &'static Store, hash: &Hash) -> Result<String> {
    let reporter = Reporter::of(config)?;
    let records = crate::moderate::evidence(store)?;
    let rec = records
        .iter()
        .find(|r| r["sha256"] == hash.hex().as_str())
        .with_context(|| format!("No evidence is kept of {}", hash.hex()))?;
    let rec = for_report(&records, rec);
    Ok(format!(
        "{}\n\n{}",
        report_xml(&reporter, &rec)?,
        file_xml(&reporter, &rec, "REPORT_ID", "FILE_ID", "MD5")?
    ))
}

/// File the report of one blob held as evidence, and note what came of it
/// on its record: NCMEC's id, or the failure, and when to try again.
pub async fn file_one(
    config: &Config,
    client: &Client,
    store: &'static Store,
    files: &Files,
    hash: &Hash,
) -> Result<String> {
    let reporter = Reporter::of(config)?;
    let records = crate::moderate::evidence(store)?;
    let rec = records
        .iter()
        .find(|r| r["sha256"] == hash.hex().as_str())
        .with_context(|| format!("No evidence is kept of {}", hash.hex()))?;
    if let Some(id) = rec["reported"]["id"].as_str() {
        bail!("{} was reported already, as {id}", hash.hex());
    }
    if !crate::moderate::flagged(rec) {
        bail!(
            "{} is kept as another's context, not banned as CSAM itself",
            hash.hex()
        );
    }
    let rec = for_report(&records, rec);
    let filed = async {
        client
            .file(&reporter, &rec, held_bytes(store, files, hash)?)
            .await
    }
    .await;
    let at = crate::upload::now();
    match filed {
        Ok(id) => {
            crate::moderate::reported(store, hash, &id, at)?;
            Ok(id)
        }
        Err(e) => {
            let error = format!("{e:#}");
            crate::moderate::update(store, hash, |r, txn| {
                let attempts = r["report_state"]["attempts"].as_u64().unwrap_or(0) + 1;
                let wait = (60u64 << attempts.min(8)).min(6 * 3600);
                r["report_state"] = serde_json::json!({
                    "status": "failed",
                    "queued_at": r["report_state"]["queued_at"].as_u64().unwrap_or(at),
                    "attempts": attempts,
                    "error": error,
                    "failed_at": at,
                    "next_try": at + wait,
                });
                store.log(txn, at, serde_json::json!({ "event": "report_failed", "blob": hash.hex(), "attempts": attempts, "error": error }))
            })?;
            Err(e)
        }
    }
}

/// How often the queue is looked at.
const EVERY: Duration = Duration::from_secs(30);
/// Failures in a row before someone is told.
const ALERT_AFTER: u64 = 3;

/// File what's queued, and what failed once its wait is up, until shutdown.
/// Each failure waits longer before it's tried again; after a few, the
/// alert command is told.
pub async fn worker(app: &'static crate::app::App, shutdown: tokio_util::sync::CancellationToken) {
    let client = match Client::open(&app.config) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            crate::error!("ncmec_unusable", "error": format!("{e:#}"));
            return;
        }
    };
    if let Err(e) = Reporter::of(&app.config) {
        crate::error!("ncmec_unusable", "error": format!("{e:#}"));
        return;
    }
    let mut tick = tokio::time::interval(EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = app.report_now.notified() => {}
            _ = shutdown.cancelled() => return,
        }
        file_due(app, &client).await;
    }
}

/// File each report that's due: queued, or failed with its wait up. How
/// many were filed.
pub async fn file_due(app: &'static crate::app::App, client: &Client) -> usize {
    let mut filed = 0;
    let now = crate::upload::now();
    let due: Vec<Hash> = match crate::moderate::evidence(app.store) {
        Ok(all) => all
            .iter()
            .filter(|r| {
                r["reported"].is_null() && crate::moderate::flagged(r) && r["deleted"].is_null()
            })
            .filter(|r| {
                matches!(
                    r["report_state"]["status"].as_str(),
                    Some("queued" | "failed")
                ) && r["report_state"]["next_try"].as_u64().unwrap_or(0) <= now
            })
            .filter_map(|r| r["sha256"].as_str().and_then(|h| Hash::parse(h.as_bytes())))
            .collect(),
        Err(e) => {
            crate::error!("ncmec_queue_unreadable", "error": format!("{e:#}"));
            return 0;
        }
    };
    for hash in due {
        match file_one(&app.config, client, app.store, app.files, &hash).await {
            Ok(id) => {
                filed += 1;
                crate::info!("ncmec_filed", "blob": hash.hex(), "report": id);
            }
            Err(e) => {
                crate::error!("ncmec_failed", "blob": hash.hex(), "error": format!("{e:#}"));
                let attempts = app
                    .store
                    .read(|t| app.store.evidence_of(t, &hash))
                    .ok()
                    .and_then(|r| r.ok().flatten())
                    .and_then(|r| r["report_state"]["attempts"].as_u64())
                    .unwrap_or(0);
                if attempts == ALERT_AFTER {
                    let body = serde_json::json!({
                        "event": "ncmec_report_failing",
                        "blob": hash.hex(),
                        "attempts": attempts,
                        "error": format!("{e:#}"),
                    });
                    crate::alert::send(
                        &app.config.scan.alert_command,
                        serde_json::to_vec_pretty(&body).unwrap_or_default(),
                    )
                    .await;
                }
            }
        }
    }
    filed
}

/// `ditto-blossom report`: file a report of each blob named (or, with
/// `all`, of each banned as CSAM and not yet reported, but those a peer
/// found), or with `dry_run`, print what would be sent.
pub fn run(config: &Config, hashes: &[Hash], all: bool, dry_run: bool) -> Result<()> {
    let store: &'static Store = Box::leak(Box::new(Store::open(&config.data)?));
    let files: &'static Files = Box::leak(Box::new(Files::open(&config.data, 1, false)?));
    let records = crate::moderate::evidence(store)?;
    let mut chosen: Vec<Hash> = hashes.to_vec();
    if all {
        chosen.extend(
            records
                .iter()
                .filter(|r| {
                    crate::moderate::flagged(r)
                        && r["reported"].is_null()
                        && r["deleted"].is_null()
                        && r["found_by_peer"].is_null()
                })
                .filter_map(|r| r["sha256"].as_str().and_then(|h| Hash::parse(h.as_bytes()))),
        );
    }
    if dry_run {
        for h in &chosen {
            println!("{}", preview(config, store, h)?);
        }
        return Ok(());
    }
    let client = Client::open(config)?.context("ncmec needs username and password")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        crate::info!("ncmec_login", "status": client.status().await?);
        let mut failed = 0;
        for h in &chosen {
            match file_one(config, &client, store, files, h).await {
                Ok(id) => println!("{}\t{id}", h.hex()),
                Err(e) => {
                    failed += 1;
                    eprintln!("{}\t{e:#}", h.hex());
                }
            }
        }
        if failed > 0 {
            bail!("{failed} of {} reports failed", chosen.len());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reporter() -> Reporter {
        Reporter {
            first_name: "Alex".into(),
            last_name: "Gleason".into(),
            email: "abuse@example.com".into(),
            phone: None,
            platform: "blossom.example.com".into(),
            company_template: Some("Soap & <co>".into()),
            public_url: "https://blossom.example.com".into(),
        }
    }

    #[test]
    fn times_are_iso_in_utc() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso(1_795_790_667), "2026-11-27T14:44:27Z");
    }

    #[test]
    fn reports_say_who_where_and_what_found_it() {
        let rec = json!({
            "sha256": "ab".repeat(32), "size": 3, "type": "image/jpeg",
            "uploaded": 1_795_000_000u64, "owners": ["cd".repeat(32)], "banned": 1_795_000_100u64,
            "detections": [{"by": "Arachnid Shield", "via": "scan", "at": 1_795_000_100u64,
                "uploaders": ["cd".repeat(32)], "ip": "192.0.2.7", "classification": "csam",
                "match_type": "near", "pdq": "AAAA"}],
            "context_files": 4,
        });
        let x = report_xml(&reporter(), &rec).unwrap();
        assert!(x.contains(&format!(
            "<url>https://blossom.example.com/{}.jpg</url>",
            "ab".repeat(32)
        )));
        assert!(x.contains(&format!(
            "<espIdentifier>{}</espIdentifier>",
            "cd".repeat(32)
        )));
        assert!(x.contains("<ipAddress>192.0.2.7</ipAddress>"));
        assert!(x.contains("Soap &amp; &lt;co&gt;"));
        assert!(x.contains("4 other files"));
        assert!(x.contains("<incidentDateTime>2026-11-18T"));
        let f = file_xml(&reporter(), &rec, "12", "f1", "00ff").unwrap();
        assert!(f.contains("<publiclyAvailable>true</publiclyAvailable>"));
        assert!(f.contains("<fileViewedByEsp>false</fileViewedByEsp>"));
        assert!(f.contains("hashType=\"MD5\">00ff<"));
        assert_eq!(
            tag("<a><reportId> 7 </reportId></a>", "reportId").as_deref(),
            Some("7")
        );
    }
}
