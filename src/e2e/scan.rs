//! End-to-end: scanning uploads against a stand-in for Arachnid Shield.

use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use http_body_util::BodyExt;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{client, start};
use crate::auth::tests::{keypair, token};
use crate::hash::Hash;
use crate::store::Banned;
use crate::upload::now;

const BAD: &[u8] = include_bytes!("../../tests/pdq/bridge-1-original.jpg");

/// Shield, as far as these tests need: `bad` hashes are CSAM, and it can be
/// made to fail.
struct Mock {
    url: String,
    bad: std::sync::Mutex<HashSet<String>>,
    down: AtomicBool,
    asked: AtomicUsize,
}

async fn mock() -> Arc<Mock> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m = Arc::new(Mock {
        url: format!("http://{}", listener.local_addr().unwrap()),
        bad: Default::default(),
        down: AtomicBool::new(false),
        asked: AtomicUsize::new(0),
    });
    let state = m.clone();
    tokio::spawn(crate::server::serve(
        listener,
        move |req: hyper::Request<hyper::body::Incoming>, _| {
            let m = state.clone();
            async move {
                m.asked.fetch_add(1, Ordering::SeqCst);
                if m.down.load(Ordering::SeqCst) {
                    return crate::http::error(StatusCode::SERVICE_UNAVAILABLE, "down");
                }
                // "user:secret", as the credentials file says.
                if req.headers().get("authorization").map(|v| v.as_bytes())
                    != Some(b"Basic dXNlcjpzZWNyZXQ=")
                {
                    return crate::http::error(StatusCode::UNAUTHORIZED, "who?");
                }
                assert_eq!(req.uri().path(), "/v1/pdq");
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let asked: Value = serde_json::from_slice(&body).unwrap();
                let bad = m.bad.lock().unwrap();
                let mut out = serde_json::Map::new();
                for h in asked["hashes"].as_array().unwrap() {
                    let h = h.as_str().unwrap();
                    let v = match bad.contains(h) {
                        true => json!({"classification": "csam", "match_type": "near",
                            "near_match_details": [{"timestamp": 0.0, "sha1_base32": "X",
                            "sha256_hex": "AB", "classification": "csam"}]}),
                        false => json!({"classification": "no-known-match"}),
                    };
                    out.insert(h.to_string(), v);
                }
                crate::http::json(StatusCode::OK, &json!({ "scanned_hashes": out }))
            }
        },
        tokio_util::sync::CancellationToken::new(),
    ));
    m
}

fn pdq_of(data: &[u8]) -> String {
    crate::pdq::of(Cursor::new(data)).unwrap().unwrap().base64()
}

/// A small PNG, unlike any other `seed` gives.
fn png(seed: u32) -> Vec<u8> {
    let img = image::RgbImage::from_fn(64, 64, |x, y| {
        let v = ((x * (seed + 3) + y * y * (seed + 1)) % 256) as u8;
        image::Rgb([v, v.wrapping_mul(3), 255 - v])
    });
    let mut out = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

struct Setup {
    s: super::Server,
    shield: Arc<Mock>,
    alerts: std::path::PathBuf,
    _etc: tempfile::TempDir,
}

async fn setup(extra: &str) -> Setup {
    setup_scanning(extra, "").await
}

/// `setup`, with `scan` added to its `[scan]`.
async fn setup_scanning(extra: &str, scan: &str) -> Setup {
    let shield = mock().await;
    shield.bad.lock().unwrap().insert(pdq_of(BAD));
    let etc = tempfile::tempdir().unwrap();
    let creds = etc.path().join("shield");
    std::fs::write(&creds, "user:secret\n").unwrap();
    let alerts = etc.path().join("alerts");
    let s = start(&format!(
        "{extra}\n[scan]\nenabled = true\nshield_url = {:?}\ncredentials_file = {:?}\n\
         alert_command = [\"sh\", \"-c\", \"cat >> {}\"]\n{scan}",
        shield.url,
        creds.to_str().unwrap(),
        alerts.display(),
    ))
    .await;
    Setup {
        s,
        shield,
        alerts,
        _etc: etc,
    }
}

fn auth(kp: &secp256k1::Keypair, x: &[Hash]) -> String {
    token(kp, "upload", x, Some("127.0.0.1"), now() + 600, now() - 1)
}

fn pk(kp: &secp256k1::Keypair) -> [u8; 32] {
    kp.x_only_public_key().0.to_byte_array()
}

/// The evidence kept of a blob: its record, and its bytes if it's held.
fn kept(app: &'static crate::app::App, h: Hash) -> (Value, Option<Vec<u8>>) {
    let rec = app
        .store
        .read(|t| app.store.evidence_of(t, &h))
        .unwrap()
        .unwrap()
        .unwrap();
    let held = app
        .store
        .find(&h, false)
        .unwrap()
        .is_some_and(|f| f.record.has(crate::store::flag::HELD));
    (
        rec,
        held.then(|| crate::ncmec::held_bytes(app.store, app.files, &h).unwrap()),
    )
}

/// The blobs banned as CSAM, as the dashboard's Evidence lists them.
fn flagged(app: &'static crate::app::App) -> Vec<Value> {
    crate::moderate::evidence(app.store)
        .unwrap()
        .into_iter()
        .filter(|r| r["context_of"].as_array().is_none_or(Vec::is_empty))
        .collect()
}

#[tokio::test]
async fn a_match_is_kept_out_preserved_and_its_uploader_banned() {
    let t = setup("").await;
    let (s, c) = (&t.s, client());
    let (bad, other) = (keypair(), keypair());
    let upload = |kp: &secp256k1::Keypair, data: &[u8]| {
        c.put(format!("{}/upload", s.url))
            .header("authorization", auth(kp, &[Hash::of(data)]))
            .body(data.to_vec())
            .send()
    };
    let get = |h: Hash| c.get(format!("{}/{}", s.url, h.hex())).send();

    // Clean images and non-images are kept; only images are asked about.
    let earlier = png(1);
    assert_eq!(
        upload(&bad, &earlier).await.unwrap().status(),
        StatusCode::CREATED
    );
    assert_eq!(t.shield.asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        upload(&other, b"just text").await.unwrap().status(),
        StatusCode::CREATED
    );
    assert_eq!(t.shield.asked.load(Ordering::SeqCst), 1);

    // The match: refused, and never served.
    let r = upload(&bad, BAD).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        get(Hash::of(BAD)).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

    // Preserved in the evidence folder, as the dashboard keeps CSAM; the
    // uploader's other blob suspended: hidden, kept in place, and recorded
    // as its context.
    let (record, copy) = kept(t.s.app, Hash::of(BAD));
    assert_eq!(copy.unwrap(), BAD);
    let (context, copy) = kept(t.s.app, Hash::of(&earlier));
    assert!(copy.is_none());
    assert_eq!(context["context_of"], json!([Hash::of(BAD).hex()]));
    assert_eq!(context["suspended"], true);
    assert_eq!(flagged(t.s.app).len(), 1);
    assert_eq!(
        get(Hash::of(&earlier)).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(Hash::of(b"just text")).await.unwrap().status(),
        StatusCode::OK
    );
    assert!(!s.app.store.is_banned(None, Some(&pk(&other))).unwrap());

    // The record says who, from where, and what Shield said.
    assert_eq!(record["sha256"], Hash::of(BAD).hex());
    assert_eq!(record["size"], BAD.len());
    assert_eq!(record["owners"], json!([hex::encode(pk(&bad))]));
    assert!(
        record["reason"]
            .as_str()
            .unwrap()
            .starts_with("CSAM: Arachnid Shield csam (near)")
    );
    assert!(record["reported"].is_null());
    let d = &record["detections"][0];
    assert_eq!(d["by"], "Arachnid Shield");
    assert_eq!(d["via"], "upload");
    assert_eq!(d["uploaders"], json!([hex::encode(pk(&bad))]));
    assert_eq!(d["ip"], "127.0.0.1");
    assert_eq!(d["classification"], "csam");
    assert_eq!(d["match_type"], "near");
    assert_eq!(d["pdq"], pdq_of(BAD));
    assert_eq!(d["problems"], json!([]));

    // The alert says the same, and what the ban did.
    let alert: Value = serde_json::from_slice(&std::fs::read(&t.alerts).unwrap()).unwrap();
    assert_eq!(alert["blob"], Hash::of(BAD).hex());
    assert_eq!(alert["banned_uploaders"], json!([hex::encode(pk(&bad))]));
    assert_eq!(alert["suspended"], json!([Hash::of(&earlier).hex()]));
    assert_eq!(alert["detection"]["ip"], "127.0.0.1");

    // Banned: the key, and the blob for anyone.
    assert!(s.app.store.is_banned(None, Some(&pk(&bad))).unwrap());
    assert_eq!(
        upload(&bad, &png(2)).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Another key sending the same image is a match of its own: noted on
    // the same record, beside the first, and banned too.
    assert_eq!(
        upload(&other, BAD).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let (record, _) = kept(t.s.app, Hash::of(BAD));
    assert_eq!(
        record["owners"],
        json!([hex::encode(pk(&bad)), hex::encode(pk(&other))])
    );
    let ds = record["detections"].as_array().unwrap();
    assert_eq!(ds.len(), 2);
    assert_eq!(ds[1]["uploaders"], json!([hex::encode(pk(&other))]));
    assert_eq!(flagged(t.s.app).len(), 1);
    let (context, _) = kept(t.s.app, Hash::of(b"just text"));
    assert_eq!(context["suspended"], true);
    assert!(s.app.store.is_banned(None, Some(&pk(&other))).unwrap());

    // Everyone else is unaffected.
    let third = keypair();
    assert_eq!(
        upload(&third, &png(3)).await.unwrap().status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn an_outage_keeps_uploads_and_asks_again() {
    let t = setup("").await;
    let (s, c) = (&t.s, client());
    let kp = keypair();
    t.shield.down.store(true, Ordering::SeqCst);
    let r = c
        .put(format!("{}/upload", s.url))
        .header("authorization", auth(&kp, &[Hash::of(BAD)]))
        .body(BAD.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(s.app.store.unscanned(10).unwrap(), vec![Hash::of(BAD)]);

    // Still down: it stays queued.
    let scanner = s.app.shield.as_ref().unwrap();
    assert!(
        crate::scan::known::retry_round(s.app, scanner)
            .await
            .is_err()
    );
    assert_eq!(s.app.store.unscanned(10).unwrap().len(), 1);

    t.shield.down.store(false, Ordering::SeqCst);
    crate::scan::known::retry_round(s.app, scanner)
        .await
        .unwrap();
    assert!(s.app.store.unscanned(10).unwrap().is_empty());
    let r = c
        .get(format!("{}/{}", s.url, Hash::of(BAD).hex()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let (record, copy) = kept(t.s.app, Hash::of(BAD));
    assert_eq!(copy.unwrap(), BAD);
    assert_eq!(record["owners"], json!([hex::encode(pk(&kp))]));
    assert_eq!(record["detections"][0]["via"], "retry");
    assert_eq!(
        record["detections"][0]["uploaders"],
        json!([hex::encode(pk(&kp))])
    );
    assert!(
        s.app
            .store
            .is_banned(Some(&Hash::of(BAD)), Some(&pk(&kp)))
            .unwrap()
    );

    // A clean one kept in an outage leaves the queue, and stays.
    t.shield.down.store(true, Ordering::SeqCst);
    let clean = png(7);
    let r = c
        .put(format!("{}/upload", s.url))
        .header("authorization", auth(&keypair(), &[Hash::of(&clean)]))
        .body(clean.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    t.shield.down.store(false, Ordering::SeqCst);
    crate::scan::known::retry_round(s.app, scanner)
        .await
        .unwrap();
    assert!(s.app.store.unscanned(10).unwrap().is_empty());
    let r = c
        .get(format!("{}/{}", s.url, Hash::of(&clean).hex()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn exempt_keys_lose_the_blob_but_not_the_key() {
    let kp = keypair();
    let t = setup(&format!(
        "[upload]\nexempt = [\"{}\"]",
        hex::encode(pk(&kp))
    ))
    .await;
    let (s, c) = (&t.s, client());
    let r = c
        .put(format!("{}/upload", s.url))
        .header("authorization", auth(&kp, &[Hash::of(BAD)]))
        .body(BAD.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let alert: Value = serde_json::from_slice(&std::fs::read(&t.alerts).unwrap()).unwrap();
    assert_eq!(alert["banned_uploaders"], json!([]));
    assert_eq!(kept(t.s.app, Hash::of(BAD)).1.unwrap(), BAD);
    let bans = s.app.store.bans().unwrap();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].target, Banned::Blob(Hash::of(BAD)));
}

#[tokio::test]
async fn shield_is_asked_before_explicit_media_is_refused() {
    let red = |seed: u32| {
        let img = image::RgbImage::from_fn(64, 64, |x, y| {
            image::Rgb([255, ((x * seed + y * 7) % 64) as u8, 0])
        });
        let mut out = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    let (matched, explicit) = (red(3), red(5));
    let t = setup_scanning("", "model = \"test:red\"\nthreshold = 0.5\n").await;
    t.shield.bad.lock().unwrap().insert(pdq_of(&matched));
    let (s, c) = (&t.s, client());
    let kp = keypair();
    let upload = |data: &[u8]| {
        c.put(format!("{}/upload", s.url))
            .header("authorization", auth(&kp, &[Hash::of(data)]))
            .body(data.to_vec())
            .send()
    };

    // Explicit and known: dealt with as CSAM, not merely refused.
    assert_eq!(
        upload(&matched).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(kept(t.s.app, Hash::of(&matched)).1.is_some());
    let ban = s
        .app
        .store
        .read(|txn| s.app.store.ban_of(txn, Banned::Blob(Hash::of(&matched))))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(ban.reason.starts_with("CSAM"), "{}", ban.reason);

    // Explicit only: refused by its score, kept as no evidence. (The uploader
    // is banned by now, so another key sends it.)
    let other = keypair();
    let r = c
        .put(format!("{}/upload", s.url))
        .header("authorization", auth(&other, &[Hash::of(&explicit)]))
        .body(explicit.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(flagged(t.s.app).len(), 1);
    let ban = s
        .app
        .store
        .read(|txn| s.app.store.ban_of(txn, Banned::Blob(Hash::of(&explicit))))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(ban.reason.starts_with("scan"), "{}", ban.reason);
}

/// NCMEC's reporting API, as far as these tests need: it can be made to
/// fail, and keeps what it was sent.
struct Ncmec {
    url: String,
    down: AtomicBool,
    sent: std::sync::Mutex<Vec<(String, String)>>,
}

async fn ncmec() -> Arc<Ncmec> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let n = Arc::new(Ncmec {
        url: format!("http://{}/ispws", listener.local_addr().unwrap()),
        down: AtomicBool::new(false),
        sent: Default::default(),
    });
    let state = n.clone();
    tokio::spawn(crate::server::serve(
        listener,
        move |req: hyper::Request<hyper::body::Incoming>, _| {
            let n = state.clone();
            async move {
                let path = req.uri().path().trim_start_matches("/ispws").to_string();
                let body = req.into_body().collect().await.unwrap().to_bytes();
                n.sent
                    .lock()
                    .unwrap()
                    .push((path.clone(), String::from_utf8_lossy(&body).into_owned()));
                let xml = |s: &str| {
                    let mut r = hyper::Response::new(http_body_util::Full::new(
                        bytes::Bytes::from(s.to_string()),
                    ));
                    r.headers_mut()
                        .insert("content-type", "application/xml".parse().unwrap());
                    r
                };
                if n.down.load(Ordering::SeqCst) && path == "/upload" {
                    return xml(
                        "<reportResponse><responseCode>3000</responseCode><responseDescription>Server error</responseDescription></reportResponse>",
                    );
                }
                match path.as_str() {
                    "/submit" => xml(
                        "<reportResponse><responseCode>0</responseCode><reportId>4564654</reportId></reportResponse>",
                    ),
                    "/upload" => xml(
                        "<reportResponse><responseCode>0</responseCode><reportId>4564654</reportId><fileId>f1</fileId></reportResponse>",
                    ),
                    "/finish" => xml(
                        "<reportDoneResponse><responseCode>0</responseCode><reportId>4564654</reportId></reportDoneResponse>",
                    ),
                    _ => xml(
                        "<reportResponse><responseCode>0</responseCode><responseDescription>ok</responseDescription></reportResponse>",
                    ),
                }
            }
        },
        tokio_util::sync::CancellationToken::new(),
    ));
    n
}

#[tokio::test]
async fn matches_are_reported_by_themselves_and_failures_tried_again() {
    let n = ncmec().await;
    let t = setup(&format!(
        "[ncmec]\nusername = \"u\"\npassword = \"p\"\nurl = {:?}\nauto = true\n\
         first_name = \"A\"\nlast_name = \"G\"\nemail = \"abuse@example.com\"\n",
        n.url
    ))
    .await;
    let (s, c) = (&t.s, client());
    let kp = keypair();
    let r = c
        .put(format!("{}/upload", s.url))
        .header("authorization", auth(&kp, &[Hash::of(BAD)]))
        .body(BAD.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let (rec, copy) = kept(s.app, Hash::of(BAD));
    assert_eq!(copy.unwrap(), BAD, "refused on upload, and held");
    assert_eq!(rec["report_state"]["status"], "queued");

    // NCMEC failing: the report is withdrawn, and tried again later.
    let client = crate::ncmec::Client::open(&s.app.config).unwrap().unwrap();
    n.down.store(true, Ordering::SeqCst);
    assert_eq!(crate::ncmec::file_due(s.app, &client).await, 0);
    let (rec, _) = kept(s.app, Hash::of(BAD));
    assert_eq!(rec["report_state"]["status"], "failed");
    assert_eq!(rec["report_state"]["attempts"], 1);
    assert!(rec["report_state"]["next_try"].as_u64().unwrap() > now());
    assert!(n.sent.lock().unwrap().iter().any(|(p, _)| p == "/retract"));
    assert_eq!(
        crate::ncmec::file_due(s.app, &client).await,
        0,
        "not due yet"
    );

    // Its wait up, and NCMEC back: filed, its number noted.
    crate::moderate::update(s.app.store, &Hash::of(BAD), |r, _| {
        r["report_state"]["next_try"] = 0.into();
        Ok(())
    })
    .unwrap();
    n.down.store(false, Ordering::SeqCst);
    n.sent.lock().unwrap().clear();
    assert_eq!(crate::ncmec::file_due(s.app, &client).await, 1);
    let (rec, _) = kept(s.app, Hash::of(BAD));
    assert_eq!(rec["reported"]["id"], "4564654");
    assert!(rec["report_state"].is_null());
    let sent = n.sent.lock().unwrap().clone();
    let of = |p: &str| {
        sent.iter()
            .find(|(q, _)| q == p)
            .map(|(_, b)| b.clone())
            .unwrap()
    };
    let report = of("/submit");
    assert!(report.contains(&format!(
        "<espIdentifier>{}</espIdentifier>",
        hex::encode(pk(&kp))
    )));
    assert!(report.contains("<ipAddress>127.0.0.1</ipAddress>"));
    assert!(of("/fileinfo").contains("<fileViewedByEsp>false</fileViewedByEsp>"));
    assert!(of("/fileinfo").contains("<publiclyAvailable>false</publiclyAvailable>"));
    assert!(sent.iter().any(|(p, _)| p == "/finish"));
    // Reported, it's not filed again.
    assert_eq!(crate::ncmec::file_due(s.app, &client).await, 0);
    let history = s.app.store.history(None, 50).unwrap();
    for e in ["report_queued", "report_failed", "reported"] {
        assert!(history.iter().any(|h| h["event"] == e), "{e}");
    }
}

#[tokio::test]
async fn evidence_folders_are_brought_into_the_store() {
    let t = setup("").await;
    let s = &t.s;
    let dir = tempfile::tempdir().unwrap();
    let large: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    for (data, ctx) in [(&BAD.to_vec(), vec![]), (&large, vec![Hash::of(BAD).hex()])] {
        let h = Hash::of(data).hex();
        std::fs::write(dir.path().join(&h), data).unwrap();
        let rec = json!({ "sha256": h, "size": data.len(), "type": "image/jpeg", "uploaded": 5,
            "owners": ["ab".repeat(32)], "banned": 6, "reason": "CSAM", "context_of": ctx,
            "reported": { "id": "77", "at": 7 } });
        std::fs::write(dir.path().join(format!("{h}.json")), rec.to_string()).unwrap();
    }
    let (records, held) = crate::moderate::migrate(s.app.store, s.app.files, dir.path()).unwrap();
    assert_eq!((records, held), (2, 2));
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "moved, not copied"
    );
    for data in [&BAD.to_vec(), &large] {
        let (rec, copy) = kept(s.app, Hash::of(data));
        assert_eq!(&copy.unwrap(), data);
        assert_eq!(rec["reported"]["id"], "77");
        let r = client()
            .get(format!("{}/{}", s.url, Hash::of(data).hex()))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "held, never served");
    }
    assert_eq!(flagged(s.app).len(), 1);
}
