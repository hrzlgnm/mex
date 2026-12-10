// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! RFC 6762 §10.2 cache flush (#710): a cache-flush record supersedes its
//! source's older rows of its name and type on the same interface.

use super::*;

fn aged(mut rec: browse::RawRecord, secs: u64) -> browse::RawRecord {
    rec.received_at = Instant::now() - Duration::from_secs(secs);
    rec
}

fn flushing(mut rec: browse::RawRecord) -> browse::RawRecord {
    rec.flush_bit = true;
    rec
}

fn txt(rdata: &str) -> browse::RawRecord {
    flushing(raw_record(
        "Test._http._tcp.local.",
        rtype::TXT,
        "TXT",
        rdata,
        4500,
    ))
}

fn test_service(app: &App) -> &ServiceEntry {
    app.services()
        .iter()
        .find(|s| s.instance == "Test")
        .expect("Test service")
}

#[test]
fn an_updated_txt_supersedes_the_old_one_which_stays_listed() {
    // The Google Home Mini case: rs=/st=0 then rs=Default Media
    // Receiver/st=1, both with the flush bit, from one source.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &aged(txt("rs=\nst=0"), 300));
    ingest(&mut app, &aged(txt("rs=Default Media Receiver\nst=1"), 2));
    app.evict_expired();
    let svc = test_service(&app);
    let txts: Vec<_> = app
        .service_answers(svc)
        .into_iter()
        .filter(|r| r.rtype == rtype::TXT)
        .map(|r| {
            (
                r.rdata.clone(),
                r.is_live(),
                r.is_superseded_at(Instant::now()),
            )
        })
        .collect();
    assert_eq!(
        txts,
        vec![
            ("rs=\nst=0".to_string(), false, true),
            ("rs=Default Media Receiver\nst=1".to_string(), true, false),
        ]
    );
    assert!(
        svc.gone_since.is_none(),
        "an update leaves the service live"
    );
}

#[test]
fn another_responders_address_stays_live_and_still_conflicts() {
    // #247 needs both responders' live sets: the box's flush supersedes
    // only its own older AAAA, not the repeater's.
    let mut app = fritz_mesh();
    ingest(
        &mut app,
        &aged(flushing(aaaa("fritz.box.", REP_ULA, REPEATER)), 100),
    );
    ingest(
        &mut app,
        &aged(flushing(aaaa("fritz.box.", "fd00::dead", BOX_V4)), 100),
    );
    ingest(
        &mut app,
        &aged(flushing(aaaa("fritz.box.", BOX_ULA, BOX_V4)), 2),
    );
    let rows = app.records.host_rows("fritz.box");
    let live = |addr: &str| rows.iter().any(|r| r.rdata == addr && r.is_live());
    assert!(live(REP_ULA), "the repeater's row stays live");
    assert!(live(BOX_ULA));
    assert!(!live("fd00::dead"), "the box's own older AAAA superseded");
    assert_eq!(conflicts(&app).len(), 1);
}

#[test]
fn a_moved_srv_target_moves_the_services_live_host() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &aged(srv_record(4500), 300));
    let mut moved = aged(srv_record(4500), 2);
    moved.rdata = "0 0 80 other.local.".to_string();
    ingest(&mut app, &moved);
    app.evict_expired();
    assert_eq!(
        app.service_live_hosts(test_service(&app)),
        vec!["other.local".to_string()]
    );
}

#[test]
fn the_dump_names_a_superseded_row() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &aged(txt("st=0"), 300));
    ingest(&mut app, &aged(txt("st=1"), 3));
    app.evict_expired();
    let v = serde_json::to_value(app.state_dump()).unwrap();
    let answers = v["services"][0]["answers"].as_array().unwrap();
    let row = |rdata: &str| {
        answers
            .iter()
            .find(|a| a["rtype_str"] == "TXT" && a["rdata"] == rdata)
            .unwrap_or_else(|| panic!("{rdata}: {answers:#?}"))
    };
    let old = row("st=0");
    assert_eq!(old["ttl_remaining"], 0, "{old}");
    // Superseded one second after st=1 arrived, three seconds ago.
    assert_eq!(old["cache_flushed_secs"], 2, "{old}");
    assert!(old.get("topology_flushed_secs").is_none(), "{old}");
    assert!(row("st=1").get("cache_flushed_secs").is_none());
}

#[test]
fn the_answers_pane_marks_a_superseded_row_old() {
    // `old`, not `exp`: the responder replaced it; it didn't lapse.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &aged(txt("st=0"), 300));
    ingest(&mut app, &aged(txt("st=1"), 2));
    app.evict_expired();
    select_instance(&mut app, "Test");
    let lines = answers_text(&app);
    let txt_row = |rdata: &str| {
        lines
            .iter()
            .find(|l| l.contains("TXT") && l.contains(rdata))
            .unwrap_or_else(|| panic!("{rdata}: {}", lines.join("\n")))
            .clone()
    };
    let old = txt_row("st=0");
    assert!(old.contains(" old ") && !old.contains("exp"), "{old}");
    let new = txt_row("st=1");
    assert!(!new.contains(" old ") && !new.contains("exp"), "{new}");
}

#[test]
fn a_superseded_row_gets_no_cache_maintenance() {
    // The old TXT sits at 85% of its TTL, inside its maintenance window.
    let maintains_txt = |app: &App| {
        app.scheduler
            .maintenance_rows()
            .keys()
            .any(|r| r.1 == rtype::TXT)
    };
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(4500));
    ingest(&mut app, &aged(txt("st=0"), 3825));
    app.maintain_expiring();
    assert!(maintains_txt(&app), "control: the old TXT alone is due");

    // Superseded by a fresh TXT: neither the old row nor the new one,
    // far from its own 80% point, asks.
    ingest(&mut app, &aged(txt("st=1"), 2));
    app.maintain_expiring();
    assert!(
        !maintains_txt(&app),
        "{:?}",
        app.scheduler.maintenance_rows().keys()
    );
}

#[test]
fn a_superseded_srv_target_does_not_keep_the_services_hostname() {
    // Two live SRV targets from one responder, sent together; the
    // service groups under the newer target. The responder then sends
    // only the older one with the flush bit: the newer is superseded,
    // so the service moves, rather than keeping a host no live SRV will
    // name once the grace ends.
    let srv_to = |target: &str, secs: u64| {
        let mut r = aged(srv_record(4500), secs);
        r.rdata = format!("0 0 80 {target}");
        r
    };
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_to("first.local.", 300));
    ingest(&mut app, &srv_to("second.local.", 300));
    assert_eq!(test_service(&app).hostname, "second.local.");
    ingest(&mut app, &srv_to("first.local.", 0));
    assert_eq!(test_service(&app).hostname, "first.local.");
}
