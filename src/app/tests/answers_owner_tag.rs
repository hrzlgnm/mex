// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The Answers pane's owner tags (#684): a record row whose owner the
//! pane header doesn't name leads its RDATA with that owner.

use super::*;
use ratatui::style::Color;

/// The Answers pane's rows, each with its RDATA cell's text and the
/// foreground of its first character.
fn rdata_cells(app: &App) -> Vec<(String, Option<Color>)> {
    rdata_cells_at(app, 200)
}

/// [`rdata_cells`] with the screen `width` cells wide.
fn rdata_cells_at(app: &App, width: u16) -> Vec<(String, Option<Color>)> {
    let buf = render_to_buffer(app, width, 40);
    let area = app.layout.answers_rect.get();
    let (left, right) = (area.x + 1, area.x + area.width - 1);
    let text_at = |y: u16, from: u16| -> String {
        (from..right)
            .filter_map(|x| buf.cell((x, y)).map(|c| c.symbol().to_string()))
            .collect()
    };
    let header_y = (area.y..area.y + area.height)
        .find(|&y| text_at(y, left).starts_with("TYPE"))
        .unwrap_or_else(|| panic!("{}", rect_text(&buf, area)));
    let header = text_at(header_y, left);
    let x = left + header[..header.find("RDATA").unwrap()].chars().count() as u16;
    (header_y + 1..area.y + area.height - 1)
        .map(|y| {
            let fg = buf.cell((x, y)).map(|c| c.fg);
            (text_at(y, x).trim_end().to_string(), fg)
        })
        .collect()
}

/// Foreground of the first `›` drawn in the Answers pane.
fn separator_fg(app: &App) -> Option<Color> {
    let buf = render_to_buffer(app, 200, 40);
    let area = app.layout.answers_rect.get();
    (area.y..area.y + area.height)
        .flat_map(|y| (area.x..area.x + area.width).map(move |x| (x, y)))
        .find_map(|pos| buf.cell(pos).filter(|c| c.symbol() == "›").map(|c| c.fg))
}

/// The RDATA cell that ends with `rdata`.
fn cell<'a>(cells: &'a [(String, Option<Color>)], rdata: &str) -> &'a (String, Option<Color>) {
    let found: Vec<_> = cells.iter().filter(|(t, _)| t.ends_with(rdata)).collect();
    assert_eq!(found.len(), 1, "one row ends with {rdata}: {cells:#?}");
    found[0]
}

/// The test service (type PTR, SRV on `test.local`, TXT) and its
/// host's address, plus `extra`.
fn service_with(extra: &[browse::RawRecord]) -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &txt_record("a=1"));
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    for rec in extra {
        ingest(&mut app, rec);
    }
    app.evict_expired();
    select_instance(&mut app, "Test");
    app
}

#[test]
fn rows_the_header_names_carry_no_tag() {
    let cells = rdata_cells(&service_with(&[]));
    // Type PTR, instance SRV and TXT, host A: RDATA alone.
    for rdata in [
        "Test._http._tcp.local.",
        "0 0 80 test.local.",
        "a=1",
        "192.168.1.2",
    ] {
        assert_eq!(cell(&cells, rdata).0, rdata);
    }
}

#[test]
fn a_subtype_ptr_is_tagged_with_its_subtype_behind_a_dark_grey_separator() {
    let sub = raw_record(
        "_printer._sub._http._tcp.local.",
        rtype::PTR,
        "PTR",
        "Test._http._tcp.local.",
        4500,
    );
    let app = service_with(&[sub]);
    let cells = rdata_cells(&app);
    let tagged: Vec<_> = cells
        .iter()
        .filter(|(t, _)| t.starts_with("_printer › "))
        .collect();
    assert_eq!(tagged.len(), 1, "{cells:#?}");
    assert_eq!(tagged[0].0, "_printer › Test._http._tcp.local.");
    // The tag reads like the row; only the separator is dimmed.
    let plain = cells
        .iter()
        .find(|(t, _)| t == "Test._http._tcp.local.")
        .map(|c| c.1);
    assert_eq!(Some(tagged[0].1), plain);
    assert_eq!(separator_fg(&app), Some(Color::DarkGray));
    // The type's own PTR stays untagged.
    assert!(cells.iter().any(|(t, _)| t == "Test._http._tcp.local."));
}

#[test]
fn the_other_srv_target_s_address_is_tagged_with_its_host() {
    let mut srv = raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 other.local.",
        120,
    );
    srv.source = "192.168.1.3:5353".parse().unwrap();
    let mut a = raw_record("other.local.", rtype::A, "A", "192.168.1.3", 120);
    a.source = "192.168.1.3:5353".parse().unwrap();
    let app = service_with(&[srv, a]);
    // The header names the service's last known host; the other
    // target's address is the one tagged.
    let cells = rdata_cells(&app);
    let svc = &app.services[0];
    let (header_ip, other_ip, other) = if svc.hostname.trim_end_matches('.') == "other.local" {
        ("192.168.1.3", "192.168.1.2", "test.local")
    } else {
        ("192.168.1.2", "192.168.1.3", "other.local")
    };
    assert_eq!(cell(&cells, header_ip).0, header_ip);
    assert_eq!(cell(&cells, other_ip).0, format!("{other} › {other_ip}"));
}

#[test]
fn a_reverse_mapping_ptr_is_tagged_with_the_address_it_maps() {
    let v4 = raw_record(
        "2.1.168.192.in-addr.arpa.",
        rtype::PTR,
        "PTR",
        "test.local.",
        120,
    );
    // fd00::1, nibbles reversed: 72 characters as a name.
    let nibbles = format!("1.{}d.f.ip6.arpa.", "0.".repeat(29));
    let v6 = raw_record(&nibbles, rtype::PTR, "PTR", "test.local.", 120);
    let cells = rdata_cells(&service_with(&[v4, v6]));
    let mut tagged: Vec<&str> = cells
        .iter()
        .map(|(t, _)| t.as_str())
        .filter(|t| t.ends_with("› test.local."))
        .collect();
    tagged.sort_unstable();
    assert_eq!(
        tagged,
        ["192.168.1.2 › test.local.", "fd00::1 › test.local."],
        "{cells:#?}"
    );
}

/// A service with a long instance name, and a TXT (`b=2`) for it
/// spelled in another case: tagged with that spelling, longer than the
/// tag's cap.
fn long_tagged_service() -> App {
    let long = "Living Room Speaker With A Long Name";
    let instance = format!("{long}._http._tcp.local.");
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record("_http._tcp.local.", rtype::PTR, "PTR", &instance, 4500),
    );
    ingest(
        &mut app,
        &raw_record(&instance, rtype::SRV, "SRV", "0 0 80 test.local.", 120),
    );
    let mut txt = raw_record(&instance.to_uppercase(), rtype::TXT, "TXT", "b=2", 120);
    txt.owner_labels.clear();
    ingest(&mut app, &txt);
    app.evict_expired();
    select_instance(&mut app, long);
    app
}

#[test]
fn a_reverse_name_s_nsec_shares_its_ptr_s_address_tag() {
    // One reverse name, one owner: its PTR and its NSEC read alike, and
    // the NSEC's RDATA already spells the reverse name out.
    let name = "2.1.168.192.in-addr.arpa.";
    let ptr = raw_record(name, rtype::PTR, "PTR", "test.local.", 120);
    let nsec = raw_record(
        name,
        rtype::NSEC,
        "NSEC",
        "2.1.168.192.in-addr.arpa. PTR",
        120,
    );
    let cells = rdata_cells(&service_with(&[ptr, nsec]));
    assert_eq!(cell(&cells, "› test.local.").0, "192.168.1.2 › test.local.");
    assert_eq!(
        cell(&cells, "in-addr.arpa. PTR").0,
        "192.168.1.2 › 2.1.168.192.in-addr.arpa. PTR"
    );
}

#[test]
fn a_long_owner_tag_is_cut_and_keeps_rdata_in_view() {
    let cells = rdata_cells(&long_tagged_service());
    let row = cell(&cells, "b=2").0.clone();
    let (tag, rdata) = row.split_once(" › ").expect("tagged");
    assert_eq!(tag.chars().count(), 32, "{row}");
    assert!(
        tag.starts_with("LIVING ROOM SPEAKER") && tag.ends_with('…'),
        "{row}"
    );
    assert_eq!(rdata, "b=2");
}

#[test]
fn a_narrow_rdata_column_keeps_room_for_rdata_after_the_tag() {
    let app = long_tagged_service();
    // Narrow enough that RDATA sits near its 20-cell minimum.
    for width in [100, 110, 120] {
        let cells = rdata_cells_at(&app, width);
        let row = cells
            .iter()
            .find(|(t, _)| t.starts_with("LIVING"))
            .unwrap_or_else(|| panic!("tagged row at {width}: {cells:#?}"))
            .0
            .clone();
        let (tag, rdata) = row.split_once(" › ").expect("tagged");
        assert!(tag.ends_with('…'), "{width}: {row}");
        assert_eq!(rdata, "b=2", "{width}: {row}");
    }
}

/// A sound mark (`ﾞ`) draws in a cell `Span::width` leaves out (#702):
/// the separator still starts after the tag, not over its end.
#[test]
fn an_owner_tag_with_sound_marks_is_drawn_whole() {
    let srv_to = |target: &str, source: &str| {
        let rdata = format!("0 0 80 {target}");
        let mut srv = raw_record("Test._http._tcp.local.", rtype::SRV, "SRV", &rdata, 120);
        srv.source = source.parse().unwrap();
        srv
    };
    let marked = srv_to("ｶﾞｶﾞ-nas.local.", "192.168.1.3:5353");
    let mut a = raw_record("ｶﾞｶﾞ-nas.local.", rtype::A, "A", "192.168.1.3", 120);
    a.source = marked.source;
    // The header names the last target, so the marked one is tagged.
    let last = srv_to("other.local.", "192.168.1.4:5353");
    let cells = rdata_cells(&service_with(&[marked, a, last]));
    // Blanks aside: a cluster's extra cells read as spaces.
    let row = cell(&cells, " 192.168.1.3").0.replace(' ', "");
    assert_eq!(row, "ｶﾞｶﾞ-nas.local›192.168.1.3", "{cells:#?}");
}

#[test]
fn an_owner_in_another_letter_case_is_tagged() {
    let aaaa = raw_record("TEST.local.", rtype::AAAA, "AAAA", "fd00::1", 120);
    let cells = rdata_cells(&service_with(&[aaaa]));
    assert_eq!(cell(&cells, "fd00::1").0, "TEST.local › fd00::1");
}

#[test]
fn an_enumeration_row_in_another_case_is_tagged_with_its_spelling() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &enum_row("_http._tcp.local.", 4500, "192.168.1.3:5353", 0),
    );
    // Another responder spells the enumeration name in another case:
    // filed under the same name (RFC 6762 §16), drawn tagged.
    let mut shouted = enum_row("_ipp._tcp.local.", 4500, "192.168.1.4:5353", 0);
    shouted.name = "_SERVICES._dns-sd._udp.local.".to_string();
    shouted.owner_labels.clear();
    ingest(&mut app, &shouted);
    let pos = app
        .display_items()
        .iter()
        .position(|it| matches!(it, DisplayItem::Enum { .. }))
        .expect("enum row");
    app.view_state.selected_display = pos;
    app.clamp_selection();
    let cells = rdata_cells(&app);
    assert_eq!(cell(&cells, "_http._tcp.local.").0, "_http._tcp.local.");
    assert_eq!(
        cell(&cells, "_ipp._tcp.local.").0,
        "_SERVICES._dns-sd._udp.local › _ipp._tcp.local."
    );
}

#[test]
fn a_separator_is_drawn_only_with_rdata_after_it() {
    // From a tiny terminal, where RDATA gets a cell or three, up: a
    // tag's ` › ` never fills the cell alone. The tagged TXT (`b=2`) is
    // the only row with a separator.
    let app = long_tagged_service();
    for width in 8..=140 {
        // Tall enough for every row however far the findings wrap.
        let buf = render_to_buffer(&app, width, 200);
        let area = app.layout.answers_rect.get();
        for line in rect_text(&buf, area).lines() {
            let Some((_, after)) = line.rsplit_once('›') else {
                continue;
            };
            assert!(
                after.trim_start().starts_with('b'),
                "width {width}: {line:?}"
            );
        }
    }
}

#[test]
fn an_owner_ending_in_an_escaped_dot_keeps_it() {
    // An SRV target whose last label ends in a literal dot, `odd\.`
    // plus the root dot, seen before the service moves to `test.local`:
    // its address is tagged. Only the root dot goes, and the tag reads
    // unescaped, as every view shows names.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(
        &mut app,
        &raw_record(
            "Test._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 odd\\..",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record("odd\\..", rtype::A, "A", "192.168.1.9", 120),
    );
    let mut srv = srv_record(120);
    srv.source = "192.168.1.3:5353".parse().unwrap();
    ingest(&mut app, &srv);
    app.evict_expired();
    select_instance(&mut app, "Test");
    let cells = rdata_cells(&app);
    assert_eq!(cell(&cells, "192.168.1.9").0, "odd. › 192.168.1.9");
}
