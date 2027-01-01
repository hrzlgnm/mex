// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use simple_dns::{PacketFlag, Question};

#[test]
fn dns_sd_label_helpers() {
    assert!(is_proto_label(b"_tcp"));
    assert!(is_proto_label(b"_UDP"));
    assert!(!is_proto_label(b"_sctp"));
    assert!(!is_proto_label(b"tcp"));
    assert!(is_sub_label(b"_Sub"));
    assert!(!is_sub_label(b"sub"));
}

#[test]
fn local_suffix_helpers() {
    assert_eq!(strip_local_suffix("printer.local."), Some("printer"));
    assert_eq!(strip_local_suffix("Printer.LOCAL"), Some("Printer"));
    assert_eq!(strip_local_suffix("_http._tcp.local"), Some("_http._tcp"));
    assert_eq!(strip_local_suffix("local."), None);
    assert_eq!(strip_local_suffix(".local"), None);
    assert_eq!(strip_local_suffix("localhost"), None);
    assert_eq!(strip_local_suffix("example.com"), None);
    // Multi-byte text right before the suffix must not panic.
    assert_eq!(strip_local_suffix("ä.local"), Some("ä"));
    assert_eq!(strip_local_suffix("éélocal"), None);
    assert!(is_local_name("LOCAL."));
    assert!(is_local_name("host.local"));
    assert!(!is_local_name("host.example"));
    assert!(!is_local_name("notlocal"));
    assert!(is_local_name(".local"));
}

#[test]
fn nsec_bitmap_ignores_words_of_the_next_name() {
    // Instance names keep spaces; a word like "A" in the name is not a
    // bitmap type.
    assert_eq!(
        nsec_address_types("My A Printer._http._tcp.local. AAAA"),
        (vec![rtype::AAAA], false)
    );
    assert_eq!(
        nsec_address_types("host.local. A AAAA"),
        (vec![rtype::A, rtype::AAAA], false)
    );
    assert_eq!(
        nsec_address_types("Odd. A Name.local. TXT SRV"),
        (vec![], true)
    );
    assert_eq!(nsec_address_types("host.local."), (vec![], false));
    // Empty bitmap with a dotted name holding a mnemonic word.
    assert_eq!(
        nsec_address_types("Odd. A Name._http._tcp.local."),
        (vec![], false)
    );
}

#[test]
fn rtype_names_round_trip() {
    for &(code, name) in RTYPE_NAMES {
        assert_eq!(rtype_label(code), name);
        assert_eq!(rtype_from_str(name), Some(code));
    }
    assert_eq!(rtype_label(99), "TYPE99");
    // Only in-scope types are named: SOA and MX are numbers only.
    assert_eq!(rtype_label(rtype::SOA), "TYPE6");
    assert_eq!(rtype_label(15), "TYPE15");
    assert_eq!(rtype_label(rtype::HINFO), "HINFO");
    assert_eq!(rtype_from_str("SOA"), None);
    assert_eq!(rtype_from_str("TYPE6"), Some(6));
    for &(code, _) in RTYPE_NAMES {
        assert!(
            crate::anomalies::is_mdns_answer_type(code)
                || crate::anomalies::is_mdns_question_type(code),
            "type {code} is named but out of scope"
        );
    }
    assert_eq!(rtype_from_str("TYPE47"), Some(47));
    assert_eq!(rtype_from_str("TYPE99"), Some(99));
    assert_eq!(rtype_from_str("bogus"), None);
}

#[test]
fn rtype_constants_carry_their_iana_codes_and_mnemonics() {
    // Expected codes from the IANA DNS parameters registry (RFC 1035,
    // 3596, 2782, 4034, 6891), not from the constants themselves.
    for (constant, code, name) in [
        (rtype::A, 1, "A"),
        (rtype::NS, 2, "NS"),
        (rtype::CNAME, 5, "CNAME"),
        (rtype::PTR, 12, "PTR"),
        (rtype::HINFO, 13, "HINFO"),
        (rtype::TXT, 16, "TXT"),
        (rtype::AAAA, 28, "AAAA"),
        (rtype::SRV, 33, "SRV"),
        (rtype::NSEC, 47, "NSEC"),
        (rtype::ANY, 255, "ANY"),
    ] {
        assert_eq!(constant, code, "{name}");
        assert_eq!(rtype_name(constant), Some(name));
        assert_eq!(rtype_from_str(name), Some(constant));
    }
    // Named in code but never given a mnemonic: out of scope as rows.
    assert_eq!(rtype::SOA, 6);
    assert_eq!(rtype_name(rtype::SOA), None);
    assert_eq!(rtype::OPT, 41);
    assert_eq!(rtype_name(rtype::OPT), None);
}

#[test]
fn the_tc_bit_marks_a_query_not_a_response() {
    // A question-less Known-Answer packet continuing a truncated query
    // (RFC 6762 §7.2): TC set, no question, the extra answers.
    let mut q = Packet::new_query(0);
    q.set_flags(PacketFlag::TRUNCATION);
    q.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert!(ev.questions.is_empty());
    assert_eq!(ev.query_kas.len(), 1, "known answers are still kept");
    assert!(ev.is_truncated_query());

    // TC means nothing on a response.
    let mut r = Packet::new_reply(0);
    r.set_flags(PacketFlag::TRUNCATION);
    r.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &r.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert!(!ev.is_truncated_query());
}

#[test]
fn query_known_answers_are_not_filed_as_records() {
    let mut q = Packet::new_query(0);
    q.questions.push(simple_dns::Question::new(
        simple_dns::Name::new_unchecked("svc._http._tcp.local."),
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    q.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    // The known answer must not become a sighting; the question stays.
    assert!(ev.answers.is_empty());
    assert_eq!(ev.questions.len(), 1);
    assert_eq!(ev.questions[0].name, "svc._http._tcp.local.");
    assert!(!ev.questions[0].qu);
    // ... but the KA is retained for §7.3 duplicate suppression.
    assert_eq!(ev.query_kas.len(), 1);
    assert_eq!(ev.query_kas[0].rdata, "Inst.svc._http._tcp.local.");
    assert_eq!(ev.query_kas[0].iface, "enx");

    let mut r = Packet::new_reply(0);
    r.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &r.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert_eq!(ev.answers.len(), 1);
    assert_eq!(ev.answers[0].rdata, "Inst.svc._http._tcp.local.");
    assert_eq!(ev.answers[0].iface, "enx");
    assert!(ev.questions.is_empty());
    assert!(ev.query_kas.is_empty());
}

#[test]
fn probe_authority_records_are_kept_apart_not_filed() {
    // A probe (RFC 6762 §8.1): a QU/ANY question plus the proposed
    // record in the authority section.
    let mut q = Packet::new_query(0);
    q.questions.push(simple_dns::Question::new(
        simple_dns::Name::new_unchecked("Inst._http._tcp.local."),
        QTYPE::ANY,
        QCLASS::CLASS(CLASS::IN),
        true,
    ));
    q.name_servers.push(known_answer(
        "_http._tcp.local.",
        "Inst._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert!(ev.answers.is_empty(), "never filed as records");
    assert!(ev.query_kas.is_empty());
    assert_eq!(ev.query_authority.len(), 1);
    assert_eq!(ev.query_authority[0].rdata, "Inst._http._tcp.local.");
    assert_eq!(ev.questions.len(), 1);
    // A response's authority section stays an answer section.
    let mut r = Packet::new_reply(0);
    r.name_servers.push(known_answer(
        "_http._tcp.local.",
        "Inst._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &r.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert!(ev.query_authority.is_empty());
    assert_eq!(ev.answers.len(), 1);
}

#[test]
fn query_qu_bit_is_parsed() {
    let mut q = Packet::new_query(0);
    q.questions.push(simple_dns::Question::new(
        simple_dns::Name::new_unchecked("svc._http._tcp.local."),
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        true,
    ));
    let ev = parse_packet(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert_eq!(ev.questions.len(), 1);
    assert!(ev.questions[0].qu);
}

#[test]
fn response_flush_bit_survives_parse() {
    // simple-dns exposes the top CLASS bit natively as
    // `cache_flush` (RFC 6762 §10.2).
    assert!(flush_response(true).answers[0].flush_bit);
    assert!(!flush_response(false).answers[0].flush_bit);
}

#[test]
fn packet_index_survives_parse_without_name() {
    // flush_response parses with ("", 7): no name, index kept.
    let ev = flush_response(false);
    assert_eq!(ev.answers.len(), 1);
    assert!(ev.answers[0].iface.is_empty());
    assert_eq!(ev.answers[0].ifindex, 7);
}

#[test]
fn query_ka_flush_bit_survives_parse() {
    let mut q = Packet::new_query(0);
    q.questions.push(simple_dns::Question::new(
        simple_dns::Name::new_unchecked("test.local."),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    q.answers.push(
        ResourceRecord::new(
            simple_dns::Name::new_unchecked("test.local."),
            CLASS::IN,
            120,
            RData::A(simple_dns::rdata::A {
                address: u32::from(Ipv4Addr::new(192, 168, 1, 10)),
            }),
        )
        .with_cache_flush(true),
    );
    let ev = parse_packet(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "",
        7,
    )
    .unwrap();
    assert!(ev.answers.is_empty());
    assert_eq!(ev.query_kas.len(), 1);
    assert!(ev.query_kas[0].flush_bit);
}

#[test]
fn record_wire_is_expanded_with_class_bits() {
    // Pins the hex-pane encoding: owner name written out in full (no
    // compression pointers), type, class with the §10.2 flush bit,
    // TTL, rdlen, rdata.
    let rec = ResourceRecord::new(
        simple_dns::Name::new_unchecked("test.local."),
        CLASS::IN,
        120,
        RData::A(simple_dns::rdata::A {
            address: u32::from(Ipv4Addr::new(192, 168, 1, 10)),
        }),
    )
    .with_cache_flush(true);
    let mut want = vec![4];
    want.extend_from_slice(b"test");
    want.push(5);
    want.extend_from_slice(b"local");
    want.push(0);
    want.extend([0x00, 0x01]); // A
    want.extend([0x80, 0x01]); // IN + flush bit
    want.extend(120u32.to_be_bytes());
    want.extend([0x00, 0x04]); // rdlen
    want.extend([192, 168, 1, 10]);
    assert_eq!(received(&rec).wire, want);

    // Self-referential names are the case compression would fire on:
    // NSEC next_name == owner must still come back expanded. Under
    // the compressed builder the second occurrence would be a
    // pointer, so this fails if the builder choice regresses.
    let nsec = ResourceRecord::new(
        simple_dns::Name::new_unchecked("host.local."),
        CLASS::IN,
        120,
        RData::NSEC(simple_dns::rdata::NSEC::from_types(
            simple_dns::Name::new_unchecked("host.local."),
            &[TYPE::A],
        )),
    );
    let mut want = vec![4];
    want.extend_from_slice(b"host");
    want.push(5);
    want.extend_from_slice(b"local");
    want.push(0);
    want.extend([0x00, 0x2F]); // NSEC
    want.extend([0x00, 0x01]); // IN, no flush
    want.extend(120u32.to_be_bytes());
    want.extend([0x00, 0x0F]); // rdlen
    want.extend([4]);
    want.extend_from_slice(b"host");
    want.push(5);
    want.extend_from_slice(b"local");
    want.push(0);
    want.extend([0x00, 0x01, 0x40]); // window 0, len 1, A bit
    assert_eq!(received(&nsec).wire, want);
}

#[test]
fn out_of_scope_records_keep_only_rdlength() {
    use simple_dns::rdata::{HINFO, MX, SOA};
    use simple_dns::CharacterString;
    let host = || simple_dns::Name::new_unchecked("host.local.");
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        host(),
        CLASS::IN,
        4500,
        RData::SOA(SOA {
            mname: host(),
            rname: simple_dns::Name::new_unchecked("admin.host.local."),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }),
    ));
    msg.answers.push(ResourceRecord::new(
        host(),
        CLASS::IN,
        120,
        RData::MX(MX {
            preference: 10,
            exchange: host(),
        }),
    ));
    msg.additional_records.push(ResourceRecord::new(
        host(),
        CLASS::IN,
        120,
        RData::HINFO(HINFO {
            cpu: CharacterString::new(b"X86_64").unwrap(),
            os: CharacterString::new(b"LINUX").unwrap(),
        }),
    ));
    // Compressed on the wire: the SOA's names shrink to pointers, so
    // its RDLENGTH differs from a re-encoded (expanded) record.
    let raw = msg.build_bytes_vec_compressed().unwrap();
    let ev = parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3).unwrap();
    assert_eq!(ev.answers.len(), 3);
    let soa = &ev.answers[0];
    assert_eq!(soa.rtype_str, "TYPE6");
    // A pointer, `admin` and a pointer, and five 32-bit fields.
    assert_eq!(soa.rdata, "rdlength=30", "the on-wire length");
    assert!(soa.wire.is_empty(), "no rdata bytes kept");
    let mx = &ev.answers[1];
    assert_eq!(mx.rtype_str, "TYPE15");
    assert_eq!(mx.rdata, "rdlength=4");
    assert!(mx.wire.is_empty());
    // HINFO is in scope: decoded, named, with its wire bytes.
    let hinfo = &ev.answers[2];
    assert_eq!(hinfo.rtype_str, "HINFO");
    assert_eq!(hinfo.section, RecordSection::Additional);
    assert!(hinfo.rdata.contains("X86_64") && hinfo.rdata.contains("LINUX"));
    assert!(!hinfo.wire.is_empty());
}

#[test]
fn malformed_out_of_scope_rdata_never_drops_the_packet() {
    // Response: A host.local, SOA host.local with 3 bytes of garbage
    // rdata, and an EDNS0 OPT pseudo-record in Additional.
    let name: &[u8] = b"\x04host\x05local\x00";
    let mut raw = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 1];
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 1]);
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 6, 0, 1, 0, 0, 0, 120, 0, 3, 0xff, 0xff, 0xff]);
    raw.extend_from_slice(&[0, 0, 41, 0x05, 0xa0, 0, 0, 0, 0, 0, 0]);
    assert!(
        Packet::parse(&raw).is_err(),
        "the SOA is malformed: decoding it fails the packet"
    );
    let ev = parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3)
        .expect("packet survives its malformed out-of-scope record");
    let rows: Vec<(u16, &str)> = ev
        .answers
        .iter()
        .map(|r| (r.rtype, r.rdata.as_str()))
        .collect();
    assert_eq!(
        rows,
        vec![(1, "10.0.0.1"), (6, "rdlength=3")],
        "OPT is no row"
    );
    assert_eq!(ev.answers[1].rtype_str, "TYPE6");
    assert_eq!(ev.raw_bytes, raw, "the stored packet stays as received");
}

#[test]
fn opaque_records_carry_a_content_digest_only() {
    // Two out-of-scope TYPE6 records of one length: same bytes, same
    // digest; one byte changed, another digest. Only `rdlength` shows.
    let name: &[u8] = b"\x04host\x05local\x00";
    let digest_of = |rdata: [u8; 3]| {
        let mut raw = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        raw.extend_from_slice(name);
        raw.extend_from_slice(&[0, 6, 0, 1, 0, 0, 0, 120, 0, 3]);
        raw.extend_from_slice(&rdata);
        let ev =
            parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3).unwrap();
        assert_eq!(ev.answers[0].rdata, "rdlength=3");
        ev.answers[0]
            .rdata_digest
            .expect("an opaque record has a digest")
    };
    assert_eq!(digest_of([1, 2, 3]), digest_of([1, 2, 3]));
    assert_ne!(digest_of([1, 2, 3]), digest_of([1, 2, 4]));
    // In-scope records name their content already.
    let mut r = Packet::new_reply(0);
    r.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &r.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "enx",
        2,
    )
    .unwrap();
    assert_eq!(ev.answers[0].rdata_digest, None);
}

#[test]
fn opt_before_other_additionals_keeps_records_aligned() {
    // Response: A host.local in Answer; Additional holds OPT first,
    // then AAAA host.local, then an MX. The parser lifts the OPT out
    // of Additional; walked types and lengths must still line up.
    let name: &[u8] = b"\x04host\x05local\x00";
    let mut raw = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 3];
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 1]);
    raw.extend_from_slice(&[0, 0, 41, 0x05, 0xa0, 0, 0, 0, 0, 0, 0]);
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 28, 0, 1, 0, 0, 0, 120, 0, 16]);
    raw.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 15, 0, 1, 0, 0, 0, 120, 0, 4, 0, 10, 0xc0, 12]);
    let ev = parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3)
        .expect("packet parses");
    let rows: Vec<(u16, &str, RecordSection)> = ev
        .answers
        .iter()
        .map(|r| (r.rtype, r.rdata.as_str(), r.section))
        .collect();
    assert_eq!(
        rows,
        vec![
            (1, "10.0.0.1", RecordSection::Answer),
            (28, "fd00::1", RecordSection::Additional),
            (15, "rdlength=4", RecordSection::Additional),
        ]
    );
}

#[test]
fn a_record_past_the_end_drops_the_packet() {
    // A valid MX followed by a record whose RDLENGTH runs past the
    // end: dropped as a whole, the MX with it.
    let name: &[u8] = b"\x04host\x05local\x00";
    let mut raw = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0];
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 15, 0, 1, 0, 0, 0, 120, 0, 4, 0, 10, 0xc0, 12]);
    raw.extend_from_slice(name);
    raw.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 9, 10, 0]);
    assert!(parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3).is_none());
}

#[test]
fn question_fields_survive_malformed_out_of_scope_known_answer() {
    // Query: one PTR question, one known answer that is a malformed
    // SOA. Highlighting the question must not decode (and fail on)
    // the out-of-scope known answer.
    let mut raw = vec![0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    raw.extend_from_slice(b"\x05_http\x04_tcp\x05local\x00");
    raw.extend_from_slice(&[0, 12, 0, 1]);
    raw.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 120, 0, 3, 0xff, 0xff, 0xff]);
    assert!(
        Packet::parse(&raw).is_err(),
        "the SOA known answer is malformed"
    );
    let fields = question_fields(&raw, "_http._tcp.local", "PTR").expect("question fields");
    assert!(fields.iter().any(|f| f.label == "QTYPE"), "{fields:?}");
}

#[test]
fn response_nsec_shows_resolved_name_and_iface() {
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        simple_dns::Name::new_unchecked("host.local."),
        CLASS::IN,
        120,
        RData::NSEC(simple_dns::rdata::NSEC::from_types(
            simple_dns::Name::new_unchecked("host.local."),
            &[TYPE::A],
        )),
    ));
    let raw = msg.build_bytes_vec().unwrap();
    let addr: SocketAddr = "192.168.178.5:5353".parse().unwrap();
    let ev = parse_packet(&raw, addr, std::net::IpAddr::V4(MDNS_V4), "br0", 3).unwrap();
    assert_eq!(ev.answers.len(), 1);
    assert_eq!(ev.answers[0].rdata, "host.local. A");
    assert_eq!(ev.answers[0].iface, "br0");
    assert!(ev.questions.is_empty());
}

#[test]
fn nsec_wire_round_trip_preserves_types() {
    // Compression pointers in other records must not corrupt the
    // NSEC type bitmaps: the codec parses them natively.
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        simple_dns::Name::new_unchecked("host.local."),
        CLASS::IN,
        120,
        RData::NSEC(simple_dns::rdata::NSEC::from_types(
            simple_dns::Name::new_unchecked("host.local."),
            &[TYPE::A, TYPE::TXT],
        )),
    ));
    let raw = msg.build_bytes_vec().unwrap();
    let ev = parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3).unwrap();
    assert_eq!(ev.answers[0].rdata, "host.local. A TXT");
}

#[test]
fn non_utf8_owner_and_question_names_are_flagged() {
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        name_with_invalid_label(),
        CLASS::IN,
        120,
        RData::A(simple_dns::rdata::A {
            address: u32::from(Ipv4Addr::new(192, 168, 1, 10)),
        }),
    ));
    let ev = parse_packet(
        &msg.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap();
    assert!(ev.answers[0].invalid_utf8);
    assert!(ev.answers[0].name.contains('�'));

    let mut q = Packet::new_query(0);
    q.questions.push(simple_dns::Question::new(
        name_with_invalid_label(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let ev = parse_packet(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap();
    assert!(ev.questions[0].invalid_utf8);
}

#[test]
fn non_utf8_rdata_names_are_flagged_and_valid_utf8_is_clean() {
    let target = name_with_invalid_label();
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        simple_dns::Name::new_unchecked("svc._http._tcp.local."),
        CLASS::IN,
        120,
        RData::PTR(target.into()),
    ));
    let ev = parse_packet(
        &msg.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap();
    assert!(ev.answers[0].invalid_utf8);

    // Precomposed UTF-8 (RFC 6762 §16) is the compliant case: no flag.
    let mut ok = Packet::new_reply(0);
    ok.answers.push(known_answer(
        "Küche._http._tcp.local.",
        "Küche._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &ok.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap();
    assert!(!ev.answers[0].invalid_utf8);
    assert_eq!(ev.answers[0].name, "Küche._http._tcp.local.");
}

#[test]
fn response_questions_are_ignored_per_rfc6762_s6() {
    // RFC 6762 §6: responses MUST NOT contain questions; received
    // ones are silently ignored, never filed as observed queries.
    let mut msg = Packet::new_reply(0);
    msg.questions.push(simple_dns::Question::new(
        simple_dns::Name::new_unchecked("svc._http._tcp.local."),
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    msg.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet(
        &msg.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap();
    assert!(ev.questions.is_empty());
    assert_eq!(ev.answers.len(), 1);
    assert_eq!(ev.query_kas.len(), 0);
}

#[test]
fn packet_context_tags_section_and_destination() {
    use std::net::{IpAddr, Ipv4Addr};
    let mut msg = Packet::new_reply(0);
    msg.answers.push(known_answer("a.local.", "x.local.", 120));
    msg.name_servers
        .push(known_answer("b.local.", "x.local.", 120));
    msg.additional_records
        .push(known_answer("c.local.", "x.local.", 120));
    let raw = msg.build_bytes_vec().unwrap();
    let mcast = IpAddr::V4(MDNS_V4);
    let ev = parse_packet(&raw, test_source(), mcast, "br0", 3).unwrap();
    assert_eq!(
        ev.answers.iter().map(|r| r.section).collect::<Vec<_>>(),
        vec![
            RecordSection::Answer,
            RecordSection::Authority,
            RecordSection::Additional,
        ]
    );
    assert!(ev.answers.iter().all(|r| r.dst_is_multicast));
    let unicast: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let ev = parse_packet(&raw, test_source(), unicast, "br0", 3).unwrap();
    assert!(ev.answers.iter().all(|r| !r.dst_is_multicast));
}

#[test]
fn response_code_is_kept_for_responses_not_queries() {
    let reply = Packet::new_reply(0);
    let mut raw = reply.build_bytes_vec().unwrap();
    raw[3] = (raw[3] & 0xf0) | 3;
    let response =
        parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3).unwrap();
    assert_eq!(response.rcode, Some(3));

    let query = encode_query(
        &QueryRequest {
            name: "host.local.".to_string(),
            record_type: TYPE::A,
            known_answers: Vec::new(),
            qu: false,
            ifaces: Vec::new(),
        },
        "br0",
    )
    .unwrap();
    let query = parse_packet(
        &query,
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap();
    assert_eq!(query.rcode, None);
}

fn known_answer<'a>(owner: &'a str, target: &'a str, ttl: u32) -> ResourceRecord<'a> {
    ResourceRecord::new(
        simple_dns::Name::new_unchecked(owner),
        CLASS::IN,
        ttl,
        RData::PTR(simple_dns::Name::new_unchecked(target).into()),
    )
}

fn flush_response(flush: bool) -> Event {
    let mut msg = Packet::new_reply(0);
    msg.answers.push(
        ResourceRecord::new(
            simple_dns::Name::new_unchecked("test.local."),
            CLASS::IN,
            120,
            RData::A(simple_dns::rdata::A {
                address: u32::from(Ipv4Addr::new(192, 168, 1, 10)),
            }),
        )
        .with_cache_flush(flush),
    );
    parse_packet(
        &msg.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "",
        7,
    )
    .unwrap()
}

fn name_with_invalid_label() -> simple_dns::Name<'static> {
    // Wire bytes live outside the packet buffer: leak one label so
    // the name can be built without borrowing a test local.
    let raw: &'static [u8] = Box::leak(vec![0xff].into_boxed_slice());
    let labels: &'static [simple_dns::Label<'static>] = Box::leak(
        vec![
            simple_dns::Label::new_unchecked(raw),
            simple_dns::Label::new_unchecked(&b"local"[..]),
        ]
        .into_boxed_slice(),
    );
    simple_dns::Name::new_with_labels(labels)
}

/// Wire bytes of one `a.local` record of `rtype` whose RDATA is the name
/// `b.local`, with `rdlength` written as given.
fn name_record_wire(rtype: u16, rdlength: u16) -> Vec<u8> {
    let name = |first: u8| [&[1, first][..], &[5][..], b"local", &[0][..]].concat();
    let mut wire = name(b'a');
    wire.extend_from_slice(&rtype.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes()); // IN
    wire.extend_from_slice(&120u32.to_be_bytes());
    wire.extend_from_slice(&rdlength.to_be_bytes());
    wire.extend(name(b'b'));
    wire
}

#[test]
fn ns_and_cname_targets_get_their_own_field() {
    // 9-byte owner, 10 bytes of type/class/TTL/length, 9-byte target.
    for (rtype, label) in [(2, "Name server"), (5, "Canonical name")] {
        let fields = record_fields(&name_record_wire(rtype, 9), rtype);
        let target = fields.last().expect("fields");
        assert_eq!(
            (target.label.as_str(), target.start, target.end),
            (label, 19, 28),
            "rtype {rtype}"
        );
    }
}

#[test]
fn inconsistent_record_wire_is_one_whole_field() {
    let whole = |wire: &[u8]| {
        let fields = record_fields(wire, rtype::CNAME);
        assert_eq!(fields.len(), 1, "got {fields:?}");
        assert_eq!(
            (fields[0].label.as_str(), fields[0].start, fields[0].end),
            ("Record", 0, wire.len())
        );
    };
    // RDATA length disagrees with the bytes present.
    whole(&name_record_wire(rtype::CNAME, 8));
    // Header cut off after the owner name and type.
    whole(&name_record_wire(rtype::CNAME, 9)[..11]);
    // Owner name never terminates.
    whole(&[3, b'a', b'b']);
    assert!(
        record_fields(&[], rtype::CNAME).is_empty(),
        "nothing to show"
    );
}

fn parse_response(msg: &Packet<'_>) -> Event {
    parse_packet(
        &msg.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "br0",
        3,
    )
    .unwrap()
}

#[test]
fn cname_and_ns_targets_render_and_flag_invalid_utf8() {
    let owner = || simple_dns::Name::new_unchecked("alias.local.");
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        owner(),
        CLASS::IN,
        120,
        RData::CNAME(simple_dns::Name::new_unchecked("host.local.").into()),
    ));
    msg.answers.push(ResourceRecord::new(
        owner(),
        CLASS::IN,
        120,
        RData::NS(simple_dns::Name::new_unchecked("ns.local.").into()),
    ));
    let ev = parse_response(&msg);
    let rows: Vec<_> = ev
        .answers
        .iter()
        .map(|r| (r.rtype_str.as_str(), r.rdata.as_str(), r.invalid_utf8))
        .collect();
    assert_eq!(
        rows,
        [("CNAME", "host.local.", false), ("NS", "ns.local.", false)]
    );

    let mut bad = Packet::new_reply(0);
    bad.answers.push(ResourceRecord::new(
        owner(),
        CLASS::IN,
        120,
        RData::CNAME(name_with_invalid_label().into()),
    ));
    bad.answers.push(ResourceRecord::new(
        owner(),
        CLASS::IN,
        120,
        RData::NS(name_with_invalid_label().into()),
    ));
    let ev = parse_response(&bad);
    assert!(ev.answers.iter().all(|r| r.invalid_utf8));
    assert_eq!(ev.answers[0].rdata, "\u{fffd}.local.");
}

/// A packet with `flags`, holding an OPT pseudo-record and then a PTR
/// record (`svc.local.` → `inst.local.`), both in the answer section.
fn opt_then_ptr_in_answers(flags: u16) -> Vec<u8> {
    let mut wire = Vec::new();
    for field in [0u16, flags, 0, 2, 0, 0] {
        wire.extend_from_slice(&field.to_be_bytes());
    }
    // OPT: root owner, type 41, UDP size 1232, TTL 0, no options.
    wire.push(0);
    wire.extend_from_slice(&rtype::OPT.to_be_bytes());
    wire.extend_from_slice(&1232u16.to_be_bytes());
    wire.extend_from_slice(&0u32.to_be_bytes());
    wire.extend_from_slice(&0u16.to_be_bytes());
    // PTR svc.local. -> inst.local.
    wire.extend_from_slice(b"\x03svc\x05local\x00");
    wire.extend_from_slice(&rtype::PTR.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    wire.extend_from_slice(&120u32.to_be_bytes());
    let target = b"\x04inst\x05local\x00";
    wire.extend_from_slice(&(target.len() as u16).to_be_bytes());
    wire.extend_from_slice(target);
    wire
}

#[test]
fn opt_in_the_answer_section_is_never_a_row() {
    // Only the first Additional OPT moves into the header; one in the
    // answer section stays a record and must be skipped, in responses
    // and in a query's known answers alike.
    let parse = |flags| {
        parse_packet(
            &opt_then_ptr_in_answers(flags),
            test_source(),
            std::net::IpAddr::V4(MDNS_V4),
            "",
            0,
        )
        .unwrap()
    };
    let response = parse(0x8400);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].rdata, "inst.local.");
    let query = parse(0);
    assert_eq!(query.query_kas.len(), 1);
    assert_eq!(query.query_kas[0].rdata, "inst.local.");
}

#[test]
fn aaaa_rdata_gets_an_ipv6_address_field() {
    let rec = ResourceRecord::new(
        simple_dns::Name::new_unchecked("host.local."),
        CLASS::IN,
        120,
        RData::AAAA(simple_dns::rdata::AAAA {
            address: u128::from(Ipv6Addr::LOCALHOST),
        }),
    );
    let wire = received(&rec).wire;
    let field = record_fields(&wire, rtype::AAAA).pop().unwrap();
    assert_eq!(field.label, "IPv6 address");
    assert_eq!(field.end - field.start, 16);
    assert_eq!(field.end, wire.len());
}

#[test]
fn question_fields_refuse_a_response() {
    let mut msg = Packet::new_reply(0);
    msg.questions.push(Question::new(
        simple_dns::Name::new_unchecked("_http._tcp.local."),
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let wire = msg.build_bytes_vec().unwrap();
    assert!(question_fields(&wire, "_http._tcp.local", "PTR").is_none());
}

#[test]
fn question_fields_find_a_later_question() {
    let mut q = Packet::new_query(0);
    for name in ["a.local.", "bb.local."] {
        q.questions.push(Question::new(
            simple_dns::Name::new_unchecked(name),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
    }
    let wire = q.build_bytes_vec().unwrap();
    // 12-byte header, then "a.local." (9 bytes) and its type and class.
    let fields = question_fields(&wire, "bb.local", "A").unwrap();
    let spans: Vec<_> = fields.iter().map(|f| (f.start, f.end)).collect();
    assert_eq!(spans, [(25, 35), (35, 37), (37, 39)]);
}

#[test]
fn bad_name_encodings_end_the_walk() {
    // Label types 0x40 and 0x80 are reserved (RFC 1035 §4.1.4).
    assert_eq!(wire_name_end(&[0x40], 0), None);
    assert_eq!(wire_name_end(&[0x80], 0), None);
    // Standalone records never carry compression pointers.
    assert_eq!(wire_name_end(&[0xc0, 0x00], 0), None);
}

#[test]
fn txt_strings_overrunning_the_rdata_get_no_fields() {
    let rec = ResourceRecord::new(
        simple_dns::Name::new_unchecked("i.local."),
        CLASS::IN,
        120,
        RData::TXT(
            simple_dns::rdata::TXT::new()
                .with_string("a=1")
                .unwrap()
                .with_string("b")
                .unwrap(),
        ),
    );
    let wire = received(&rec).wire;
    let labels = |w: &[u8]| -> Vec<String> {
        record_fields(w, rtype::TXT)
            .into_iter()
            .map(|f| f.label)
            .filter(|l| l.starts_with("TXT string"))
            .collect()
    };
    assert_eq!(labels(&wire), ["TXT string 1", "TXT string 2"]);
    // The second string claims more bytes than the RDATA holds.
    let mut overrun = wire.clone();
    let last_len_at = wire.len() - 2;
    overrun[last_len_at] = 9;
    assert!(labels(&overrun).is_empty());
    // A range past the bytes present yields nothing, not a panic.
    assert!(txt_string_fields(&[], 0, 1).is_empty());
}

#[test]
fn rdata_label_edge_forms() {
    let label = |rtype, rdata: &[u8]| {
        let raw = response(1, &record(rtype, 1, rdata.len() as u16, rdata));
        parse(&raw).unwrap().answers[0].rdata.clone()
    };
    // A TXT key without `=` is a boolean attribute, and a string
    // without a key is ignored (RFC 6763 §6.4).
    let txt = b"\x04flag\x00\x02=x\x03k=v\x05a=b=c\x02e=";
    assert_eq!(label(rtype::TXT, txt), "flag; k=v; a=b=c; e=");
    // NSEC without a bitmap shows just the next name.
    assert_eq!(label(rtype::NSEC, &[0xc0, 12]), "host.local.");
    // Types of a later window are offset by 256 each.
    assert_eq!(
        label(rtype::NSEC, &[0xc0, 12, 0, 1, 0x40, 1, 1, 0x40]),
        "host.local. A TYPE257"
    );
}

#[test]
fn record_sections_have_stable_labels() {
    use RecordSection::*;
    let labels = [Answer, Authority, Additional, KnownAnswer, Question].map(RecordSection::as_str);
    assert_eq!(
        labels,
        [
            "answer",
            "authority",
            "additional",
            "known-answer",
            "question"
        ]
    );
}

#[test]
fn unrooted_drops_only_an_unescaped_root_dot() {
    assert_eq!(unrooted("other.local."), "other.local");
    assert_eq!(unrooted("other.local"), "other.local");
    // `odd\.` ends in a literal dot: only the root dot after it goes.
    assert_eq!(unrooted("odd\\.."), "odd\\.");
    assert_eq!(unrooted("odd\\."), "odd\\.");
    // An escaped backslash before the root dot: the dot is the root.
    assert_eq!(unrooted("a\\\\."), "a\\\\");
    assert_eq!(unrooted(""), "");
}

#[test]
fn presentation_name_helpers_round_trip() {
    assert_eq!(escape_label("a.b\\c"), "a\\.b\\\\c");
    assert_eq!(escape_label("Küche"), "Küche");
    assert_eq!(
        presentation_labels("a\\.b\\\\c._x._tcp.local."),
        ["a.b\\c", "_x", "_tcp", "local"]
    );
    assert_eq!(presentation_labels("a.b"), ["a", "b"]);
    // An escaped trailing dot belongs to the label; an escaped
    // backslash before the root dot does not hide the root.
    assert_eq!(presentation_labels("a\\."), ["a."]);
    assert_eq!(unescape_name("a\\."), "a.");
    assert_eq!(unescape_name("a\\\\."), "a\\.");
    assert_eq!(unescape_name("a\\.b._x._tcp.local."), "a.b._x._tcp.local.");
    assert_eq!(unescape_name("plain.local"), "plain.local");
    assert!(escapes_next("a\\"));
    assert!(!escapes_next("a\\\\"));
    assert!(!escapes_next("a"));
    assert_eq!(instance_name("a.b", "_x._tcp.local"), "a\\.b._x._tcp.local");
    // Only rdata that holds a name is unescaped for views.
    assert_eq!(
        display_rdata(rtype::PTR, "a\\.b._x._tcp.local."),
        "a.b._x._tcp.local."
    );
    assert_eq!(
        display_rdata(rtype::SRV, "0 0 80 h\\.x.local."),
        "0 0 80 h.x.local."
    );
    assert_eq!(display_rdata(rtype::TXT, "k=a\\.b"), "k=a\\.b");
}

#[test]
fn dotted_instance_label_parses_to_presentation_form() {
    let owner = || {
        simple_dns::Name::new_with_labels(&[
            simple_dns::Label::new_unchecked(b"a.b"),
            simple_dns::Label::new_unchecked(b"_x"),
            simple_dns::Label::new_unchecked(b"_tcp"),
            simple_dns::Label::new_unchecked(b"local"),
        ])
    };
    let mut msg = Packet::new_reply(0);
    msg.answers.push(ResourceRecord::new(
        simple_dns::Name::new_unchecked("_x._tcp.local."),
        CLASS::IN,
        120,
        RData::PTR(owner().into()),
    ));
    msg.answers.push(ResourceRecord::new(
        owner(),
        CLASS::IN,
        120,
        RData::TXT(simple_dns::rdata::TXT::new()),
    ));
    let ev = parse_response(&msg);
    assert_eq!(ev.answers[0].rdata, "a\\.b._x._tcp.local.");
    assert_eq!(ev.answers[1].name, "a\\.b._x._tcp.local.");
    assert_eq!(ev.answers[1].owner_labels[0], b"a.b");
}

#[test]
fn a_query_s_aa_bit_is_exposed_on_the_event() {
    // RFC 6762 §18.4: AA must be zero in queries (#423).
    let parse = |pkt: &Packet| {
        parse_packet(
            &pkt.build_bytes_vec().unwrap(),
            test_source(),
            std::net::IpAddr::V4(MDNS_V4),
            "enx",
            2,
        )
        .unwrap()
    };
    let question = simple_dns::Question::new(
        simple_dns::Name::new_unchecked("svc._http._tcp.local."),
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        false,
    );
    let mut q = Packet::new_query(0);
    q.questions.push(question.clone());
    assert!(!parse(&q).is_authoritative_query());
    q.set_flags(simple_dns::PacketFlag::AUTHORITATIVE_ANSWER);
    let ev = parse(&q);
    assert!(ev.is_authoritative_query());
    assert_eq!(ev.questions.len(), 1);

    // A response sets AA as it must: never an authoritative query.
    let mut r = Packet::new_reply(0);
    r.set_flags(simple_dns::PacketFlag::AUTHORITATIVE_ANSWER);
    r.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    assert!(!parse(&r).is_authoritative_query());
}

/// The captured query of #424 (`fritz-box._igd2._tcp.local` SRV, the
/// known SRV in Additional), with an OPT on each side of it and a
/// malformed out-of-scope record after: header `flags`.
fn query_with_additionals(flags: u16) -> Vec<u8> {
    let mut raw = Vec::new();
    for field in [0u16, flags, 1, 0, 0, 4] {
        raw.extend_from_slice(&field.to_be_bytes());
    }
    raw.extend_from_slice(b"\x09fritz-box\x05_igd2\x04_tcp\x05local\x00");
    raw.extend_from_slice(&[0, 33, 0, 1]);
    let opt = [0, 0, 41, 0x05, 0xa0, 0, 0, 0, 0, 0, 0];
    raw.extend_from_slice(&opt);
    // SRV 0 0 49000 fritz-box.fritz.box, owner compressed to the question.
    let target = b"\x09fritz-box\x05fritz\x03box\x00";
    raw.extend_from_slice(&[0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 120]);
    raw.extend_from_slice(&(6 + target.len() as u16).to_be_bytes());
    raw.extend_from_slice(&[0, 0, 0, 0, 0xbf, 0x68]);
    raw.extend_from_slice(target);
    raw.extend_from_slice(&opt);
    // TYPE6 with 3 bytes of garbage: out of scope, never decoded.
    raw.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 120, 0, 3, 0xff, 0xff, 0xff]);
    raw
}

#[test]
fn a_query_s_additional_records_are_kept_apart_not_filed() {
    let parse = |flags| {
        parse_packet(
            &query_with_additionals(flags),
            test_source(),
            std::net::IpAddr::V4(MDNS_V4),
            "enx",
            2,
        )
        .expect("packet parses")
    };
    let rows = |records: &[RawRecord]| -> Vec<(u16, String, RecordSection)> {
        records
            .iter()
            .map(|r| (r.rtype, r.rdata.clone(), r.section))
            .collect()
    };
    let srv = "0 0 49000 fritz-box.fritz.box.";
    let query = parse(0);
    assert!(query.answers.is_empty(), "never filed as records");
    assert!(query.query_kas.is_empty(), "never known answers");
    assert_eq!(query.questions.len(), 1);
    assert_eq!(
        rows(&query.query_additional),
        vec![
            (rtype::SRV, srv.to_string(), RecordSection::Additional),
            (
                rtype::SOA,
                "rdlength=3".to_string(),
                RecordSection::Additional
            ),
        ],
        "both OPTs dropped, the out-of-scope record opaque"
    );
    assert_eq!(
        query.query_additional[0].name,
        "fritz-box._igd2._tcp.local."
    );
    assert_eq!(query.query_additional[0].iface, "enx");
    // A response's additional section stays an answer section.
    let response = parse(0x8400);
    assert!(response.query_additional.is_empty());
    assert_eq!(
        rows(&response.answers),
        vec![
            (rtype::SRV, srv.to_string(), RecordSection::Additional),
            (
                rtype::SOA,
                "rdlength=3".to_string(),
                RecordSection::Additional
            ),
        ]
    );
}

#[test]
fn a_message_s_opcode_is_exposed_on_the_event() {
    // RFC 6762 §18.3 (#427): a non-zero OPCODE marks the message ignored,
    // query and response alike; OPCODE 0 never does.
    let parse = |flags: u16| {
        let mut raw = Vec::new();
        for field in [0u16, flags, 1, 0, 0, 0] {
            raw.extend_from_slice(&field.to_be_bytes());
        }
        raw.extend_from_slice(b"\x03svc\x05local\x00");
        raw.extend_from_slice(&[0, 12, 0, 1]);
        parse_packet(&raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "enx", 2)
            .expect("packet parses")
    };
    for (flags, opcode) in [(0x0000, 0), (0x2800, 5), (0x2000, 4), (0x7800, 15)] {
        for qr in [0, 0x8000] {
            let ev = parse(flags | qr);
            assert_eq!(ev.opcode(), opcode, "flags {:#06x}", flags | qr);
            assert_eq!(ev.is_ignored(), opcode != 0);
        }
    }
    // AA and RD next to it don't leak into the OPCODE.
    assert_eq!(parse(0x8500).opcode(), 0);
}

/// A response holding an A record and an OPT in Additional whose TTL
/// carries `extended` as its extended-RCODE byte; header RCODE 0.
fn response_with_extended_rcode(extended: u8) -> Vec<u8> {
    let mut wire = Vec::new();
    for field in [0u16, 0x8400, 0, 1, 0, 1] {
        wire.extend_from_slice(&field.to_be_bytes());
    }
    wire.extend_from_slice(b"\x04host\x05local\x00");
    wire.extend_from_slice(&rtype::A.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    wire.extend_from_slice(&120u32.to_be_bytes());
    wire.extend_from_slice(&4u16.to_be_bytes());
    wire.extend_from_slice(&[192, 168, 1, 10]);
    // OPT: root owner, type 41, UDP size 1232, TTL = extended RCODE,
    // version 0, flags 0; no options.
    wire.push(0);
    wire.extend_from_slice(&rtype::OPT.to_be_bytes());
    wire.extend_from_slice(&1232u16.to_be_bytes());
    wire.extend_from_slice(&[extended, 0, 0, 0]);
    wire.extend_from_slice(&0u16.to_be_bytes());
    wire
}

#[test]
fn an_extended_rcode_in_the_opt_record_counts() {
    // RFC 6891 §6.1.3: the RCODE is 12 bits, the upper 8 in the OPT TTL.
    // A zero header nibble with extended RCODE 1 is BADVERS (16), non-zero.
    let parse = |raw: &[u8]| {
        parse_packet(raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3).unwrap()
    };
    let ev = parse(&response_with_extended_rcode(1));
    assert_eq!(ev.rcode, Some(16));
    assert!(ev.has_nonzero_rcode() && ev.is_ignored());
    let ev = parse(&response_with_extended_rcode(0));
    assert_eq!(ev.rcode, Some(0));
    assert!(!ev.is_ignored());
    assert_eq!(ev.answers.len(), 1, "the A record still parses");
}

#[test]
fn parse_packet_at_stamps_the_supplied_receive_time_on_every_row() {
    // Capture replay (#471) hands in the packet's capture time: the
    // event and each of its rows must carry it, not the parse time.
    let at = Instant::now() - Duration::from_secs(42);
    let mut q = Packet::new_query(0);
    q.questions.push(simple_dns::Question::new(
        simple_dns::Name::new_unchecked("svc._http._tcp.local."),
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    q.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet_at(
        &q.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "capture",
        0,
        at,
    )
    .unwrap();
    assert_eq!(ev.received_at, at);
    assert_eq!(ev.questions[0].received_at, at);
    assert_eq!(ev.query_kas[0].received_at, at);

    let mut r = Packet::new_reply(0);
    r.answers.push(known_answer(
        "svc._http._tcp.local.",
        "Inst.svc._http._tcp.local.",
        120,
    ));
    let ev = parse_packet_at(
        &r.build_bytes_vec().unwrap(),
        test_source(),
        std::net::IpAddr::V4(MDNS_V4),
        "capture",
        0,
        at,
    )
    .unwrap();
    assert_eq!(ev.received_at, at);
    assert_eq!(ev.answers[0].received_at, at);
}

/// The row mex files for `rec`, received in a response.
fn received(rec: &ResourceRecord<'static>) -> RawRecord {
    let mut msg = Packet::new_reply(0);
    msg.answers.push(rec.clone());
    let raw = msg.build_bytes_vec().unwrap();
    parse(&raw).unwrap().answers.remove(0)
}

fn parse(raw: &[u8]) -> Option<Event> {
    parse_packet(raw, test_source(), std::net::IpAddr::V4(MDNS_V4), "br0", 3)
}

/// A response claiming `count` answers, `body` after its header.
fn response(count: u16, body: &[u8]) -> Vec<u8> {
    let mut raw = vec![0, 0, 0x84, 0, 0, 0];
    raw.extend(count.to_be_bytes());
    raw.extend([0; 4]);
    raw.extend_from_slice(body);
    raw
}

/// A `host.local` record with the class and RDLENGTH given. As the first
/// record of a message its name starts at offset 12.
fn record(rtype: u16, class: u16, rdlength: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = b"\x04host\x05local\x00".to_vec();
    out.extend(rtype.to_be_bytes());
    out.extend(class.to_be_bytes());
    out.extend(120u32.to_be_bytes());
    out.extend(rdlength.to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// An A record for 10.0.0.`last`, its owner name a compression pointer.
fn a_named_by(pointer: [u8; 2], last: u8) -> Vec<u8> {
    let mut out = pointer.to_vec();
    out.extend(rtype::A.to_be_bytes());
    out.extend([0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, last]);
    out
}

/// An OPT record with the extended RCODE and options given.
fn opt(rcode: u8, options: &[u8]) -> Vec<u8> {
    let mut out = vec![0]; // the root name
    out.extend(rtype::OPT.to_be_bytes());
    out.extend([0x05, 0xa0, rcode, 0, 0, 0]);
    out.extend((options.len() as u16).to_be_bytes());
    out.extend_from_slice(options);
    out
}

/// A question, `name` in wire form.
fn question(name: &[u8], rtype: u16, class: u16) -> Vec<u8> {
    let mut out = name.to_vec();
    out.extend(rtype.to_be_bytes());
    out.extend(class.to_be_bytes());
    out
}

/// Valid rdata of every in-scope type, without compression.
const VALID_RDATA: &[(u16, &[u8])] = &[
    (rtype::A, &[10, 0, 0, 1]),
    (
        rtype::AAAA,
        &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ),
    (rtype::PTR, b"\x01a\x00"),
    (rtype::CNAME, b"\x01a\x00"),
    (rtype::NS, b"\x01a\x00"),
    (rtype::SRV, b"\x00\x00\x00\x00\x00\x50\x01a\x00"),
    (rtype::TXT, b"\x03k=v"),
    (rtype::HINFO, b"\x01c\x01o"),
    (rtype::NSEC, b"\x01a\x00\x00\x01\x40"),
];

#[test]
fn a_packet_cut_off_anywhere_is_dropped() {
    let answers = VALID_RDATA.len();
    // One question, every in-scope type as an answer, then a record
    // named by a pointer in Authority and an OPT with one empty option
    // in Additional.
    let mut raw = vec![0, 0, 0x84, 0, 0, 1, 0, answers as u8, 0, 1, 0, 1];
    raw.extend(question(b"\x04host\x05local\x00", rtype::A, 1));
    for (rtype, rdata) in VALID_RDATA {
        raw.extend(record(*rtype, 1, rdata.len() as u16, rdata));
    }
    raw.extend(a_named_by(pointer(12), 2));
    raw.extend(opt(0, &[0, 1, 0, 0]));
    let whole = parse(&raw).unwrap();
    assert_eq!(whole.answers.len(), answers + 1);
    assert_eq!(whole.answers[answers].name, "host.local.");
    for len in 0..raw.len() {
        assert!(parse(&raw[..len]).is_none(), "cut to {len} bytes");
    }
}

#[test]
fn rdata_shorter_than_its_type_needs_drops_the_packet() {
    for (rtype, rdata) in VALID_RDATA {
        let label = rtype_label(*rtype);
        // Another record follows, so a read past the rdata would succeed.
        for len in 1..rdata.len() {
            // An NSEC of only its next name is whole.
            if *rtype == rtype::NSEC && len == 3 {
                continue;
            }
            let mut body = record(*rtype, 1, len as u16, &rdata[..len]);
            body.extend(record(rtype::A, 1, 4, &[10, 0, 0, 2]));
            assert!(parse(&response(2, &body)).is_none(), "{label} of {len}");
        }
        // RDLENGTH past the end of the packet.
        let over = record(*rtype, 1, rdata.len() as u16 + 1, rdata);
        assert!(parse(&response(1, &over)).is_none(), "{label} overrun");
        // RDLENGTH 0 leaves a record without data.
        let empty = parse(&response(1, &record(*rtype, 1, 0, &[]))).unwrap();
        assert_eq!(empty.answers[0].rdata, "", "{label} empty");
    }
}

#[test]
fn bytes_left_over_in_rdata_are_ignored() {
    for (rtype, rdata) in VALID_RDATA {
        // TXT and NSEC read on to the end: there is nothing left over.
        if matches!(*rtype, rtype::TXT | rtype::NSEC) {
            continue;
        }
        let whole = parse(&response(1, &record(*rtype, 1, rdata.len() as u16, rdata))).unwrap();
        let mut longer = rdata.to_vec();
        longer.extend([7, 7]);
        let mut body = record(*rtype, 1, longer.len() as u16, &longer);
        body.extend(record(rtype::A, 1, 4, &[10, 0, 0, 2]));
        let ev = parse(&response(2, &body)).unwrap();
        assert_eq!(ev.answers[0].rdata, whole.answers[0].rdata);
        assert_eq!(ev.answers[0].wire, whole.answers[0].wire);
        assert_eq!(ev.answers[1].rdata, "10.0.0.2");
    }
}

#[test]
fn nsec_bitmap_blocks_are_checked() {
    let nsec = |blocks: &[u8]| {
        let rdata = [&[0xc0, 12], blocks].concat();
        let raw = response(1, &record(rtype::NSEC, 1, rdata.len() as u16, &rdata));
        parse(&raw).map(|ev| ev.answers[0].rdata.clone())
    };
    assert_eq!(nsec(&[0, 0]).as_deref(), Some("host.local."), "empty block");
    assert_eq!(nsec(&[1, 1, 0x40, 0, 1, 0x40]), None, "windows descend");
    assert_eq!(nsec(&[0, 1, 0x40, 0, 1, 0x40]), None, "window repeated");
    let oversized = [&[0, 33][..], &[0xff; 33]].concat();
    assert_eq!(nsec(&oversized), None, "bitmap over 32 octets");
}

/// The name of an A record whose owner name is `pointer`, behind an
/// out-of-scope record with `prefix` as its rdata (at `PREFIX_AT`).
fn name_through(prefix: &[u8], pointer: [u8; 2]) -> Option<String> {
    let mut body = record(rtype::SOA, 1, prefix.len() as u16, prefix);
    body.extend(a_named_by(pointer, 1));
    parse(&response(2, &body)).map(|ev| ev.answers[1].name.clone())
}

fn pointer(target: usize) -> [u8; 2] {
    (0xc000 | target as u16).to_be_bytes()
}

/// Offset of the first record's rdata in `name_through`'s message.
const PREFIX_AT: usize = 12 + 12 + 10;

#[test]
fn compression_pointers_only_lead_backwards() {
    let own = PREFIX_AT;
    assert_eq!(
        name_through(&[], pointer(12)).as_deref(),
        Some("host.local.")
    );
    assert_eq!(name_through(&[], pointer(own)), None, "to itself");
    assert_eq!(name_through(&[], pointer(own + 2)), None, "forwards");
    assert_eq!(name_through(&[], pointer(0x3fff)), None, "past the end");
    // A name that runs into a pointer back to its own start.
    let looping = [&[1, b'a'][..], &pointer(own)].concat();
    assert_eq!(name_through(&looping, pointer(own)), None, "loop");
    // Reserved label types (RFC 1035 §4.1.4).
    for length in [0x40, 0x80] {
        assert_eq!(name_through(&[length, 0], pointer(own)), None);
    }
}

#[test]
fn a_chain_of_pointers_is_capped() {
    // Each pointer leads to the one before it, the first to `host.local`.
    let chain = |len: usize| -> Vec<u8> {
        (0..len)
            .flat_map(|i| pointer(if i == 0 { 12 } else { PREFIX_AT + 2 * (i - 1) }))
            .collect()
    };
    // The owner name adds one more pointer, to the chain's last.
    let through = |len| name_through(&chain(len), pointer(PREFIX_AT + 2 * (len - 1)));
    assert_eq!(through(127).as_deref(), Some("host.local."));
    assert_eq!(through(128), None);
}

#[test]
fn names_end_at_255_octets() {
    // Three labels of 63 octets and one of `last`, plus the root.
    let name = |last: usize| -> Vec<u8> {
        let mut out = Vec::new();
        for len in [63, 63, 63, last] {
            out.push(len as u8);
            out.extend(std::iter::repeat_n(b'a', len));
        }
        out.push(0);
        out
    };
    assert_eq!(name(61).len(), 255);
    let at = pointer(PREFIX_AT);
    assert!(name_through(&name(61), at).is_some());
    assert_eq!(name_through(&name(62), at), None);
}

#[test]
fn section_counts_past_the_packet_drop_it() {
    for section in 0..4 {
        let mut raw = response(0, &[]);
        raw[4 + 2 * section..][..2].copy_from_slice(&[0xff, 0xff]);
        assert!(parse(&raw).is_none(), "section {section}");
    }
}

#[test]
fn header_and_class_checks_drop_the_packet() {
    let a = |class| response(1, &record(rtype::A, class, 4, &[10, 0, 0, 1]));
    assert!(parse(&a(1)).is_some());
    assert!(parse(&a(0)).is_none(), "class 0");
    assert!(parse(&a(255)).is_none(), "ANY is for questions only");
    let mut reserved = a(1);
    reserved[3] |= 0x40;
    assert!(parse(&reserved).is_none(), "the reserved Z bit");
    let asked = |class| {
        let mut raw = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        raw.extend(question(b"\x01a\x00", rtype::A, class));
        parse(&raw)
    };
    assert!(asked(255).is_some());
    assert!(asked(0).is_none());
}

#[test]
fn a_question_of_an_unassigned_type_is_kept() {
    let mut raw = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
    raw.extend(question(b"\x01a\x00", 65280, 1));
    raw.extend(question(b"\x01b\x00", rtype::A, 0x8001));
    let ev = parse(&raw).unwrap();
    assert_eq!(ev.questions[0].rtype_str, "TYPE65280");
    assert_eq!(ev.questions[1].name, "b.");
    assert!(ev.questions[1].qu);
}

#[test]
fn opt_records_are_skipped_in_every_section() {
    let a = record(rtype::A, 1, 4, &[10, 0, 0, 1]);
    let body = [
        opt(1, &[]),
        a.clone(),
        opt(2, &[]),
        a.clone(),
        opt(3, &[]),
        opt(4, &[]),
        a.clone(),
    ]
    .concat();
    for (flags, is_response) in [(0x84, true), (0, false)] {
        let mut raw = vec![0, 0, flags, 5, 0, 0, 0, 2, 0, 2, 0, 3];
        raw.extend_from_slice(&body);
        let ev = parse(&raw).unwrap();
        if is_response {
            assert_eq!(ev.answers.len(), 3);
            assert_eq!(ev.rcode, Some(3 << 4 | 5), "the first in Additional");
        } else {
            assert_eq!(ev.query_kas.len(), 1);
            assert_eq!(ev.query_authority.len(), 1);
            assert_eq!(ev.query_additional.len(), 1);
            assert_eq!(ev.rcode, None);
        }
    }
    // One option claiming 9 octets, with none present: never looked at.
    let raw = response(2, &[opt(0, &[0, 1, 0, 9]), a].concat());
    assert_eq!(parse(&raw).unwrap().answers.len(), 1);
}
