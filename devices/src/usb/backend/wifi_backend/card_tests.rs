// Copyright 2026 The crosvm Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;

const MAC: Mac = [2, 0, 0, 0, 0, 9];
const AP: Mac = [2, 0xaa, 0, 0, 0, 1];

fn send(card: &mut Card, command: u32, set: bool, data: &[u8]) -> (i32, Vec<u8>) {
    let flags = 0x1234_0000 | if set { FLAG_SET } else { 0 };
    let mut message = words(&[command, data.len() as u32, flags, 0]);
    message.extend(data);
    card.command(&message);
    let mut reply = Reader(card.reply());
    assert_eq!(reply.u32(), Some(command));
    assert_eq!(reply.u32(), Some(data.len() as u32));
    let reply_flags = reply.u32().unwrap();
    let status = reply.u32().unwrap() as i32;
    assert_eq!(reply_flags & !FLAG_ERROR, flags);
    assert_eq!(reply_flags & FLAG_ERROR != 0, status != 0);
    assert_eq!(reply.0.len(), data.len());
    (status, reply.0.to_vec())
}

fn variable(name: &str, data: &[u8]) -> Vec<u8> {
    [name.as_bytes(), &[0], data].concat()
}

fn get_var(card: &mut Card, name: &str, len: usize) -> (i32, Vec<u8>) {
    let mut data = variable(name, &[]);
    data.resize(data.len().max(len), 0);
    send(card, GET_VAR, false, &data)
}

fn set_var(card: &mut Card, name: &str, data: &[u8]) -> i32 {
    send(card, SET_VAR, true, &variable(name, data)).0
}

fn network(ssid: &str, freq: u32, security: Security) -> Network {
    Network {
        ssid: Hex(ssid.into()),
        bssid: Hex(AP.to_vec()),
        freq,
        signal: -50,
        security,
    }
}

fn ssid_field(ssid: &str) -> Vec<u8> {
    let mut field = words(&[ssid.len() as u32]);
    field.extend(ssid.as_bytes());
    field.resize(36, 0);
    field
}

fn scan_params(channels: u16, ssids: &[&str]) -> Vec<u8> {
    let mut data = words(&[1]);
    data.extend([1, 0, 0x34, 0x12]);
    data.extend(ssid_field(""));
    data.extend([0xff; 6]);
    data.extend([2, 0]);
    data.extend(words(&[u32::MAX; 4]));
    data.extend(words(&[u32::from(channels) | (ssids.len() as u32) << 16]));
    data.extend(vec![0; (usize::from(channels) * 2 + 3) & !3]);
    for ssid in ssids {
        data.extend(ssid_field(ssid));
    }
    data
}

fn join_params(ssid: &str, bssid: Mac) -> Vec<u8> {
    let mut data = ssid_field(ssid);
    data.extend([0; 20]);
    data.extend(bssid);
    data.extend([0; 8]);
    data
}

fn key(flags: u16, key: &[u8]) -> Vec<u8> {
    let mut data = (key.len() as u16).to_le_bytes().to_vec();
    data.extend(flags.to_le_bytes());
    data.extend(key);
    data.resize(4 + MAX_KEY_LEN, 0);
    data
}

struct GuestEvent {
    code: u32,
    status: u32,
    link_up: bool,
    addr: Mac,
    data: Vec<u8>,
}

fn events(card: &mut Card) -> Vec<GuestEvent> {
    let be32 = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
    std::iter::from_fn(|| card.next_packet())
        .map(|packet| {
            assert_eq!(packet[..4], FRAME_HEADER);
            assert_eq!(packet[16..18], [0x88, 0x6c]);
            let message = &packet[28..];
            let data = message[48..].to_vec();
            assert_eq!(be32(&message[20..24]) as usize, data.len());
            GuestEvent {
                code: be32(&message[4..8]),
                status: be32(&message[8..12]),
                link_up: message[3] == 1,
                addr: message[24..30].try_into().unwrap(),
                data,
            }
        })
        .collect()
}

fn codes(card: &mut Card) -> Vec<(u32, u32, bool)> {
    events(card)
        .iter()
        .map(|e| (e.code, e.status, e.link_up))
        .collect()
}

/// Configures encryption the way the driver does and asks to join.
fn join(card: &mut Card, auth: u32, cipher: u32, ssid: &str) -> Vec<Request> {
    assert_eq!(set_var(card, "wpa_auth", &words(&[auth])), 0);
    assert_eq!(set_var(card, "wsec", &words(&[cipher])), 0);
    assert_eq!(set_var(card, "join", &join_params(ssid, AP)), 0);
    card.take_requests()
}

fn connected() -> Event {
    Event::Connected {
        bssid: Hex(AP.to_vec()),
        freq: 2437,
        signal: -40,
    }
}

fn online() -> Card {
    let mut card = Card::new(MAC);
    join(&mut card, 0, 0, "cafe");
    card.radio_event(connected());
    events(&mut card);
    card
}

#[test]
fn driver_probe_gets_what_it_needs() {
    let mut card = Card::new(MAC);
    assert_eq!(get_var(&mut card, "cur_etheraddr", 14).1[..6], MAC);
    let (status, cap) = get_var(&mut card, "cap", 768);
    assert_eq!(status, 0);
    assert!(String::from_utf8_lossy(&cap).contains("sae "));
    for name in ["pfn", "wowl", "scan_ver", "tdls_enable", "wlfc_mode"] {
        assert_eq!(get_var(&mut card, name, 32).0, UNSUPPORTED, "{name}");
    }
    assert_eq!(set_var(&mut card, "pfn_gscan_cfg", &[0; 8]), UNSUPPORTED);
    assert_eq!(set_var(&mut card, "wpa_auth", &words(&[0xc0])), 0);
    assert_eq!(get_var(&mut card, "wpa_auth", 16).1[..4], words(&[0xc0]));
    // The version text has to contain a space before the driver accepts it.
    assert!(get_var(&mut card, "ver", 128).1.contains(&b' '));
}

#[test]
fn channel_list_follows_requested_width() {
    let mut card = Card::new(MAC);
    let count = |card: &mut Card, width: u16| {
        let mut data = variable("chanspecs", &width.to_le_bytes());
        data.resize(1500, 0);
        let reply = send(card, GET_VAR, false, &data).1;
        Reader(&reply).u32().unwrap() as usize
    };
    assert_eq!(count(&mut card, 0), channels().count());
    assert_eq!(count(&mut card, 0x1000), channels().count());
    assert_eq!(count(&mut card, 0x1800), 0);
}

#[test]
fn scan_reports_networks() {
    let mut card = Card::new(MAC);
    assert_eq!(
        set_var(&mut card, "escan", &scan_params(3, &["", "hid"])),
        0
    );
    assert_eq!(
        card.take_requests(),
        [Request::Scan {
            ssids: vec![Hex(b"hid".to_vec())]
        }]
    );
    let mut far = network("far", 5180, Security::Sae);
    far.signal = -80;
    let mut broken = network("broken", 2412, Security::Open);
    broken.bssid = Hex(vec![1, 2]);
    card.radio_event(Event::Networks {
        list: vec![far, broken, network("near", 2437, Security::Psk)],
    });
    let events = events(&mut card);
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.code == EVENT_ESCAN_RESULT));
    assert_eq!(events[2].status, STATUS_SUCCESS);
    for (event, ssid) in events.iter().zip(["near", "far"]) {
        assert_eq!(event.status, STATUS_PARTIAL);
        let mut reader = Reader(&event.data);
        assert_eq!(reader.u32(), Some(event.data.len() as u32));
        assert_eq!(reader.u32(), Some(SCAN_VERSION));
        assert_eq!((reader.u16(), reader.u16()), (Some(0x1234), Some(1)));
        let info = reader.0;
        assert_eq!(info[4..8], (info.len() as u32).to_le_bytes());
        assert_eq!(&info[19..19 + ssid.len()], ssid.as_bytes());
        assert_eq!(info[BSS_INFO_LEN..][..2], [0, ssid.len() as u8]);
    }
    // A result nobody asked for updates the list silently.
    card.radio_event(Event::Networks { list: vec![] });
    assert!(!card.has_packets());
}

#[test]
fn wpa2_join_hands_over_the_master_key() {
    let mut card = Card::new(MAC);
    assert_eq!(send(&mut card, SET_WSEC_PMK, true, &key(0, &[7; 32])).0, 0);
    let requests = join(&mut card, WPA2_AUTH_PSK, CIPHER_AES, "home");
    assert_eq!(
        requests,
        [Request::Connect {
            ssid: Hex(b"home".to_vec()),
            bssid: Some(Hex(AP.to_vec())),
            security: Security::Psk,
            key: Hex(vec![7; 32]),
        }]
    );
    assert!(!card.has_packets());
    card.radio_event(connected());
    assert_eq!(
        codes(&mut card),
        [
            (EVENT_SET_SSID, STATUS_SUCCESS, false),
            (EVENT_LINK, STATUS_SUCCESS, true),
            (EVENT_PSK_SUP, STATUS_KEYED, false)
        ]
    );
    let mut request = words(&[2048]);
    request.resize(2048, 0);
    assert_eq!(send(&mut card, GET_BSS_INFO, false, &request).0, 0);
}

#[test]
fn wpa3_join_uses_the_password() {
    let mut card = Card::new(MAC);
    send(&mut card, SET_WSEC_PMK, true, &key(PASSPHRASE, b"secret"));
    send(&mut card, SET_WSEC_PMK, true, &key(0, &[7; 32]));
    let requests = join(&mut card, WPA3_AUTH_SAE_PSK, CIPHER_AES, "home");
    let [Request::Connect { security, key, .. }] = &requests[..] else {
        panic!("{requests:?}");
    };
    assert_eq!((*security, &key.0[..]), (Security::Sae, &b"secret"[..]));
}

#[test]
fn unusable_encryption_fails_without_asking_the_radio() {
    for (auth, cipher) in [
        (WPA2_AUTH_PSK, CIPHER_AES),     // No key was set.
        (WPA3_AUTH_SAE_PSK, CIPHER_AES), // No password was set.
        (0x40, CIPHER_AES),              // Enterprise.
        (0, 1),                          // WEP.
    ] {
        let mut card = Card::new(MAC);
        assert!(join(&mut card, auth, cipher, "x").is_empty());
        assert_eq!(codes(&mut card), [(EVENT_SET_SSID, STATUS_FAIL, false)]);
    }
}

#[test]
fn failures_end_the_attempt() {
    for (reason, last) in [
        (Failure::Password, (EVENT_PSK_SUP, STATUS_PARTIAL, false)),
        (
            Failure::NotFound,
            (EVENT_SET_SSID, STATUS_NO_NETWORKS, false),
        ),
        (Failure::Other, (EVENT_SET_SSID, STATUS_FAIL, false)),
    ] {
        let mut card = Card::new(MAC);
        join(&mut card, 0, 0, "cafe");
        card.radio_event(Event::Failed { reason });
        assert_eq!(codes(&mut card).last(), Some(&last));
        // Too late: the attempt is over.
        card.radio_event(connected());
        assert!(!card.has_packets());
    }
}

#[test]
fn traffic_needs_a_connection() {
    let frame = [0x55; 60];
    let packet = [&FRAME_HEADER[..], &frame].concat();
    let mut card = Card::new(MAC);
    assert!(card.transmit(&packet).is_none());
    card.receive(&frame);
    assert!(!card.has_packets());

    let mut card = online();
    assert_eq!(card.transmit(&packet), Some(&frame[..]));
    let with_extra = [&[0x20, 0, 0, 1, 9, 9, 9, 9][..], &frame].concat();
    assert_eq!(card.transmit(&with_extra), Some(&frame[..]));
    for bad in [&[][..], &[0x20, 0, 0], &[0x20, 0, 0, 255, 1], &packet[..10]] {
        assert!(card.transmit(bad).is_none());
    }
    card.receive(&frame);
    assert_eq!(card.next_packet(), Some(packet));
    for _ in 0..MAX_QUEUED_PACKETS + 10 {
        card.receive(&frame);
    }
    assert!(!card.has_room());
    assert_eq!(
        std::iter::from_fn(|| card.next_packet()).count(),
        MAX_QUEUED_PACKETS
    );
}

#[test]
fn losing_the_link_or_the_radio_reaches_the_guest() {
    let mut card = online();
    card.radio_event(Event::Disconnected);
    let lost = events(&mut card);
    assert_eq!(
        (lost[0].code, lost[0].link_up, lost[0].addr),
        (EVENT_LINK, false, AP)
    );

    let mut card = online();
    set_var(&mut card, "escan", &scan_params(0, &[]));
    card.radio_lost();
    assert_eq!(
        codes(&mut card),
        [
            (EVENT_ESCAN_RESULT, STATUS_SUCCESS, false),
            (EVENT_LINK, STATUS_SUCCESS, false)
        ]
    );
}

#[test]
fn leaving_and_restarting_disconnect_the_radio() {
    let mut card = online();
    send(&mut card, DISASSOC, true, &[0; 12]);
    assert_eq!(card.take_requests(), [Request::Disconnect]);
    assert_eq!(codes(&mut card), [(EVENT_LINK, STATUS_SUCCESS, false)]);
    send(&mut card, DISASSOC, true, &[0; 12]);
    assert!(card.take_requests().is_empty());

    let mut card = online();
    card.restart(MAC);
    assert_eq!(card.take_requests(), [Request::Disconnect]);
    assert!(!card.has_packets());
}

#[test]
fn guest_mac_reaches_the_radio() {
    let mut card = Card::new(MAC);
    set_var(&mut card, "cur_etheraddr", &AP);
    assert_eq!(card.mac(), AP);
    assert_eq!(
        card.take_requests(),
        [Request::Mac {
            address: Hex(AP.to_vec())
        }]
    );
}

#[test]
fn malformed_commands_are_harmless() {
    // Every prefix of valid commands, and lengths that promise more than was sent.
    let commands = [
        (SET_VAR, variable("escan", &scan_params(5, &["a", "b"]))),
        (SET_VAR, variable("join", &join_params("home", AP))),
        (SET_VAR, variable("cur_etheraddr", &AP)),
        (SET_VAR, variable("wsec", &words(&[4]))),
        (SET_WSEC_PMK, key(PASSPHRASE, &[1; 128])),
        (SET_SSID, join_params("home", AP)),
        (GET_VAR, variable("chanspecs", &[0; 4])),
        (GET_VAR, vec![0xff; 40]),
    ];
    let mut card = Card::new(MAC);
    for (command, data) in &commands {
        for len in 0..=data.len() {
            for flags in [0, FLAG_SET] {
                let mut message = words(&[*command, u32::MAX, flags, 0]);
                message.extend(&data[..len]);
                card.command(&message);
                assert!(card.reply().len() <= message.len());
            }
        }
    }
    for len in 0..COMMAND_HEADER_LEN {
        card.command(&vec![0xff; len]);
        assert!(card.reply().is_empty());
    }
    let mut huge = scan_params(0, &[]);
    huge[68..72].fill(0xff);
    assert_eq!(set_var(&mut card, "escan", &huge), BAD_ARGUMENT);
    let mut long_name = join_params("x", AP);
    long_name[..4].copy_from_slice(&33u32.to_le_bytes());
    assert_eq!(set_var(&mut card, "join", &long_name), BAD_ARGUMENT);
}

#[test]
fn unknown_channels_are_shown_on_a_known_one() {
    assert_eq!(channel(2412), 1);
    assert_eq!(channel(2472), 13);
    assert_eq!(channel(5180), 36);
    assert_eq!(channel(5825), 165);
    assert_eq!(channel(5955), 36);
    assert_eq!(channel(0), 36);
}

#[test]
fn messages_have_the_documented_form() {
    let request = Request::Connect {
        ssid: Hex(b"hi".to_vec()),
        bssid: None,
        security: Security::Sae,
        key: Hex(vec![0xab]),
    };
    assert_eq!(
        serde_json::to_string(&request).unwrap(),
        r#"{"op":"connect","ssid":"6869","security":"sae","key":"ab"}"#
    );
    assert!(!format!("{request:?}").contains("ab"));
    let event: Event = serde_json::from_str(
        r#"{"op":"networks","list":[{"ssid":"6869","bssid":"02aa00000001","freq":2437,"signal":-50,"security":"psk_sae"}]}"#,
    )
    .unwrap();
    assert_eq!(
        event,
        Event::Networks {
            list: vec![network("hi", 2437, Security::PskSae)]
        }
    );
    for bad in ["\"abc\"", "\"zz\"", "\"é0\"", "5"] {
        assert!(serde_json::from_str::<Hex>(bad).is_err());
    }
}
