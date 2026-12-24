// Copyright 2026 The crosvm Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The firmware side of a Broadcom FullMAC adapter, as seen by Linux's `brcmfmac` driver.
//!
//! This is a plain state machine without any I/O. Commands from the guest and events from the
//! radio go in; packets for the guest and requests for the radio come out. Everything the guest
//! sends is untrusted, so all of it is parsed through [`Reader`], which never reads out of bounds.

use std::collections::HashMap;
use std::collections::VecDeque;

use super::radio::Event;
use super::radio::Failure;
use super::radio::Hex;
use super::radio::Network;
use super::radio::Request;
use super::radio::Security;

pub type Mac = [u8; 6];

/// Frames for the guest that may wait for it to post buffers.
const MAX_QUEUED_PACKETS: usize = 512;
/// The driver stores one scan in 65000 bytes.
const MAX_NETWORKS: usize = 128;
const MAX_SSID_LEN: usize = 32;
const COMMAND_HEADER_LEN: usize = 16;
/// Header in front of every Ethernet frame: version 2, priority, interface, no extra data.
const FRAME_HEADER: [u8; 4] = [0x20, 0, 0, 0];

const FLAG_ERROR: u32 = 1;
const FLAG_SET: u32 = 2;
const UNSUPPORTED: i32 = -23;
const BAD_ARGUMENT: i32 = -2;

// Commands, `BRCMF_C_*`.
const GET_VERSION: u32 = 1;
const DOWN: u32 = 3;
const GET_RATE: u32 = 12;
const GET_BSSID: u32 = 23;
const SET_SSID: u32 = 26;
const SCAN: u32 = 50;
const DISASSOC: u32 = 52;
const GET_PM: u32 = 85;
const GET_REVINFO: u32 = 98;
const GET_RSSI: u32 = 127;
const GET_PHY_NOISE: u32 = 135;
const GET_BSS_INFO: u32 = 136;
const GET_PKTCNTS: u32 = 137;
const GET_BANDLIST: u32 = 140;
const GET_ASSOCLIST: u32 = 159;
const GET_VAR: u32 = 262;
const SET_VAR: u32 = 263;
const SET_WSEC_PMK: u32 = 268;

// Events, `BRCMF_E_*`.
const EVENT_SET_SSID: u32 = 0;
const EVENT_LINK: u32 = 16;
const EVENT_PSK_SUP: u32 = 46;
const EVENT_ESCAN_RESULT: u32 = 69;

const STATUS_SUCCESS: u32 = 0;
const STATUS_FAIL: u32 = 1;
const STATUS_NO_NETWORKS: u32 = 3;
const STATUS_PARTIAL: u32 = 8;
const STATUS_KEYED: u32 = 6;

const WPA3_AUTH_SAE_PSK: u32 = 0x40000;
const WPA2_AUTH_PSK: u32 = 0x80;
const WPA2_AUTH_PSK_SHA256: u32 = 0x8000;
const CIPHER_AES: u32 = 4;

const PASSPHRASE: u16 = 1;
const PMK_LEN: usize = 32;
const MAX_KEY_LEN: usize = 128;

const PHY_NOISE: i32 = -92;
const SCAN_VERSION: u32 = 109;
const BSS_INFO_LEN: usize = 128;

/// Variables whose absence tells the driver not to use a feature this card lacks. The driver
/// probes some of them by writing, so writes have to fail as well.
const UNSUPPORTED_VARS: &[&str] = &["pfn", "pfn_gscan_cfg", "pfn_macaddr", "wowl", "bw_cap"];

/// Bounds-checked little-endian reader for data written by the guest.
#[derive(Clone, Copy)]
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.0.len() {
            return None;
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    /// `struct brcmf_ssid_le`
    fn ssid(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.bytes(MAX_SSID_LEN)?.get(..len)
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Channels offered to the guest, all 20 MHz wide. The real width is up to the host's radio.
fn channels() -> impl Iterator<Item = u8> {
    (1..=13)
        .chain((36..=64).step_by(4))
        .chain((100..=144).step_by(4))
        .chain((149..=165).step_by(4))
}

fn channel(freq: u32) -> u8 {
    let number = match freq {
        2412..=2472 => (freq - 2407) / 5,
        5180..=5825 => (freq - 5000) / 5,
        _ => 0,
    } as u8;
    // The driver drops networks on channels it does not know, such as the 6 GHz band. Nothing
    // depends on the number itself, so show those on a channel it accepts.
    channels().find(|c| *c == number).unwrap_or(36)
}

/// Encodes a 20 MHz channel the way 802.11ac firmware does.
fn chanspec(channel: u8) -> u16 {
    const WIDTH_20: u16 = 0x1000;
    const BAND_5G: u16 = 0xc000;
    u16::from(channel) | WIDTH_20 | if channel > 14 { BAND_5G } else { 0 }
}

/// Basic data rates of a network in units of 500 kbit/s. Clients skip a 5 GHz network that
/// announces the 2.4 GHz-only rates.
fn rates(channel: u8) -> [u8; 8] {
    if channel <= 14 {
        [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]
    } else {
        [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]
    }
}

/// Builds the RSN element announcing AES and the given key management.
fn rsn_element(security: Security) -> Vec<u8> {
    const AES: [u8; 4] = [0x00, 0x0f, 0xac, 4];
    const PMF_CAPABLE: u16 = 0x80;
    const PMF_REQUIRED: u16 = 0x40;
    let (suites, capabilities): (&[u8], u16) = match security {
        Security::Open => return Vec::new(),
        Security::Psk => (&[2], 0),
        Security::Sae => (&[8], PMF_CAPABLE | PMF_REQUIRED),
        Security::PskSae => (&[2, 8], PMF_CAPABLE),
        Security::Enterprise => (&[1], 0),
    };
    let mut body = vec![1, 0];
    body.extend(AES);
    body.extend([1, 0]);
    body.extend(AES);
    body.extend([suites.len() as u8, 0]);
    for suite in suites {
        body.extend([0x00, 0x0f, 0xac, *suite]);
    }
    body.extend(capabilities.to_le_bytes());
    let mut element = vec![48, body.len() as u8];
    element.extend(body);
    element
}

#[derive(Clone)]
struct Bss {
    ssid: Vec<u8>,
    bssid: Mac,
    channel: u8,
    signal: i16,
    security: Security,
}

impl Bss {
    fn new(network: Network) -> Option<Self> {
        if network.ssid.0.len() > MAX_SSID_LEN {
            return None;
        }
        Some(Self {
            ssid: network.ssid.0,
            bssid: network.bssid.0.try_into().ok()?,
            channel: channel(network.freq),
            signal: network.signal,
            security: network.security,
        })
    }

    /// `struct brcmf_bss_info_le` followed by the information elements.
    fn info(&self) -> Vec<u8> {
        const ESS: u16 = 0x0001;
        const PRIVACY: u16 = 0x0010;
        const SHORT_SLOT: u16 = 0x0400;
        let rates = rates(self.channel);
        let mut elements = vec![0, self.ssid.len() as u8];
        elements.extend(&self.ssid);
        elements.extend([1, rates.len() as u8]);
        elements.extend(rates);
        if self.channel <= 14 {
            elements.extend([3, 1, self.channel]);
        }
        elements.extend(rsn_element(self.security));

        let privacy = if self.security == Security::Open {
            0
        } else {
            PRIVACY
        };
        let signal = self.signal.clamp(-100, -1);
        let mut info = vec![0; BSS_INFO_LEN];
        let mut put = |offset: usize, bytes: &[u8]| {
            info[offset..offset + bytes.len()].copy_from_slice(bytes);
        };
        put(0, &SCAN_VERSION.to_le_bytes());
        put(4, &((BSS_INFO_LEN + elements.len()) as u32).to_le_bytes());
        put(8, &self.bssid);
        put(14, &100u16.to_le_bytes()); // Beacon period.
        put(16, &(ESS | SHORT_SLOT | privacy).to_le_bytes());
        put(18, &[self.ssid.len() as u8]);
        put(19, &self.ssid);
        put(52, &(rates.len() as u32).to_le_bytes());
        put(56, &rates);
        put(72, &chanspec(self.channel).to_le_bytes());
        put(76, &[1]); // Beacons between multicast deliveries.
        put(78, &signal.to_le_bytes());
        put(80, &(PHY_NOISE as i8).to_le_bytes());
        put(88, &[self.channel]);
        put(116, &(BSS_INFO_LEN as u16).to_le_bytes());
        put(120, &(elements.len() as u32).to_le_bytes());
        put(124, &(signal - PHY_NOISE as i16).to_le_bytes());
        info.extend(elements);
        info
    }
}

enum Link {
    Down,
    /// Waiting for the radio to join this network.
    Joining(Bss),
    Up(Bss),
}

enum Answer {
    Done,
    Data(Vec<u8>),
    Error(i32),
}

pub struct Card {
    mac: Mac,
    reply: Vec<u8>,
    /// Values the driver stored and may read back.
    vars: HashMap<&'static str, u32>,
    pmk: Vec<u8>,
    password: Vec<u8>,
    networks: Vec<Bss>,
    link: Link,
    mbps: u32,
    /// Identifier of the scan the guest is waiting for.
    scan: Option<u16>,
    packets: VecDeque<Vec<u8>>,
    requests: Vec<Request>,
}

impl Card {
    pub fn new(mac: Mac) -> Self {
        Self {
            mac,
            reply: Vec::new(),
            vars: HashMap::new(),
            pmk: Vec::new(),
            password: Vec::new(),
            networks: Vec::new(),
            link: Link::Down,
            mbps: 0,
            scan: None,
            packets: VecDeque::new(),
            requests: Vec::new(),
        }
    }

    pub fn mac(&self) -> Mac {
        self.mac
    }

    /// Returns to the state after power-on, ending any connection.
    pub fn restart(&mut self, mac: Mac) {
        let mut requests = std::mem::take(&mut self.requests);
        if !matches!(self.link, Link::Down) {
            requests.push(Request::Disconnect);
        }
        *self = Self::new(mac);
        self.requests = requests;
    }

    /// Takes the next packet for the guest's bulk IN endpoint.
    pub fn next_packet(&mut self) -> Option<Vec<u8>> {
        self.packets.pop_front()
    }

    pub fn has_packets(&self) -> bool {
        !self.packets.is_empty()
    }

    /// Whether frames can be accepted without overrunning a guest that is slow to read them.
    pub fn has_room(&self) -> bool {
        self.packets.len() < MAX_QUEUED_PACKETS
    }

    pub fn take_requests(&mut self) -> Vec<Request> {
        std::mem::take(&mut self.requests)
    }

    /// The reply to the last command.
    pub fn reply(&self) -> &[u8] {
        &self.reply
    }

    /// Unwraps a packet from the bulk OUT endpoint, if it may be sent now.
    pub fn transmit<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        if !matches!(self.link, Link::Up(_)) {
            return None;
        }
        let extra = usize::from(*packet.get(3)?) * 4;
        packet
            .get(FRAME_HEADER.len() + extra..)
            .filter(|frame| frame.len() >= 14)
    }

    /// Queues an Ethernet frame for the guest.
    pub fn receive(&mut self, frame: &[u8]) {
        if matches!(self.link, Link::Up(_)) && self.has_room() {
            self.push(frame);
        }
    }

    fn push(&mut self, frame: &[u8]) {
        self.packets.push_back([&FRAME_HEADER, frame].concat());
    }

    fn event(&mut self, code: u32, status: u32, link_up: bool, bssid: Mac, data: &[u8]) {
        const BROADCOM_OUI: [u8; 3] = [0x00, 0x10, 0x18];
        const MESSAGE_LEN: usize = 48;
        let mut message = Vec::with_capacity(MESSAGE_LEN);
        message.extend(2u16.to_be_bytes());
        message.extend(u16::from(link_up).to_be_bytes());
        // Event, status, reason, authentication type, data length.
        for value in [code, status, 0, 0, data.len() as u32] {
            message.extend(value.to_be_bytes());
        }
        message.extend(bssid);
        message.extend(*b"wlan0\0\0\0\0\0\0\0\0\0\0\0");
        message.extend([0, 0]);

        let mut frame = Vec::new();
        frame.extend(self.mac);
        frame.extend([0x02, 0x10, 0x18, 0, 0, 0]);
        frame.extend([0x88, 0x6c]);
        frame.extend(0x8001u16.to_be_bytes());
        frame.extend(((message.len() + data.len() + 10) as u16).to_be_bytes());
        frame.push(0);
        frame.extend(BROADCOM_OUI);
        frame.extend(1u16.to_be_bytes());
        frame.extend(message);
        frame.extend(data);
        // Events are never dropped: the driver would wait forever for a lost one.
        self.push(&frame);
    }

    /// Runs a command from the guest and prepares its reply.
    pub fn command(&mut self, message: &[u8]) {
        let mut reader = Reader(message);
        let header = (reader.u32(), reader.u32(), reader.u32(), reader.u32());
        let (Some(command), Some(len), Some(flags), Some(_)) = header else {
            self.reply.clear();
            return;
        };
        let data = reader.0;
        let answer = if flags & FLAG_SET != 0 {
            self.set(command, data)
        } else {
            self.get(command, data)
        };
        let (status, mut payload) = match answer {
            Answer::Done => (0, data.to_vec()),
            Answer::Data(payload) => (0, payload),
            Answer::Error(status) => (status, data.to_vec()),
        };
        // `len` comes from the guest, but no reply is ever larger than its request.
        payload.resize(data.len().min(len as usize), 0);
        let error = if status == 0 { 0 } else { FLAG_ERROR };
        self.reply = words(&[command, len, flags & !FLAG_ERROR | error, status as u32]);
        self.reply.extend(payload);
    }

    fn variable(data: &[u8]) -> Option<(&str, &[u8])> {
        let end = data.iter().position(|b| *b == 0)?;
        let name = std::str::from_utf8(&data[..end]).ok()?;
        Some((name, &data[end + 1..]))
    }

    fn get(&mut self, command: u32, data: &[u8]) -> Answer {
        let current = match &self.link {
            Link::Up(bss) => Some(bss),
            _ => None,
        };
        let signal = current.map_or(PHY_NOISE, |bss| bss.signal.into());
        Answer::Data(match command {
            GET_VAR => {
                return match Self::variable(data) {
                    Some((name, argument)) => self.get_var(name, argument),
                    None => Answer::Error(BAD_ARGUMENT),
                }
            }
            GET_VERSION => words(&[2]), // 802.11ac channel encoding.
            // Vendor, device, radio, chip and board identification of a BCM43143.
            GET_REVINFO => words(&[0x14e4, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 43143, 0, 0, 0, 0, 0]),
            GET_PM => words(&[0]),
            GET_BANDLIST => words(&[2, 1, 2]), // Two bands: 5 GHz and 2.4 GHz.
            GET_RATE => words(&[self.link_mbps() * 2]),
            GET_RSSI => words(&[signal as u32]),
            GET_PHY_NOISE => words(&[PHY_NOISE as u32]),
            GET_PKTCNTS => words(&[0; 5]),
            GET_BSSID => match current {
                Some(bss) => bss.bssid.to_vec(),
                None => return Answer::Error(UNSUPPORTED),
            },
            GET_BSS_INFO => match current {
                Some(bss) => [words(&[0]), bss.info()].concat(),
                None => return Answer::Error(UNSUPPORTED),
            },
            GET_ASSOCLIST => match current {
                Some(bss) => [words(&[1]), bss.bssid.to_vec()].concat(),
                None => words(&[0]),
            },
            _ => return Answer::Error(UNSUPPORTED),
        })
    }

    fn link_mbps(&self) -> u32 {
        match self.mbps {
            0 => 54,
            mbps => mbps.min(10_000),
        }
    }

    fn get_var(&self, name: &str, argument: &[u8]) -> Answer {
        Answer::Data(match name {
            "cur_etheraddr" => self.mac.to_vec(),
            "ver" => b"wl0: DroidVM version 1.0.0.1 FWID 01-1\n\0".to_vec(),
            // The driver enables the SAE offload only when the name is followed by a space.
            "cap" => b"sta wme mfp sae \0".to_vec(),
            "event_msgs" => vec![0; 16],
            "sup_wpa" | "mfp" | "vhtmode" | "per_chan_info" => words(&[0]),
            "nmode" | "rxchain" => words(&[1]),
            "wpa_auth" | "wsec" | "auth" | "mpc" => words(&[self.var(name)]),
            "assoc_info" => words(&[0, 0]),
            "qtxpower" => words(&[80]), // 20 dBm in quarter dBm.
            "chanspec" => {
                let channel = match &self.link {
                    Link::Up(bss) => bss.channel,
                    _ => 1,
                };
                words(&[chanspec(channel).into()])
            }
            "chanspecs" => {
                const WIDTH_MASK: u16 = 0x3800;
                const WIDTH_20: u16 = 0x1000;
                // The argument can restrict the list to one width.
                let width = Reader(argument).u16().unwrap_or(0) & WIDTH_MASK;
                let mut list = vec![0];
                if width == 0 || width == WIDTH_20 {
                    list.extend(channels().map(|c| u32::from(chanspec(c))));
                }
                list[0] = list.len() as u32 - 1;
                words(&list)
            }
            "sta_info" => match &self.link {
                Link::Up(bss) => self.station(bss),
                _ => return Answer::Error(UNSUPPORTED),
            },
            _ => return Answer::Error(UNSUPPORTED),
        })
    }

    /// `struct brcmf_sta_info_le`, version 3
    fn station(&self, bss: &Bss) -> Vec<u8> {
        const LEN: usize = 84;
        const ASSOCIATED: u32 = 0x10;
        const HAS_STATISTICS: u32 = 0x4000;
        let mut info = vec![0; LEN];
        let mut put = |offset: usize, bytes: &[u8]| {
            info[offset..offset + bytes.len()].copy_from_slice(bytes);
        };
        put(0, &3u16.to_le_bytes());
        put(2, &(LEN as u16).to_le_bytes());
        put(8, &(ASSOCIATED | HAS_STATISTICS).to_le_bytes());
        put(16, &bss.bssid);
        // The driver ignores the rates of a station that has not moved any packets.
        put(52, &1u32.to_le_bytes());
        put(60, &1u32.to_le_bytes());
        put(68, &(self.link_mbps() * 1000).to_le_bytes());
        put(72, &(self.link_mbps() * 1000).to_le_bytes());
        info
    }

    fn var(&self, name: &str) -> u32 {
        self.vars.get(name).copied().unwrap_or(0)
    }

    fn set(&mut self, command: u32, data: &[u8]) -> Answer {
        let done = match command {
            SET_VAR => {
                return match Self::variable(data) {
                    Some((name, argument)) => self.set_var(name, argument),
                    None => Answer::Error(BAD_ARGUMENT),
                }
            }
            SET_WSEC_PMK => self.set_key(data),
            SET_SSID => self.join(data, false),
            SCAN => {
                // Only sent to abort a scan.
                self.scan = None;
                Some(())
            }
            DISASSOC | DOWN => {
                self.leave();
                Some(())
            }
            // Radio tuning that has no meaning here.
            _ => Some(()),
        };
        match done {
            Some(()) => Answer::Done,
            None => Answer::Error(BAD_ARGUMENT),
        }
    }

    fn set_var(&mut self, name: &str, argument: &[u8]) -> Answer {
        if UNSUPPORTED_VARS.contains(&name) {
            return Answer::Error(UNSUPPORTED);
        }
        let mut reader = Reader(argument);
        let done = match name {
            "cur_etheraddr" => reader.array().map(|mac: Mac| {
                self.mac = mac;
                self.requests.push(Request::Mac {
                    address: Hex(mac.to_vec()),
                });
            }),
            "escan" => self.start_scan(reader),
            "join" => self.join(argument, true),
            "wpa_auth" | "wsec" | "auth" | "mpc" => reader.u32().map(|value| {
                let name = match name {
                    "wpa_auth" => "wpa_auth",
                    "wsec" => "wsec",
                    "auth" => "auth",
                    _ => "mpc",
                };
                self.vars.insert(name, value);
            }),
            // Offloads and tuning that have no meaning here.
            _ => Some(()),
        };
        match done {
            Some(()) => Answer::Done,
            None => Answer::Error(BAD_ARGUMENT),
        }
    }

    /// `struct brcmf_wsec_pmk_le`
    fn set_key(&mut self, data: &[u8]) -> Option<()> {
        let mut reader = Reader(data);
        let len = reader.u16()? as usize;
        let flags = reader.u16()?;
        if len > MAX_KEY_LEN {
            return None;
        }
        let key = reader.bytes(len)?.to_vec();
        if len == 0 {
            self.pmk.clear();
            self.password.clear();
        } else if flags & PASSPHRASE != 0 {
            self.password = key;
        } else {
            self.pmk = key;
        }
        Some(())
    }

    /// `struct brcmf_escan_params_le`
    fn start_scan(&mut self, mut reader: Reader) -> Option<()> {
        const START: u16 = 1;
        const MAX_SSIDS: usize = 16;
        let _version = reader.u32()?;
        let action = reader.u16()?;
        let id = reader.u16()?;
        if action != START {
            self.scan = None;
            return Some(());
        }
        let single = reader.ssid()?;
        // Access point, network type, scan type, probe count and dwell times.
        reader.bytes(6 + 1 + 1 + 4 * 4)?;
        let counts = reader.u32()?;
        let (channels, ssids) = ((counts & 0xffff) as usize, (counts >> 16) as usize);
        let mut wanted = Vec::new();
        if ssids == 0 {
            wanted.push(single);
        } else {
            reader.bytes((channels * 2 + 3) & !3)?;
            for _ in 0..ssids.min(MAX_SSIDS) {
                wanted.push(reader.ssid()?);
            }
        }
        let ssids = wanted
            .into_iter()
            .filter(|ssid| !ssid.is_empty())
            .map(|ssid| Hex(ssid.to_vec()))
            .collect();
        self.scan = Some(id);
        self.requests.push(Request::Scan { ssids });
        Some(())
    }

    /// `struct brcmf_ext_join_params_le`, or `struct brcmf_join_params` without scan parameters.
    fn join(&mut self, data: &[u8], extended: bool) -> Option<()> {
        let mut reader = Reader(data);
        let ssid = reader.ssid()?.to_vec();
        if extended {
            reader.bytes(20)?;
        }
        let bssid = reader
            .array()
            .filter(|bssid: &Mac| *bssid != [0xff; 6] && *bssid != [0; 6]);

        let auth = self.var("wpa_auth");
        let encrypted = self.var("wsec") != 0;
        let credentials = if !encrypted {
            Some((Security::Open, Vec::new()))
        } else if self.var("wsec") & CIPHER_AES == 0 {
            None
        } else if auth & WPA3_AUTH_SAE_PSK != 0 {
            Some((Security::Sae, self.password.clone())).filter(|(_, key)| !key.is_empty())
        } else if auth & (WPA2_AUTH_PSK | WPA2_AUTH_PSK_SHA256) != 0 {
            Some((Security::Psk, self.pmk.clone())).filter(|(_, key)| key.len() == PMK_LEN)
        } else {
            None
        };
        let Some((security, key)) = credentials else {
            // Outdated or enterprise encryption, which the radio is never asked to join.
            self.event(
                EVENT_SET_SSID,
                STATUS_FAIL,
                false,
                bssid.unwrap_or_default(),
                &[],
            );
            return Some(());
        };

        let known = self
            .networks
            .iter()
            .find(|bss| bss.ssid == ssid && bssid.map_or(true, |bssid| bssid == bss.bssid));
        self.link = Link::Joining(known.cloned().unwrap_or(Bss {
            ssid: ssid.clone(),
            bssid: bssid.unwrap_or_default(),
            channel: 1,
            signal: PHY_NOISE as i16,
            security,
        }));
        self.requests.push(Request::Connect {
            ssid: Hex(ssid),
            bssid: bssid.map(|bssid| Hex(bssid.to_vec())),
            security,
            key: Hex(key),
        });
        Some(())
    }

    fn leave(&mut self) {
        if matches!(self.link, Link::Down) {
            return;
        }
        self.requests.push(Request::Disconnect);
        self.lose_link();
    }

    /// Tells the guest that the connection, or the attempt at one, is over.
    fn lose_link(&mut self) {
        match std::mem::replace(&mut self.link, Link::Down) {
            Link::Down => {}
            Link::Joining(bss) => {
                self.event(EVENT_SET_SSID, STATUS_NO_NETWORKS, false, bss.bssid, &[]);
            }
            Link::Up(bss) => self.event(EVENT_LINK, STATUS_SUCCESS, false, bss.bssid, &[]),
        }
    }

    fn finish_scan(&mut self) {
        let Some(id) = self.scan.take() else {
            return;
        };
        let header = |len: usize, count: u16| {
            let mut header = words(&[len as u32 + 12, SCAN_VERSION]);
            header.extend(id.to_le_bytes());
            header.extend(count.to_le_bytes());
            header
        };
        for bss in self.networks.clone() {
            let info = bss.info();
            let data = [header(info.len(), 1), info].concat();
            self.event(EVENT_ESCAN_RESULT, STATUS_PARTIAL, false, bss.bssid, &data);
        }
        self.event(
            EVENT_ESCAN_RESULT,
            STATUS_SUCCESS,
            false,
            [0; 6],
            &header(0, 0),
        );
    }

    /// Applies what the host's radio reports.
    pub fn radio_event(&mut self, event: Event) {
        match event {
            Event::Networks { mut list } => {
                list.sort_by_key(|network| std::cmp::Reverse(network.signal));
                self.networks = list
                    .into_iter()
                    .filter_map(Bss::new)
                    .take(MAX_NETWORKS)
                    .collect();
                self.finish_scan();
            }
            Event::Connected {
                bssid,
                freq,
                signal,
            } => match std::mem::replace(&mut self.link, Link::Down) {
                Link::Joining(mut bss) => {
                    // A guest that chose an access point expects to end up on that one, and does
                    // not need to know about roaming on the host.
                    if bss.bssid == [0; 6] {
                        bss.bssid = bssid.0.try_into().unwrap_or([2, 0, 0, 0, 0, 1]);
                        bss.channel = channel(freq);
                    }
                    bss.signal = signal;
                    let (bssid, open) = (bss.bssid, bss.security == Security::Open);
                    self.link = Link::Up(bss);
                    self.event(EVENT_SET_SSID, STATUS_SUCCESS, false, bssid, &[]);
                    self.event(EVENT_LINK, STATUS_SUCCESS, true, bssid, &[]);
                    if !open {
                        self.event(EVENT_PSK_SUP, STATUS_KEYED, false, bssid, &[]);
                    }
                }
                other => self.link = other,
            },
            Event::Failed { reason } => {
                let Link::Joining(bss) = std::mem::replace(&mut self.link, Link::Down) else {
                    return;
                };
                let bssid = bss.bssid;
                match reason {
                    Failure::Password => {
                        self.event(EVENT_SET_SSID, STATUS_SUCCESS, false, bssid, &[]);
                        self.event(EVENT_PSK_SUP, STATUS_PARTIAL, false, bssid, &[]);
                    }
                    Failure::NotFound => {
                        self.event(EVENT_SET_SSID, STATUS_NO_NETWORKS, false, bssid, &[]);
                    }
                    Failure::Other => {
                        self.event(EVENT_SET_SSID, STATUS_FAIL, false, bssid, &[]);
                    }
                }
            }
            Event::Disconnected => self.lose_link(),
            Event::Signal { signal, mbps } => {
                self.mbps = mbps;
                if let Link::Up(bss) = &mut self.link {
                    bss.signal = signal;
                }
            }
        }
    }

    /// The host process went away: there is no radio until it returns.
    pub fn radio_lost(&mut self) {
        self.networks.clear();
        self.finish_scan();
        self.lose_link();
    }
}

#[cfg(test)]
#[path = "card_tests.rs"]
mod tests;
