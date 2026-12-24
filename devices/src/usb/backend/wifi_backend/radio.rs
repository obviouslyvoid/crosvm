// Copyright 2026 The crosvm Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Messages exchanged with the host process that owns the real Wi-Fi radio.
//!
//! The process listens on a `SOCK_SEQPACKET` Unix socket and the card connects to it. Every packet
//! is one JSON object. Names and keys are hexadecimal, because an SSID is not necessarily text.

use std::fmt;

use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;

/// Largest message accepted from the host process.
pub const MAX_MESSAGE_SIZE: usize = 128 * 1024;

/// Bytes written as a hexadecimal string.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Hex(pub Vec<u8>);

impl fmt::Debug for Hex {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{self:?}"))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(serde::de::Error::custom("expected a hexadecimal string"));
        }
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(serde::de::Error::custom))
            .collect::<Result<_, _>>()
            .map(Hex)
    }
}

/// How a network authenticates its clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Open,
    /// WPA2 with a password.
    Psk,
    /// WPA3 with a password.
    Sae,
    /// Accepts both WPA2 and WPA3 clients.
    PskSae,
    /// Listed so the guest shows it, but it cannot be joined through this card.
    Enterprise,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Network {
    pub ssid: Hex,
    /// MAC address of the access point, 6 bytes.
    pub bssid: Hex,
    /// Channel center frequency in MHz.
    pub freq: u32,
    /// Signal strength in dBm.
    pub signal: i16,
    pub security: Security,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Password,
    NotFound,
    Other,
}

/// Card to host.
#[derive(Clone, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// The address the guest uses from now on. Sent first on every connection.
    Mac {
        address: Hex,
    },
    /// Look for networks. `ssids` names hidden networks to probe for.
    Scan {
        ssids: Vec<Hex>,
    },
    /// Join a network. `key` is empty for open networks, the 32-byte pairwise master key for
    /// `psk`, and the password itself for `sae`.
    Connect {
        ssid: Hex,
        #[serde(skip_serializing_if = "Option::is_none")]
        bssid: Option<Hex>,
        security: Security,
        key: Hex,
    },
    Disconnect,
}

// Requests can carry credentials, so logging one must not reveal more than its kind.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Request::Mac { .. } => "Mac",
            Request::Scan { .. } => "Scan",
            Request::Connect { .. } => "Connect",
            Request::Disconnect => "Disconnect",
        })
    }
}

/// Host to card.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Event {
    /// The result of a scan. Replaces every earlier result.
    Networks { list: Vec<Network> },
    /// The requested network was joined.
    Connected { bssid: Hex, freq: u32, signal: i16 },
    /// The requested network could not be joined.
    Failed { reason: Failure },
    /// The connection was lost and the host stopped trying to restore it.
    Disconnected,
    /// Current state of the connection. `mbps` is the link speed.
    Signal {
        signal: i16,
        #[serde(default)]
        mbps: u32,
    },
}
