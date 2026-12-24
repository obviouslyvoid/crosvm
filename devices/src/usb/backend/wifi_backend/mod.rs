// Copyright 2026 The crosvm Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A virtual USB Wi-Fi card.
//!
//! The guest sees a Broadcom FullMAC adapter, so an unmodified Linux guest drives it with its own
//! `brcmfmac` driver and lists and joins networks itself. The radio is not emulated: a process on
//! the host scans and associates on the card's behalf (see [`radio`]), and Ethernet frames go
//! through a TAP interface.

mod card;
mod device;
mod radio;

pub use device::UsbWifiConfig;
pub(super) use device::WifiDevice;
