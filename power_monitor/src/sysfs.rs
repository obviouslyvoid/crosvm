// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A power-monitor backend that reads the host's `/sys/class/power_supply`, for a battery device
//! on a host with no ChromeOS powerd (an Android phone, or a plain Linux box). Generic: it uses
//! only the standard Linux power_supply sysfs class, nothing device- or guest-specific. The monitor
//! re-reads on a periodic timer; the kernel's power_supply uevents would be lower latency, but a
//! battery's state changes slowly and polling keeps the backend simple.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::SystemTime;

use base::AsRawDescriptor;
use base::RawDescriptor;
use base::ReadNotifier;
use base::Timer;
use base::TimerTrait;

use crate::BatteryData;
use crate::BatteryStatus;
use crate::PowerClient;
use crate::PowerData;
use crate::PowerMonitor;

const SYSFS_POWER_SUPPLY: &str = "/sys/class/power_supply";
const POLL_INTERVAL: Duration = Duration::from_secs(2);

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_u32(dir: &Path, name: &str) -> Option<u32> {
    read_trimmed(&dir.join(name))?.parse().ok()
}

fn read_i64(dir: &Path, name: &str) -> Option<i64> {
    read_trimmed(&dir.join(name))?.parse().ok()
}

/// The system battery (the first supply of type "Battery" that is not a peripheral's own, so a
/// stylus or headset battery is skipped, with the name "battery" preferred: it is what Android
/// phones call theirs, and directory order is arbitrary) and every mains/USB/wireless supply, whose `online` tells
/// whether external power is attached.
fn find_supplies(root: &Path) -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut battery: Option<PathBuf> = None;
    let mut external = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            match read_trimmed(&dir.join("type")).unwrap_or_default().as_str() {
                "Battery" => {
                    let scope = read_trimmed(&dir.join("scope")).unwrap_or_default();
                    if scope != "Device" && (battery.is_none() || dir.ends_with("battery")) {
                        battery = Some(dir);
                    }
                }
                "Mains" | "USB" | "USB_PD" | "USB_PD_DRP" | "Wireless" | "BrickID" => {
                    external.push(dir)
                }
                _ => {}
            }
        }
    }
    (battery, external)
}

/// `None` when there is a battery but its charge level cannot be read right now: reporting a made-up
/// level instead (0 % above all) could make the guest shut itself down.
fn read_power_data(battery: &Option<PathBuf>, external: &[PathBuf]) -> Option<PowerData> {
    let ac_online = external
        .iter()
        .any(|dir| read_u32(dir, "online") == Some(1));
    let Some(dir) = battery
        .as_ref()
        .filter(|dir| read_u32(dir, "present") != Some(0))
    else {
        return Some(PowerData {
            ac_online,
            battery: None,
        });
    };
    let percent = read_u32(dir, "capacity")?.min(100);
    let battery = {
        let status = match read_trimmed(&dir.join("status"))
            .unwrap_or_default()
            .as_str()
        {
            "Charging" => BatteryStatus::Charging,
            "Discharging" => BatteryStatus::Discharging,
            "Not charging" => BatteryStatus::NotCharging,
            "Full" => BatteryStatus::Full,
            _ => BatteryStatus::Unknown,
        };
        Some(BatteryData {
            status,
            percent,
            // sysfs reports microvolts and microamps, the units PowerData wants.
            voltage: read_u32(dir, "voltage_now").unwrap_or(0),
            // current_now is signed (negative while discharging) but PowerData::current is
            // unsigned, so report its magnitude; the guest derives direction from `status`.
            current: read_i64(dir, "current_now")
                .map(|c| c.unsigned_abs() as u32)
                .unwrap_or(0),
            charge_counter: read_u32(dir, "charge_counter").unwrap_or(0),
            charge_full_design: read_u32(dir, "charge_full_design").unwrap_or(0),
            // Never substitute the cutoff or charging limit for nominal voltage.
            voltage_design: read_u32(dir, "voltage_design")
                .filter(|v| *v > 0)
                .or_else(|| read_u32(dir, "voltage_nominal"))
                .unwrap_or(0),
            charge_full: read_u32(dir, "charge_full")
                .or_else(|| read_u32(dir, "charge_full_design"))
                .unwrap_or(0),
            temperature: read_i64(dir, "temp").and_then(|t| i32::try_from(t).ok()),
            cycle_count: read_u32(dir, "cycle_count").unwrap_or(0),
        })
    };
    Some(PowerData { ac_online, battery })
}

/// One-shot reader for the battery device's initial value.
pub struct SysfsClient {
    battery: Option<PathBuf>,
    external: Vec<PathBuf>,
    last_request: Option<SystemTime>,
}

impl SysfsClient {
    pub fn connect() -> std::result::Result<Box<dyn PowerClient>, Box<dyn Error>> {
        let (battery, external) = find_supplies(Path::new(SYSFS_POWER_SUPPLY));
        Ok(Box::new(SysfsClient {
            battery,
            external,
            last_request: None,
        }))
    }
}

impl PowerClient for SysfsClient {
    fn get_power_data(&mut self) -> std::result::Result<PowerData, Box<dyn Error>> {
        self.last_request = Some(SystemTime::now());
        read_power_data(&self.battery, &self.external)
            .ok_or_else(|| "the battery's charge level cannot be read".into())
    }

    fn last_request_timestamp(&self) -> Option<SystemTime> {
        self.last_request
    }
}

/// Periodic monitor: its timer fd signals the battery device's worker, which then calls
/// `read_message` to pick up the latest state.
pub struct SysfsMonitor {
    timer: Timer,
    battery: Option<PathBuf>,
    external: Vec<PathBuf>,
}

impl SysfsMonitor {
    pub fn connect() -> std::result::Result<Box<dyn PowerMonitor>, Box<dyn Error>> {
        let mut timer = Timer::new()?;
        timer.reset_repeating(POLL_INTERVAL)?;
        let (battery, external) = find_supplies(Path::new(SYSFS_POWER_SUPPLY));
        Ok(Box::new(SysfsMonitor {
            timer,
            battery,
            external,
        }))
    }
}

impl PowerMonitor for SysfsMonitor {
    fn read_message(&mut self) -> std::result::Result<Option<PowerData>, Box<dyn Error>> {
        // Consume the expired timer so its fd stops signalling, then re-scan (a supply can appear
        // or vanish) and read.
        self.timer.mark_waited()?;
        let (battery, external) = find_supplies(Path::new(SYSFS_POWER_SUPPLY));
        self.battery = battery;
        self.external = external;
        Ok(read_power_data(&self.battery, &self.external))
    }
}

impl AsRawDescriptor for SysfsMonitor {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.timer.as_raw_descriptor()
    }
}

impl ReadNotifier for SysfsMonitor {
    fn get_read_notifier(&self) -> &dyn AsRawDescriptor {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supply(root: &Path, name: &str, files: &[(&str, &str)]) {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        for (file, value) in files {
            fs::write(dir.join(file), format!("{value}\n")).unwrap();
        }
    }

    #[test]
    fn reads_the_phone_battery() {
        let root = tempfile::tempdir().unwrap();
        supply(root.path(), "a-fuelgauge", &[("type", "Battery")]);
        supply(
            root.path(),
            "stylus",
            &[("type", "Battery"), ("scope", "Device")],
        );
        supply(root.path(), "usb", &[("type", "USB"), ("online", "1")]);
        supply(
            root.path(),
            "battery",
            &[
                ("type", "Battery"),
                ("present", "1"),
                ("status", "Full"),
                ("capacity", "99"),
                ("current_now", "-5468"),
                ("temp", "-15"),
            ],
        );
        let (battery, external) = find_supplies(root.path());
        assert!(battery.as_ref().unwrap().ends_with("battery"));
        let data = read_power_data(&battery, &external).unwrap();
        assert!(data.ac_online);
        let data = data.battery.unwrap();
        assert!(matches!(data.status, BatteryStatus::Full));
        assert_eq!(data.percent, 99);
        assert_eq!(data.current, 5468);
        assert_eq!(data.temperature, Some(-15));
    }

    #[test]
    fn an_unreadable_level_is_not_an_empty_battery() {
        let root = tempfile::tempdir().unwrap();
        supply(
            root.path(),
            "battery",
            &[("type", "Battery"), ("status", "Discharging")],
        );
        let (battery, external) = find_supplies(root.path());
        assert!(read_power_data(&battery, &external).is_none());
    }

    #[test]
    fn a_host_without_a_battery() {
        let root = tempfile::tempdir().unwrap();
        let (battery, external) = find_supplies(root.path());
        assert!(read_power_data(&battery, &external)
            .unwrap()
            .battery
            .is_none());
    }
}
