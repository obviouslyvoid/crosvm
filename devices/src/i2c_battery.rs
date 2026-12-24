// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The host's battery as a Smart Battery (SBS 1.1) on a Synopsys DesignWare I2C controller.
//!
//! The goldfish battery (`crate::bat`) needs a driver that general-purpose Linux distributions do
//! not build. Both halves of this one do have a stock driver there (`i2c-designware-platform` and
//! `sbs-battery`), bound through the device tree.
//!
//! The controller is modelled as far as a driver in master mode can tell: a transfer happens
//! synchronously, at the `DATA_CMD` write that asks for it, so the transmit FIFO is always empty
//! and the bus never busy. The bus has one target, the battery at address 0x0b.
//!
//! The interrupt is an edge, like that of the other aarch64 platform devices, although the real
//! controller has a level output: it is sent for every enabled status bit that becomes set, and
//! whenever the guest enables bits that already are. The driver reads the whole status in its
//! handler, so an edge that arrives while the handler runs is all it takes not to lose anything.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Context;
use base::error;
use base::warn;
use base::Event;
use base::EventToken;
use base::WaitContext;
use base::WorkerThread;
use power_monitor::BatteryData;
use power_monitor::BatteryStatus;
use power_monitor::CreatePowerClientFn;
use power_monitor::CreatePowerMonitorFn;
use power_monitor::PowerData;
use serde::Deserialize;
use serde::Serialize;
use snapshot::AnySnapshot;
use sync::Mutex;

use crate::pci::CrosvmDeviceId;
use crate::BusAccessInfo;
use crate::BusDevice;
use crate::DeviceId;
use crate::IrqEdgeEvent;
use crate::Suspendable;

/// Size of the controller's register window.
pub const I2C_BATTERY_MMIO_SIZE: u64 = 0x1000;
/// I2C address of the battery, fixed by the Smart Battery specification.
pub const SBS_BATTERY_ADDR: u32 = 0x0b;

// Controller registers.
const IC_CON: u64 = 0x00;
const IC_TAR: u64 = 0x04;
const IC_DATA_CMD: u64 = 0x10;
const IC_INTR_STAT: u64 = 0x2c;
const IC_INTR_MASK: u64 = 0x30;
const IC_RAW_INTR_STAT: u64 = 0x34;
const IC_RX_TL: u64 = 0x38;
const IC_CLR_INTR: u64 = 0x40;
const IC_CLR_RX_OVER: u64 = 0x48;
const IC_CLR_TX_ABRT: u64 = 0x54;
const IC_CLR_STOP_DET: u64 = 0x60;
const IC_ENABLE: u64 = 0x6c;
const IC_STATUS: u64 = 0x70;
const IC_TXFLR: u64 = 0x74;
const IC_RXFLR: u64 = 0x78;
const IC_TX_ABRT_SOURCE: u64 = 0x80;
const IC_ENABLE_STATUS: u64 = 0x9c;
const IC_COMP_PARAM_1: u64 = 0xf4;
const IC_COMP_VERSION: u64 = 0xf8;
const IC_COMP_TYPE: u64 = 0xfc;

/// Registers that only hold what the driver put there: bus timings, thresholds and the like.
const PLAIN_REGS: usize = 0x100 / 4;

const FIFO_DEPTH: usize = 64;
/// Transmit and receive FIFO depths, each less one.
const COMP_PARAM_1: u32 = ((FIFO_DEPTH as u32 - 1) << 16) | ((FIFO_DEPTH as u32 - 1) << 8);
const COMP_TYPE: u32 = 0x4457_0140;

const CON_RESET: u32 = 0x7f;
const TAR_ADDR_MASK: u32 = 0x3ff;
const TAR_SPECIAL_OR_10BIT: u32 = (1 << 11) | (1 << 12);

const CMD_READ: u32 = 1 << 8;
const CMD_STOP: u32 = 1 << 9;
const CMD_RESTART: u32 = 1 << 10;

const INTR_RX_OVER: u32 = 1 << 1;
const INTR_RX_FULL: u32 = 1 << 2;
const INTR_TX_EMPTY: u32 = 1 << 4;
const INTR_TX_ABRT: u32 = 1 << 6;
const INTR_STOP_DET: u32 = 1 << 9;

const STATUS_TX_NOT_FULL: u32 = 1 << 1;
const STATUS_TX_EMPTY: u32 = 1 << 2;
const STATUS_RX_NOT_EMPTY: u32 = 1 << 3;

const ABRT_7B_ADDR_NOACK: u32 = 1 << 0;

// Smart Battery commands.
const SBS_BATTERY_MODE: u8 = 0x03;
const SBS_TEMPERATURE: u8 = 0x08;
const SBS_VOLTAGE: u8 = 0x09;
const SBS_CURRENT: u8 = 0x0a;
const SBS_AVERAGE_CURRENT: u8 = 0x0b;
const SBS_MAX_ERROR: u8 = 0x0c;
const SBS_RELATIVE_CHARGE: u8 = 0x0d;
const SBS_ABSOLUTE_CHARGE: u8 = 0x0e;
const SBS_REMAINING_CAPACITY: u8 = 0x0f;
const SBS_FULL_CHARGE_CAPACITY: u8 = 0x10;
const SBS_RUN_TIME_TO_EMPTY: u8 = 0x11;
const SBS_AVERAGE_TIME_TO_EMPTY: u8 = 0x12;
const SBS_AVERAGE_TIME_TO_FULL: u8 = 0x13;
const SBS_BATTERY_STATUS: u8 = 0x16;
const SBS_CYCLE_COUNT: u8 = 0x17;
const SBS_DESIGN_CAPACITY: u8 = 0x18;
const SBS_DESIGN_VOLTAGE: u8 = 0x19;
const SBS_SPECIFICATION_INFO: u8 = 0x1a;
const SBS_MANUFACTURER_NAME: u8 = 0x20;
const SBS_DEVICE_NAME: u8 = 0x21;
const SBS_DEVICE_CHEMISTRY: u8 = 0x22;
const SBS_MANUFACTURER_DATA: u8 = 0x23;

/// BatteryMode: capacities are in units of 10 mWh rather than mAh.
const MODE_CAPACITY_IN_WATTS: u16 = 1 << 15;
/// Version 1.1 without packet error checking, revision 1.
const SPECIFICATION_1_1: u16 = 0x0021;
/// "No such time", for the time to empty of a battery that is charging and the reverse.
const TIME_UNKNOWN: u16 = 0xffff;

const STATUS_FULLY_DISCHARGED: u16 = 1 << 4;
const STATUS_FULLY_CHARGED: u16 = 1 << 5;
const STATUS_DISCHARGING: u16 = 1 << 6;
const STATUS_INITIALIZED: u16 = 1 << 7;

/// Nominal voltage of a lithium-ion cell. Only for a host that does not report its battery's
/// design voltage, which the guest needs to turn charge into energy.
const TYPICAL_CELL_MILLIVOLTS: u32 = 3850;
/// A battery model without a full charge reported by the host still needs one for its percentage
/// to mean anything to the guest.
const PLACEHOLDER_FULL_MAH: u32 = 1000;

/// How many readings the charger's state may be held back while the battery's still contradicts it.
const MAX_SETTLE_READINGS: u32 = 2;

fn clamp_u16(value: u32) -> u16 {
    value.min(u16::MAX as u32) as u16
}

/// The battery as the Smart Battery command set describes it.
struct SmartBattery<'a>(&'a BatteryData);

impl SmartBattery<'_> {
    /// In mA, positive while charging. The direction follows the reported status: a guest that sees
    /// no current, or one the other way, overrides the status with it.
    fn current(&self) -> i16 {
        let magnitude = (self.0.current / 1000).clamp(1, i16::MAX as u32) as i16;
        match self.0.status {
            BatteryStatus::Charging => magnitude,
            BatteryStatus::Discharging => -magnitude,
            BatteryStatus::Unknown | BatteryStatus::NotCharging | BatteryStatus::Full => 0,
        }
    }

    fn full_mah(&self) -> u32 {
        [self.0.charge_full, self.0.charge_full_design]
            .into_iter()
            .map(|uah| uah / 1000)
            .find(|mah| *mah > 0)
            .unwrap_or(PLACEHOLDER_FULL_MAH)
    }

    fn design_mah(&self) -> u32 {
        match self.0.charge_full_design / 1000 {
            0 => self.full_mah(),
            mah => mah,
        }
    }

    fn remaining_mah(&self) -> u32 {
        let full = self.full_mah();
        match self.0.charge_counter / 1000 {
            0 => full * self.0.percent / 100,
            // Some fuel gauges count a little past what they call full.
            mah => mah.min(full),
        }
    }

    fn design_millivolts(&self) -> u32 {
        match self.0.voltage_design / 1000 {
            0 => TYPICAL_CELL_MILLIVOLTS,
            mv => mv,
        }
    }

    /// A capacity in the unit the guest selected in BatteryMode.
    fn capacity(&self, mah: u32, mode: u16) -> u16 {
        if mode & MODE_CAPACITY_IN_WATTS != 0 {
            clamp_u16((mah as u64 * self.design_millivolts() as u64 / 10_000) as u32)
        } else {
            clamp_u16(mah)
        }
    }

    /// Minutes until `mah` have flowed at the present current.
    fn minutes(&self, mah: u32) -> u16 {
        match self.current().unsigned_abs() as u32 {
            0 => TIME_UNKNOWN,
            ma => (mah * 60 / ma).min(TIME_UNKNOWN as u32 - 1) as u16,
        }
    }

    fn status(&self) -> u16 {
        let mut status = STATUS_INITIALIZED;
        match self.0.status {
            BatteryStatus::Discharging => status |= STATUS_DISCHARGING,
            BatteryStatus::Full => status |= STATUS_FULLY_CHARGED,
            _ => {}
        }
        if self.0.percent == 0 {
            status |= STATUS_FULLY_DISCHARGED;
        }
        status
    }

    fn word(&self, command: u8, mode: u16) -> u16 {
        match command {
            SBS_BATTERY_MODE => mode,
            // In 0.1 K; a host that reports none gets 25 degrees Celsius.
            SBS_TEMPERATURE => (self.0.temperature.unwrap_or(250) + 2731).clamp(0, 0xffff) as u16,
            SBS_VOLTAGE => clamp_u16(self.0.voltage / 1000),
            SBS_CURRENT | SBS_AVERAGE_CURRENT => self.current() as u16,
            SBS_MAX_ERROR => 1,
            SBS_RELATIVE_CHARGE | SBS_ABSOLUTE_CHARGE => clamp_u16(self.0.percent),
            SBS_REMAINING_CAPACITY => self.capacity(self.remaining_mah(), mode),
            SBS_FULL_CHARGE_CAPACITY => self.capacity(self.full_mah(), mode),
            SBS_DESIGN_CAPACITY => self.capacity(self.design_mah(), mode),
            SBS_RUN_TIME_TO_EMPTY | SBS_AVERAGE_TIME_TO_EMPTY if self.current() < 0 => {
                self.minutes(self.remaining_mah())
            }
            SBS_AVERAGE_TIME_TO_FULL if self.current() > 0 => {
                self.minutes(self.full_mah() - self.remaining_mah())
            }
            SBS_RUN_TIME_TO_EMPTY | SBS_AVERAGE_TIME_TO_EMPTY | SBS_AVERAGE_TIME_TO_FULL => {
                TIME_UNKNOWN
            }
            SBS_BATTERY_STATUS => self.status(),
            SBS_CYCLE_COUNT => clamp_u16(self.0.cycle_count),
            SBS_DESIGN_VOLTAGE => clamp_u16(self.design_millivolts()),
            SBS_SPECIFICATION_INFO => SPECIFICATION_1_1,
            _ => 0,
        }
    }

    /// What the battery sends back for `command`: a word, low byte first, or a counted string.
    fn response(&self, command: u8, mode: u16) -> VecDeque<u8> {
        let string: &[u8] = match command {
            SBS_MANUFACTURER_NAME => b"crosvm",
            SBS_DEVICE_NAME => b"Host battery",
            SBS_DEVICE_CHEMISTRY => b"LION",
            // A block may not be empty.
            SBS_MANUFACTURER_DATA => &[0],
            _ => return self.word(command, mode).to_le_bytes().into(),
        };
        std::iter::once(string.len() as u8)
            .chain(string.iter().copied())
            .collect()
    }
}

/// The transfer in progress, from its first byte to its stop condition.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Transfer {
    command: Option<u8>,
    written: Vec<u8>,
    response: Option<VecDeque<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Regs {
    plain: Vec<u32>,
    intr_mask: u32,
    /// RX_OVER, TX_ABRT and STOP_DET, which stay set until the guest clears them.
    latched: u32,
    abort_source: u32,
    enabled: bool,
    rx: VecDeque<u8>,
    transfer: Transfer,
    battery_mode: u16,
    /// The enabled interrupt status the guest was last told about.
    signalled: u32,
}

impl Default for Regs {
    fn default() -> Self {
        let mut plain = vec![0; PLAIN_REGS];
        plain[(IC_CON / 4) as usize] = CON_RESET;
        Regs {
            plain,
            intr_mask: 0,
            latched: 0,
            abort_source: 0,
            enabled: false,
            rx: VecDeque::new(),
            transfer: Transfer::default(),
            battery_mode: 0,
            signalled: 0,
        }
    }
}

impl Regs {
    fn plain(&self, offset: u64) -> u32 {
        self.plain.get((offset / 4) as usize).copied().unwrap_or(0)
    }

    fn raw_status(&self) -> u32 {
        let mut raw = self.latched;
        if self.rx.len() > self.plain(IC_RX_TL) as usize {
            raw |= INTR_RX_FULL;
        }
        if self.enabled {
            raw |= INTR_TX_EMPTY;
        }
        raw
    }

    fn read(&mut self, offset: u64) -> u32 {
        match offset {
            IC_DATA_CMD => self.rx.pop_front().unwrap_or(0) as u32,
            IC_INTR_STAT => self.raw_status() & self.intr_mask,
            IC_INTR_MASK => self.intr_mask,
            IC_RAW_INTR_STAT => self.raw_status(),
            IC_CLR_INTR => {
                self.latched = 0;
                self.abort_source = 0;
                0
            }
            IC_CLR_RX_OVER => {
                self.latched &= !INTR_RX_OVER;
                0
            }
            IC_CLR_TX_ABRT => {
                self.latched &= !INTR_TX_ABRT;
                self.abort_source = 0;
                0
            }
            IC_CLR_STOP_DET => {
                self.latched &= !INTR_STOP_DET;
                0
            }
            IC_ENABLE | IC_ENABLE_STATUS => self.enabled as u32,
            IC_STATUS => {
                let mut status = STATUS_TX_NOT_FULL | STATUS_TX_EMPTY;
                if !self.rx.is_empty() {
                    status |= STATUS_RX_NOT_EMPTY;
                }
                status
            }
            IC_TXFLR => 0,
            IC_RXFLR => self.rx.len() as u32,
            IC_TX_ABRT_SOURCE => self.abort_source,
            IC_COMP_PARAM_1 => COMP_PARAM_1,
            IC_COMP_VERSION => 0,
            IC_COMP_TYPE => COMP_TYPE,
            _ => self.plain(offset),
        }
    }

    fn write(&mut self, offset: u64, value: u32, battery: Option<&BatteryData>) {
        match offset {
            IC_DATA_CMD => self.data_cmd(value, battery),
            IC_INTR_MASK => {
                self.intr_mask = value;
                // Whatever is pending now is news to a guest that just enabled it.
                self.signalled = 0;
            }
            IC_ENABLE => {
                self.enabled = value & 1 != 0;
                if !self.enabled {
                    self.latched = 0;
                    self.abort_source = 0;
                    self.rx.clear();
                    self.transfer = Transfer::default();
                }
            }
            _ => {
                if let Some(reg) = self.plain.get_mut((offset / 4) as usize) {
                    *reg = value;
                }
            }
        }
    }

    /// One byte on the bus, in the direction the guest asks for.
    fn data_cmd(&mut self, value: u32, battery: Option<&BatteryData>) {
        // After an abort the controller discards everything until the guest has acknowledged it.
        if !self.enabled || self.latched & INTR_TX_ABRT != 0 {
            return;
        }
        let tar = self.plain(IC_TAR);
        let addressed = tar & TAR_SPECIAL_OR_10BIT == 0 && tar & TAR_ADDR_MASK == SBS_BATTERY_ADDR;
        let Some(battery) = battery.filter(|_| addressed) else {
            self.latched |= INTR_TX_ABRT;
            self.abort_source = ABRT_7B_ADDR_NOACK;
            self.transfer = Transfer::default();
            return;
        };

        if value & CMD_READ != 0 {
            let transfer = &mut self.transfer;
            let mode = self.battery_mode;
            let byte = transfer
                .response
                .get_or_insert_with(|| match transfer.command {
                    Some(command) => SmartBattery(battery).response(command, mode),
                    None => VecDeque::new(),
                })
                .pop_front()
                .unwrap_or(0xff);
            if self.rx.len() < FIFO_DEPTH {
                self.rx.push_back(byte);
            } else {
                self.latched |= INTR_RX_OVER;
            }
        } else {
            if value & CMD_RESTART != 0 {
                self.transfer = Transfer::default();
            }
            match self.transfer.command {
                None => self.transfer.command = Some(value as u8),
                // Only words can be written.
                Some(_) if self.transfer.written.len() < 2 => {
                    self.transfer.written.push(value as u8)
                }
                Some(_) => {}
            }
        }

        if value & CMD_STOP != 0 {
            let transfer = std::mem::take(&mut self.transfer);
            if let (Some(SBS_BATTERY_MODE), [low, high]) = (transfer.command, &transfer.written[..])
            {
                self.battery_mode = u16::from_le_bytes([*low, *high]);
            }
            self.latched |= INTR_STOP_DET;
        }
    }

    /// Whether an interrupt is due after an access.
    fn take_interrupt(&mut self) -> bool {
        let status = self.raw_status() & self.intr_mask;
        let due = status & !self.signalled != 0;
        self.signalled = status;
        due
    }
}

/// Told whenever the host's charger is connected or disconnected.
pub type ChargerChanged = Box<dyn Fn(bool) + Send>;

/// Whether the battery says the opposite of the charger, as it does for a moment after a change.
fn contradicts(data: &PowerData) -> bool {
    match data.battery.as_ref().map(|battery| battery.status) {
        Some(BatteryStatus::Discharging) => data.ac_online,
        Some(BatteryStatus::Charging) => !data.ac_online,
        _ => false,
    }
}

#[derive(EventToken)]
enum Token {
    Monitor,
    Kill,
}

fn run_monitor(
    create_monitor: &dyn CreatePowerMonitorFn,
    battery: &Mutex<Option<BatteryData>>,
    charger_online: &AtomicBool,
    charger_changed: &ChargerChanged,
    kill_evt: Event,
) -> anyhow::Result<()> {
    let mut monitor =
        create_monitor().map_err(|e| anyhow::anyhow!("failed to create power monitor: {e}"))?;
    let wait_ctx: WaitContext<Token> = WaitContext::build_with(&[
        (monitor.get_read_notifier(), Token::Monitor),
        (&kill_evt, Token::Kill),
    ])
    .context("failed to build WaitContext")?;
    let mut held_back = 0;

    loop {
        for event in wait_ctx.wait().context("failed to wait")?.iter() {
            match event.token {
                Token::Kill => return Ok(()),
                Token::Monitor => {
                    let data = match monitor.read_message() {
                        Ok(Some(data)) => data,
                        Ok(None) => continue,
                        Err(e) => return Err(anyhow::anyhow!("failed to read power data: {e}")),
                    };
                    // The last good reading stays: a battery that comes and goes is worse for the
                    // guest than one that is a little out of date.
                    if data.battery.is_some() {
                        *battery.lock() = data.battery;
                    }
                    // The guest re-reads the battery when the charger changes, and otherwise only
                    // every half a minute or so. Give the battery the chance to have caught up.
                    if data.ac_online == charger_online.load(Ordering::Relaxed) {
                        held_back = 0;
                    } else if contradicts(&data) && held_back < MAX_SETTLE_READINGS {
                        held_back += 1;
                    } else {
                        held_back = 0;
                        charger_online.store(data.ac_online, Ordering::Relaxed);
                        charger_changed(data.ac_online);
                    }
                }
            }
        }
    }
}

/// The I2C controller with the battery on it.
pub struct I2cBattery {
    regs: Regs,
    irq: IrqEdgeEvent,
    battery: Arc<Mutex<Option<BatteryData>>>,
    charger_online: Arc<AtomicBool>,
    charger_changed: Arc<Mutex<ChargerChanged>>,
    create_monitor: Arc<Mutex<Box<dyn CreatePowerMonitorFn>>>,
    /// Runs once the guest has talked to the battery: a guest without the drivers costs nothing.
    monitor: Option<WorkerThread<()>>,
    in_use: Arc<AtomicBool>,
}

impl I2cBattery {
    /// * `irq` - the controller's edge-triggered interrupt.
    /// * `create_client` - reads the state the battery starts with. A host without a battery leaves
    ///   the bus empty.
    /// * `create_monitor` - keeps it up to date from then on.
    /// * `charger_changed` - called with the charger's state, at once and on every change.
    pub fn new(
        irq: IrqEdgeEvent,
        create_client: &dyn CreatePowerClientFn,
        create_monitor: Box<dyn CreatePowerMonitorFn>,
        charger_changed: ChargerChanged,
    ) -> I2cBattery {
        let data = create_client()
            .and_then(|mut client| client.get_power_data())
            .unwrap_or_else(|e| {
                warn!("i2c battery: cannot read the host's battery: {e}");
                PowerData {
                    ac_online: true,
                    battery: None,
                }
            });
        charger_changed(data.ac_online);
        I2cBattery {
            regs: Regs::default(),
            irq,
            battery: Arc::new(Mutex::new(data.battery)),
            charger_online: Arc::new(AtomicBool::new(data.ac_online)),
            charger_changed: Arc::new(Mutex::new(charger_changed)),
            create_monitor: Arc::new(Mutex::new(create_monitor)),
            monitor: None,
            in_use: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Set once the guest has read the battery, that is once it has a driver for it.
    pub fn in_use(&self) -> Arc<AtomicBool> {
        self.in_use.clone()
    }

    fn start_monitor(&mut self) {
        if self.monitor.is_some() {
            return;
        }
        let battery = self.battery.clone();
        let charger_online = self.charger_online.clone();
        let charger_changed = self.charger_changed.clone();
        let create_monitor = self.create_monitor.clone();
        self.monitor = Some(WorkerThread::start("i2c_battery", move |kill_evt| {
            if let Err(e) = run_monitor(
                &**create_monitor.lock(),
                &battery,
                &charger_online,
                &charger_changed.lock(),
                kill_evt,
            ) {
                error!("i2c battery: no longer updated: {e:#}");
            }
        }));
    }

    fn signal(&mut self) {
        if self.regs.take_interrupt() {
            if let Err(e) = self.irq.trigger() {
                error!("i2c battery: failed to trigger the interrupt: {e}");
            }
        }
    }
}

impl BusDevice for I2cBattery {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::I2cBattery.into()
    }

    fn debug_label(&self) -> String {
        "I2cBattery".to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let value = self.regs.read(info.offset & !3).to_le_bytes();
        let skip = (info.offset & 3) as usize;
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = value.get(skip + i).copied().unwrap_or(0);
        }
        self.signal();
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        if info.offset & 3 != 0 {
            warn!("i2c battery: unaligned write at {:#x}", info.offset);
            return;
        }
        let mut value = [0; 4];
        let len = data.len().min(value.len());
        value[..len].copy_from_slice(&data[..len]);
        let value = u32::from_le_bytes(value);

        let battery = *self.battery.lock();
        self.regs.write(info.offset, value, battery.as_ref());
        if info.offset == IC_DATA_CMD && self.regs.transfer.response.is_some() {
            self.in_use.store(true, Ordering::Relaxed);
            self.start_monitor();
        }
        self.signal();
    }
}

impl Suspendable for I2cBattery {
    fn sleep(&mut self) -> anyhow::Result<()> {
        if let Some(monitor) = self.monitor.take() {
            monitor.stop();
        }
        Ok(())
    }

    fn wake(&mut self) -> anyhow::Result<()> {
        if self.in_use.load(Ordering::Relaxed) {
            self.start_monitor();
        }
        Ok(())
    }

    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any((&self.regs, self.in_use.load(Ordering::Relaxed)))
            .context("failed to snapshot I2cBattery")
    }

    fn restore(&mut self, data: AnySnapshot) -> anyhow::Result<()> {
        let (regs, in_use): (Regs, bool) =
            AnySnapshot::from_any(data).context("failed to deserialize I2cBattery")?;
        self.regs = regs;
        self.in_use.store(in_use, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::time::Duration;
    use std::time::SystemTime;

    use base::AsRawDescriptor;
    use base::EventExt;
    use base::EventWaitResult;
    use base::RawDescriptor;
    use base::ReadNotifier;
    use power_monitor::PowerClient;
    use power_monitor::PowerMonitor;

    use super::*;
    use crate::suspendable_tests;

    const MASTER_MASK: u32 = INTR_RX_FULL | INTR_TX_ABRT | INTR_STOP_DET | INTR_TX_EMPTY;

    fn phone(status: BatteryStatus) -> BatteryData {
        BatteryData {
            status,
            percent: 60,
            voltage: 4_012_000,
            current: 1_500_000,
            charge_counter: 2_820_000,
            charge_full: 4_700_000,
            charge_full_design: 4_700_000,
            voltage_design: 0,
            temperature: Some(338),
            cycle_count: 7,
        }
    }

    struct Fixed(Option<BatteryData>);

    impl PowerClient for Fixed {
        fn get_power_data(&mut self) -> Result<PowerData, Box<dyn Error>> {
            Ok(PowerData {
                ac_online: false,
                battery: self.0,
            })
        }

        fn last_request_timestamp(&self) -> Option<SystemTime> {
            None
        }
    }

    /// Yields the readings the test puts in, one per signal of the event.
    struct Scripted(Event, Arc<Mutex<VecDeque<PowerData>>>);

    impl PowerMonitor for Scripted {
        fn read_message(&mut self) -> Result<Option<PowerData>, Box<dyn Error>> {
            let next = self.1.lock().pop_front();
            if self.1.lock().is_empty() {
                self.0.reset()?;
            }
            Ok(next)
        }
    }

    impl ReadNotifier for Scripted {
        fn get_read_notifier(&self) -> &dyn AsRawDescriptor {
            self
        }
    }

    impl AsRawDescriptor for Scripted {
        fn as_raw_descriptor(&self) -> RawDescriptor {
            self.0.as_raw_descriptor()
        }
    }

    fn device(battery: Option<BatteryData>) -> I2cBattery {
        I2cBattery::new(
            IrqEdgeEvent::new().unwrap(),
            &move || Ok(Box::new(Fixed(battery)) as Box<dyn PowerClient>),
            Box::new(|| Err("no monitor in this test".into())),
            Box::new(|_| {}),
        )
    }

    fn info(offset: u64) -> BusAccessInfo {
        BusAccessInfo {
            offset,
            address: 0xa000 + offset,
            id: 0,
        }
    }

    fn rd(dev: &mut I2cBattery, offset: u64) -> u32 {
        let mut data = [0; 4];
        dev.read(info(offset), &mut data);
        u32::from_le_bytes(data)
    }

    fn wr(dev: &mut I2cBattery, offset: u64, value: u32) {
        dev.write(info(offset), &value.to_le_bytes());
    }

    fn interrupted(dev: &I2cBattery) -> bool {
        let trigger = dev.irq.get_trigger();
        matches!(
            trigger.wait_timeout(Duration::ZERO).unwrap(),
            EventWaitResult::Signaled
        )
    }

    struct Msg {
        read: bool,
        data: Vec<u8>,
        len: usize,
        /// I2C_M_RECV_LEN: the first byte received says how many follow.
        counted: bool,
    }

    /// A transfer the way Linux's i2c-designware-master.c does it, its interrupt handler included:
    /// the handler only runs when an interrupt was sent.
    fn transfer(dev: &mut I2cBattery, addr: u32, msgs: &mut [Msg]) -> Result<(), u32> {
        wr(dev, IC_ENABLE, 0);
        assert_eq!(rd(dev, IC_ENABLE_STATUS), 0);
        wr(dev, IC_TAR, addr);
        wr(dev, IC_INTR_MASK, 0);
        wr(dev, IC_ENABLE, 1);
        rd(dev, IC_CLR_INTR);
        interrupted(dev);
        wr(dev, IC_INTR_MASK, MASTER_MASK);

        let (mut wi, mut wpos, mut ri, mut outstanding) = (0, 0, 0, 0usize);
        let last = msgs.len() - 1;
        for _ in 0..200 {
            assert!(interrupted(dev), "the driver would wait forever");
            let stat = rd(dev, IC_INTR_STAT);
            if stat & INTR_TX_ABRT != 0 {
                let source = rd(dev, IC_TX_ABRT_SOURCE);
                rd(dev, IC_CLR_TX_ABRT);
                wr(dev, IC_INTR_MASK, 0);
                return Err(source);
            }
            if stat & INTR_STOP_DET != 0 && (outstanding == 0 || stat & INTR_RX_FULL != 0) {
                rd(dev, IC_CLR_STOP_DET);
            }
            if stat & INTR_RX_FULL != 0 {
                while ri < msgs.len() {
                    let msg = &mut msgs[ri];
                    if msg.read {
                        while msg.data.len() < msg.len && rd(dev, IC_RXFLR) > 0 {
                            let byte = rd(dev, IC_DATA_CMD) as u8;
                            outstanding -= 1;
                            msg.data.push(byte);
                            if msg.counted {
                                assert!((1..=32).contains(&byte));
                                msg.counted = false;
                                msg.len = 1 + byte as usize;
                                let mask = rd(dev, IC_INTR_MASK);
                                wr(dev, IC_INTR_MASK, mask | INTR_TX_EMPTY);
                            }
                        }
                        if msg.data.len() < msg.len {
                            break;
                        }
                    }
                    ri += 1;
                }
            }
            if stat & INTR_TX_EMPTY != 0 {
                let mut mask = MASTER_MASK;
                while wi < msgs.len() {
                    let msg = &msgs[wi];
                    let mut stop_here = false;
                    while wpos < msg.len {
                        let mut cmd = 0;
                        if wi == last && wpos + 1 == msg.len && !msg.counted {
                            cmd |= CMD_STOP;
                        }
                        if wi > 0 && wpos == 0 {
                            cmd |= CMD_RESTART;
                        }
                        if msg.read {
                            cmd |= CMD_READ;
                            outstanding += 1;
                        } else {
                            cmd |= msg.data[wpos] as u32;
                        }
                        wr(dev, IC_DATA_CMD, cmd);
                        wpos += 1;
                        if msg.counted {
                            stop_here = true;
                            break;
                        }
                    }
                    if stop_here {
                        mask &= !INTR_TX_EMPTY;
                        break;
                    }
                    wi += 1;
                    wpos = 0;
                }
                if wi == msgs.len() {
                    mask &= !INTR_TX_EMPTY;
                }
                wr(dev, IC_INTR_MASK, mask);
            }
            if stat & INTR_STOP_DET != 0 && outstanding == 0 {
                assert_eq!(wi, msgs.len(), "spurious STOP");
                assert!(msgs.iter().all(|m| m.data.len() == m.len), "short read");
                return Ok(());
            }
        }
        panic!("the transfer never ended");
    }

    fn write_msg(data: &[u8]) -> Msg {
        Msg {
            read: false,
            data: data.to_vec(),
            len: data.len(),
            counted: false,
        }
    }

    fn read_msg(len: usize, counted: bool) -> Msg {
        Msg {
            read: true,
            data: Vec::new(),
            len,
            counted,
        }
    }

    fn word(dev: &mut I2cBattery, command: u8) -> u16 {
        let mut msgs = [write_msg(&[command]), read_msg(2, false)];
        transfer(dev, SBS_BATTERY_ADDR, &mut msgs).unwrap();
        u16::from_le_bytes([msgs[1].data[0], msgs[1].data[1]])
    }

    fn string(dev: &mut I2cBattery, command: u8) -> String {
        let mut msgs = [write_msg(&[command]), read_msg(1, true)];
        transfer(dev, SBS_BATTERY_ADDR, &mut msgs).unwrap();
        String::from_utf8(msgs[1].data[1..].to_vec()).unwrap()
    }

    #[test]
    fn identifies_as_a_designware_controller() {
        let mut dev = device(None);
        assert_eq!(rd(&mut dev, IC_COMP_TYPE), 0x4457_0140);
        let param = rd(&mut dev, IC_COMP_PARAM_1);
        assert_eq!(((param >> 16) & 0xff) + 1, 64);
        assert_eq!(((param >> 8) & 0xff) + 1, 64);
        // Never busy, or the driver waits for it.
        assert_eq!(rd(&mut dev, IC_STATUS) & 1, 0);
    }

    #[test]
    fn reads_a_discharging_battery() {
        let mut dev = device(Some(phone(BatteryStatus::Discharging)));
        assert_eq!(word(&mut dev, SBS_SPECIFICATION_INFO) & 0xf0, 0x20);
        assert_eq!(
            word(&mut dev, SBS_BATTERY_STATUS),
            STATUS_INITIALIZED | STATUS_DISCHARGING
        );
        assert_eq!(word(&mut dev, SBS_CURRENT) as i16, -1500);
        assert_eq!(word(&mut dev, SBS_RELATIVE_CHARGE), 60);
        assert_eq!(word(&mut dev, SBS_VOLTAGE), 4012);
        assert_eq!(word(&mut dev, SBS_TEMPERATURE), 3069);
        assert_eq!(word(&mut dev, SBS_RUN_TIME_TO_EMPTY), 112);
        assert_eq!(word(&mut dev, SBS_AVERAGE_TIME_TO_FULL), TIME_UNKNOWN);
        assert_eq!(word(&mut dev, SBS_CYCLE_COUNT), 7);
    }

    #[test]
    fn the_current_agrees_with_the_status() {
        for (status, sign) in [
            (BatteryStatus::Charging, 1),
            (BatteryStatus::Discharging, -1),
            (BatteryStatus::NotCharging, 0),
            (BatteryStatus::Full, 0),
        ] {
            for current in [0, 5_468, 3_000_000] {
                let mut data = phone(status);
                data.current = current;
                let mut dev = device(Some(data));
                assert_eq!((word(&mut dev, SBS_CURRENT) as i16).signum(), sign);
            }
        }
        let mut dev = device(Some(phone(BatteryStatus::Full)));
        assert_ne!(word(&mut dev, SBS_BATTERY_STATUS) & STATUS_FULLY_CHARGED, 0);
    }

    #[test]
    fn capacities_follow_the_selected_unit() {
        let mut dev = device(Some(phone(BatteryStatus::Charging)));
        assert_eq!(word(&mut dev, SBS_REMAINING_CAPACITY), 2820);
        assert_eq!(word(&mut dev, SBS_FULL_CHARGE_CAPACITY), 4700);

        let mode = word(&mut dev, SBS_BATTERY_MODE) | MODE_CAPACITY_IN_WATTS;
        let [low, high] = mode.to_le_bytes();
        let mut msgs = [write_msg(&[SBS_BATTERY_MODE, low, high])];
        transfer(&mut dev, SBS_BATTERY_ADDR, &mut msgs).unwrap();
        assert_eq!(word(&mut dev, SBS_BATTERY_MODE), mode);
        // 4700 mAh at 3.85 V, in units of 10 mWh.
        assert_eq!(word(&mut dev, SBS_FULL_CHARGE_CAPACITY), 1809);
        assert_eq!(word(&mut dev, SBS_DESIGN_CAPACITY), 1809);
    }

    #[test]
    fn never_holds_more_than_full() {
        let mut data = phone(BatteryStatus::Charging);
        data.charge_counter = 4_760_675;
        let mut dev = device(Some(data));
        assert_eq!(word(&mut dev, SBS_REMAINING_CAPACITY), 4700);
        assert_eq!(word(&mut dev, SBS_AVERAGE_TIME_TO_FULL), 0);
    }

    #[test]
    fn a_host_that_only_knows_the_percentage() {
        let mut dev = device(Some(BatteryData {
            status: BatteryStatus::Unknown,
            percent: 42,
            voltage: 0,
            current: 0,
            charge_counter: 0,
            charge_full: 0,
            charge_full_design: 0,
            voltage_design: 0,
            temperature: None,
            cycle_count: 0,
        }));
        assert_eq!(word(&mut dev, SBS_REMAINING_CAPACITY), 420);
        assert_eq!(word(&mut dev, SBS_FULL_CHARGE_CAPACITY), 1000);
        assert_eq!(word(&mut dev, SBS_TEMPERATURE), 2981);
    }

    #[test]
    fn reads_strings() {
        let mut dev = device(Some(phone(BatteryStatus::Charging)));
        assert_eq!(string(&mut dev, SBS_DEVICE_CHEMISTRY), "LION");
        assert_eq!(string(&mut dev, SBS_DEVICE_NAME), "Host battery");
        // And the bus still works afterwards.
        assert_eq!(word(&mut dev, SBS_RELATIVE_CHARGE), 60);
    }

    #[test]
    fn nothing_answers_at_other_addresses() {
        let mut dev = device(Some(phone(BatteryStatus::Charging)));
        for addr in [0x0c, 0x50, SBS_BATTERY_ADDR | (1 << 12)] {
            let mut msgs = [write_msg(&[0]), read_msg(1, false)];
            assert_eq!(
                transfer(&mut dev, addr, &mut msgs).err(),
                Some(ABRT_7B_ADDR_NOACK)
            );
        }
        assert!(!dev.in_use().load(Ordering::Relaxed));
        assert_eq!(word(&mut dev, SBS_RELATIVE_CHARGE), 60);
        assert!(dev.in_use().load(Ordering::Relaxed));
    }

    #[test]
    fn a_host_without_a_battery_leaves_the_bus_empty() {
        let mut dev = device(None);
        let mut msgs = [write_msg(&[SBS_BATTERY_STATUS]), read_msg(2, false)];
        assert!(transfer(&mut dev, SBS_BATTERY_ADDR, &mut msgs).is_err());
    }

    #[test]
    fn odd_accesses_are_harmless() {
        let mut dev = device(Some(phone(BatteryStatus::Charging)));
        for len in [1, 2, 4, 8] {
            for offset in [0, 1, 3, 0x10, 0xfc, 0x100, 0xff8, 0xfff] {
                dev.read(info(offset), &mut vec![0; len]);
                dev.write(info(offset), &vec![0xff; len]);
            }
        }
        // Reading on without ever taking the bytes out fills the FIFO and no more.
        wr(&mut dev, IC_TAR, SBS_BATTERY_ADDR);
        wr(&mut dev, IC_ENABLE, 1);
        for _ in 0..1000 {
            wr(&mut dev, IC_DATA_CMD, CMD_READ);
        }
        assert_eq!(rd(&mut dev, IC_RXFLR), 64);
        assert_ne!(rd(&mut dev, IC_RAW_INTR_STAT) & INTR_RX_OVER, 0);
    }

    #[test]
    fn reports_the_charger_once_the_battery_agrees() {
        let readings = Arc::new(Mutex::new(VecDeque::new()));
        let event = Event::new().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        let monitor = (event.try_clone().unwrap(), readings.clone());
        let mut dev = I2cBattery::new(
            IrqEdgeEvent::new().unwrap(),
            &|| Ok(Box::new(Fixed(Some(phone(BatteryStatus::Discharging)))) as Box<dyn PowerClient>),
            Box::new(move || {
                Ok(
                    Box::new(Scripted(monitor.0.try_clone()?, monitor.1.clone()))
                        as Box<dyn PowerMonitor>,
                )
            }),
            Box::new(move |online| seen_tx.send(online).unwrap()),
        );
        assert!(!seen_rx.recv().unwrap());

        let mut half_way = phone(BatteryStatus::Discharging);
        half_way.percent = 61;
        let mut settled = phone(BatteryStatus::Charging);
        settled.percent = 62;
        readings
            .lock()
            .extend([half_way, settled].map(|battery| PowerData {
                ac_online: true,
                battery: Some(battery),
            }));
        event.signal().unwrap();
        word(&mut dev, SBS_RELATIVE_CHARGE);
        assert!(seen_rx.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(word(&mut dev, SBS_RELATIVE_CHARGE), 62);
        assert_eq!(word(&mut dev, SBS_BATTERY_STATUS), STATUS_INITIALIZED);
    }

    fn modify_device(dev: &mut I2cBattery) {
        dev.regs.battery_mode = 0x8000;
        dev.regs.rx.push_back(1);
    }

    suspendable_tests! {
        i2c_battery, device(Some(phone(BatteryStatus::Charging))), modify_device
    }
}
