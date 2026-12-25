// Copyright 2026 The crosvm Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The USB side of the Wi-Fi card, its TAP interface and its connection to the radio.

use std::collections::VecDeque;
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::Weak;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use base::debug;
use base::error;
use base::info;
use base::warn;
use base::AsRawDescriptor;
use base::EventToken;
use base::RawDescriptor;
use base::UnixSeqpacket;
use base::WaitContext;
use net_util::sys::linux::Tap;
use net_util::MacAddress;
use net_util::TapTCommon;
use serde::Deserialize;
use serde::Serialize;
use serde_keyvalue::FromKeyValues;
use sync::Condvar;
use sync::Mutex;
use usb_util::parse_usbfs_descriptors;
use usb_util::ConfigDescriptorTree;
use usb_util::DeviceDescriptorTree;
use usb_util::DeviceSpeed;
use usb_util::EndpointDirection;
use usb_util::EndpointType;
use usb_util::TransferBuffer;
use usb_util::TransferStatus;
use usb_util::UsbRequestSetup;
use zerocopy::FromBytes;

use super::card::Card;
use super::card::Mac;
use super::radio::Event;
use super::radio::Hex;
use super::radio::Request;
use super::radio::MAX_MESSAGE_SIZE;
use crate::usb::backend::device::BackendDevice;
use crate::usb::backend::device::DeviceState;
use crate::usb::backend::endpoint::ControlEndpointState;
use crate::usb::backend::endpoint::UsbEndpoint;
use crate::usb::backend::error::Error;
use crate::usb::backend::error::Result;
use crate::usb::backend::transfer::BackendTransferHandle;
use crate::usb::backend::transfer::BackendTransferType;
use crate::usb::backend::transfer::ControlTransferState;
use crate::usb::backend::transfer::GenericTransferHandle;
use crate::usb::backend::virtual_transfer::VirtualTransfer;
use crate::usb::xhci::xhci_backend_device::BackendType;
use crate::usb::xhci::xhci_backend_device::UsbDeviceAddress;
use crate::usb::xhci::xhci_backend_device::XhciBackendDevice;
use crate::utils::AsyncJobQueue;
use crate::utils::EventLoop;

const VENDOR_ID: u16 = 0x0a5c;
/// A Broadcom adapter whose firmware is already running, so the guest needs no firmware file.
const PRODUCT_ID: u16 = 0x0bdc;
const BULK_IN: u8 = 0x81;
const BULK_OUT: u8 = 0x02;
const SETUP_LEN: usize = std::mem::size_of::<UsbRequestSetup>();
/// Largest Ethernet frame the driver has room for.
const MAX_FRAME_LEN: usize = 1536;
/// Frames read from the TAP interface before letting other work run.
const FRAME_BATCH: usize = 64;
/// How long the threads sleep before noticing that the device is gone.
const IDLE_CHECK: Duration = Duration::from_secs(1);

const CHIP_RUNNING: u32 = 0xa123;
const CHIP_UNKNOWN: u32 = 0;
/// The driver's second look at the card must follow the replug within this time.
const REPLUG_WINDOW: Duration = Duration::from_secs(60);

fn default_mac() -> MacAddress {
    // Locally administered. Guests usually choose their own address anyway.
    "02:d0:1d:00:00:01".parse().unwrap()
}

/// Options of `--usb-wifi`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UsbWifiConfig {
    /// `SOCK_SEQPACKET` socket of the process that owns the host's Wi-Fi radio.
    pub control: PathBuf,
    /// TAP interface that carries the guest's traffic.
    pub tap_name: String,
    /// MAC address of the card until the guest changes it.
    #[serde(default = "default_mac")]
    pub mac: MacAddress,
}

type Slot = Arc<Mutex<Option<VirtualTransfer>>>;
/// Unplugs the card and plugs it in again shortly afterwards.
type Replug = Box<dyn Fn() + Send + Sync>;

struct Inner {
    card: Card,
    /// Bulk IN transfers waiting for a packet, in the order the guest queued them.
    waiting: VecDeque<Slot>,
    radio: Option<Arc<UnixSeqpacket>>,
    /// Set while the driver is expected to look at the replugged card.
    replugged: Option<Instant>,
}

struct Shared {
    inner: Mutex<Inner>,
    /// Signalled when the guest has taken packets.
    drained: Condvar,
    /// Completes transfers. Everything is completed on this one queue, because the guest's
    /// controller driver expects the transfers of an endpoint to finish in order.
    queue: Arc<AsyncJobQueue>,
    delivery_queued: AtomicBool,
    tap: Mutex<Tap>,
    mac: Mac,
    replug: Mutex<Option<Replug>>,
}

impl Shared {
    /// Hands queued packets to the guest from the job queue.
    fn schedule_delivery(self: &Arc<Self>) {
        if self.delivery_queued.swap(true, Ordering::SeqCst) {
            return;
        }
        let shared = self.clone();
        if let Err(e) = self.queue.queue_job(move || {
            shared.delivery_queued.store(false, Ordering::SeqCst);
            shared.deliver();
        }) {
            error!("usb wifi: cannot queue packet delivery: {e}");
        }
    }

    fn deliver(&self) {
        loop {
            let mut inner = self.inner.lock();
            if !inner.card.has_packets() {
                break;
            }
            let Some(slot) = inner.waiting.pop_front() else {
                break;
            };
            // A cancelled transfer leaves its slot empty and takes no packet with it.
            let Some(mut transfer) = slot.lock().take() else {
                continue;
            };
            if let (Some(packet), TransferBuffer::Vector(buffer)) =
                (inner.card.next_packet(), &mut transfer.buffer)
            {
                let len = packet.len().min(buffer.len());
                buffer[..len].copy_from_slice(&packet[..len]);
                transfer.actual_length = len;
            }
            drop(inner);
            transfer.complete_transfer();
        }
        self.drained.notify_all();
    }

    /// Sends what the card asked of the radio. Call without holding the lock.
    fn send_requests(&self) {
        let (radio, requests) = {
            let mut inner = self.inner.lock();
            (inner.radio.clone(), inner.card.take_requests())
        };
        let mut lost = radio.is_none();
        for request in requests {
            debug!("usb wifi: guest request {request:?}");
            if let Some(radio) = &radio {
                if let Err(e) = send(radio, &request) {
                    warn!("usb wifi: cannot reach the radio: {e}");
                    lost = true;
                }
            }
        }
        if lost {
            // Answer pending scans and joins, which would otherwise never finish.
            self.inner.lock().card.radio_lost();
        }
    }

    fn control(self: &Arc<Self>, transfer: &mut VirtualTransfer) {
        let TransferBuffer::Vector(buffer) = &mut transfer.buffer else {
            transfer.set_status(TransferStatus::Stalled);
            return;
        };
        let Ok((setup, payload)) = UsbRequestSetup::read_from_prefix(buffer.as_slice()) else {
            transfer.set_status(TransferStatus::Stalled);
            return;
        };
        let response = match (setup.request_type, setup.request, setup.value) {
            (0x80, 6, 0x0100) => descriptors()[..18].to_vec(),
            (0x80, 6, 0x0300..=0x03ff) => match string_descriptor(setup.value as u8) {
                Some(descriptor) => descriptor,
                None => {
                    transfer.set_status(TransferStatus::Stalled);
                    return;
                }
            },
            (0x80..=0x82, 0, 0) => vec![0, 0],
            (0x80, 8, 0) => vec![1],
            (0x81, 10, 0) => vec![0],
            // Boot loader identification, `struct bootrom_id_le`.
            (0xc1, 5, _) => {
                let mut id = vec![0; 24];
                id[..4].copy_from_slice(&self.identify().to_le_bytes());
                id
            }
            // The driver only uses this to select the running firmware.
            (0xc1, 8, _) => vec![0; 24],
            (0x21, 0, _) => {
                let len = payload.len();
                self.inner.lock().card.command(payload);
                self.send_requests();
                transfer.actual_length = len;
                return;
            }
            (0xa1, 1, _) => self.inner.lock().card.reply().to_vec(),
            _ => {
                transfer.set_status(TransferStatus::Stalled);
                return;
            }
        };
        let len = response.len().min(buffer.len() - SETUP_LEN);
        buffer[SETUP_LEN..SETUP_LEN + len].copy_from_slice(&response[..len]);
        transfer.actual_length = len;
    }

    /// Answers the driver's question whether firmware is running, which it asks once per probe.
    ///
    /// On a cold boot the first probe runs inside the driver's own module initialization. There,
    /// a running card makes it load `brcmfmac-wcc`, which cannot finish before that very
    /// initialization does, and both wait forever. So the first probe is told the chip is unknown,
    /// which ends it at once, and the card is replugged when the driver has finished loading.
    fn identify(&self) -> u32 {
        let mut inner = self.inner.lock();
        inner.card.restart(self.mac);
        let expected = inner
            .replugged
            .take()
            .is_some_and(|replugged| replugged.elapsed() < REPLUG_WINDOW);
        if expected {
            return CHIP_RUNNING;
        }
        let replug = self.replug.lock();
        let Some(replug) = replug.as_ref() else {
            return CHIP_RUNNING;
        };
        inner.replugged = Some(Instant::now());
        replug();
        CHIP_UNKNOWN
    }

    fn transmit(&self, transfer: &mut VirtualTransfer) {
        let TransferBuffer::Vector(buffer) = &transfer.buffer else {
            transfer.set_status(TransferStatus::Stalled);
            return;
        };
        if let Some(frame) = self.inner.lock().card.transmit(buffer) {
            // Like on a real network, a frame that cannot be sent right now is lost.
            let _ = self.tap.lock().write(frame);
        }
        transfer.actual_length = buffer.len();
    }
}

fn send(radio: &UnixSeqpacket, request: &Request) -> std::io::Result<()> {
    let message = serde_json::to_vec(request)?;
    if radio.send(&message)? != message.len() {
        return Err(std::io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

/// Moves frames from the TAP interface to the guest.
fn run_tap(shared: Weak<Shared>, mut tap: Tap) {
    #[derive(EventToken)]
    enum Token {
        Frame,
    }
    let wait_context = match WaitContext::build_with(&[(&tap, Token::Frame)]) {
        Ok(wait_context) => wait_context,
        Err(e) => {
            error!("usb wifi: cannot watch the TAP interface: {e}");
            return;
        }
    };
    let mut frame = [0; MAX_FRAME_LEN];
    loop {
        let ready = match wait_context.wait_timeout(IDLE_CHECK) {
            Ok(events) => !events.is_empty(),
            Err(e) => {
                error!("usb wifi: cannot wait for the TAP interface: {e}");
                return;
            }
        };
        let Some(shared) = shared.upgrade() else {
            return;
        };
        if !ready {
            continue;
        }
        let mut frames = 0;
        while frames < FRAME_BATCH {
            // Leaving frames in the interface's queue makes the sender slow down.
            let inner = shared.inner.lock();
            if !inner.card.has_room() {
                let _ = shared.drained.wait_timeout(inner, IDLE_CHECK);
                break;
            }
            drop(inner);
            match tap.read(&mut frame) {
                Ok(0) => break,
                Ok(len) => shared.inner.lock().card.receive(&frame[..len]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // The interface can be down for a moment while the host sets it up.
                    warn!("usb wifi: cannot read from the TAP interface: {e}");
                    thread::sleep(IDLE_CHECK);
                    break;
                }
            }
            frames += 1;
        }
        if frames > 0 {
            shared.schedule_delivery();
        }
    }
}

/// Keeps a connection to the process that owns the radio and applies its events.
fn run_radio(shared: Weak<Shared>, path: PathBuf) {
    let mut reported = false;
    while shared.strong_count() > 0 {
        match UnixSeqpacket::connect(&path) {
            Ok(radio) => {
                info!("usb wifi: connected to the radio");
                reported = false;
                serve_radio(&shared, radio);
                warn!("usb wifi: lost the radio");
            }
            Err(e) if !reported => {
                reported = true;
                warn!("usb wifi: no radio at {}: {e}", path.display());
            }
            Err(_) => {}
        }
        thread::sleep(IDLE_CHECK);
    }
}

fn serve_radio(shared: &Weak<Shared>, radio: UnixSeqpacket) {
    let radio = Arc::new(radio);
    if let Err(e) = radio.set_read_timeout(Some(IDLE_CHECK)) {
        error!("usb wifi: cannot set up the radio connection: {e}");
        return;
    }
    {
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let mut inner = shared.inner.lock();
        let address = Hex(inner.card.mac().to_vec());
        if send(&radio, &Request::Mac { address }).is_err() {
            return;
        }
        inner.radio = Some(radio.clone());
    }
    let mut message = vec![0; MAX_MESSAGE_SIZE];
    loop {
        let received = radio.recv(&mut message);
        let Some(shared) = shared.upgrade() else {
            return;
        };
        match received {
            Ok(len) if len > 0 => match serde_json::from_slice::<Event>(&message[..len]) {
                Ok(event) => {
                    shared.inner.lock().card.radio_event(event);
                    shared.send_requests();
                    shared.schedule_delivery();
                }
                Err(e) => warn!("usb wifi: ignoring a malformed message from the radio: {e}"),
            },
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            _ => {
                let mut inner = shared.inner.lock();
                inner.radio = None;
                inner.card.radio_lost();
                drop(inner);
                shared.schedule_delivery();
                return;
            }
        }
    }
}

fn descriptors() -> Vec<u8> {
    let [vid_lo, vid_hi] = VENDOR_ID.to_le_bytes();
    let [pid_lo, pid_hi] = PRODUCT_ID.to_le_bytes();
    [
        // Device: USB 2.0, vendor specific.
        &[
            18, 1, 0, 2, 0xff, 0, 0, 64, vid_lo, vid_hi, pid_lo, pid_hi, 0, 1, 1, 2, 3, 1,
        ][..],
        // Configuration: self-powered.
        &[9, 2, 32, 0, 1, 1, 0, 0xc0, 0],
        // Interface with two bulk endpoints of 512 bytes.
        &[9, 4, 0, 0, 2, 0xff, 2, 0xff, 0],
        &[7, 5, BULK_IN, 2, 0, 2, 0],
        &[7, 5, BULK_OUT, 2, 0, 2, 0],
    ]
    .concat()
}

fn string_descriptor(index: u8) -> Option<Vec<u8>> {
    let text = match index {
        0 => return Some(vec![4, 3, 0x09, 0x04]), // US English
        1 => "DroidVM",
        2 => "DroidVM Wi-Fi",
        3 => "0001",
        _ => return None,
    };
    let mut descriptor = vec![0, 3];
    descriptor.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    descriptor[0] = descriptor.len() as u8;
    Some(descriptor)
}

pub struct WifiDevice {
    state: Arc<RwLock<DeviceState>>,
    control: Arc<RwLock<ControlTransferState>>,
    shared: Arc<Shared>,
}

impl WifiDevice {
    pub fn new(state: DeviceState, config: &UsbWifiConfig) -> anyhow::Result<Self> {
        let tap = Tap::new_with_name(config.tap_name.as_bytes(), false, false)?;
        tap.enable()?;
        Self::with_tap(state, config, tap)
    }

    fn with_tap(state: DeviceState, config: &UsbWifiConfig, tap: Tap) -> anyhow::Result<Self> {
        let mac = config.mac.octets();
        let reader = tap.try_clone()?;
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                card: Card::new(mac),
                waiting: VecDeque::new(),
                radio: None,
                replugged: None,
            }),
            drained: Condvar::new(),
            queue: state.job_queue.clone(),
            delivery_queued: AtomicBool::new(false),
            tap: Mutex::new(tap),
            mac,
            replug: Mutex::new(None),
        });
        let weak = Arc::downgrade(&shared);
        thread::Builder::new()
            .name("usb_wifi_tap".to_owned())
            .spawn(move || run_tap(weak, reader))?;
        let weak = Arc::downgrade(&shared);
        let path = config.control.clone();
        thread::Builder::new()
            .name("usb_wifi_radio".to_owned())
            .spawn(move || run_radio(weak, path))?;
        Ok(Self {
            state: Arc::new(RwLock::new(state)),
            control: Arc::new(RwLock::new(ControlTransferState {
                ctl_ep_state: ControlEndpointState::SetupStage,
                control_request_setup: UsbRequestSetup::new(0, 0, 0, 0, 0),
                executed: false,
            })),
            shared,
        })
    }

    /// Sets how the card gets replugged. The callback must return at once and do the work later.
    pub fn set_replug(&self, replug: impl Fn() + Send + Sync + 'static) {
        *self.shared.replug.lock() = Some(Box::new(replug));
    }
}

struct WifiTransferHandle {
    slot: Weak<Mutex<Option<VirtualTransfer>>>,
    queue: Arc<AsyncJobQueue>,
}

impl GenericTransferHandle for WifiTransferHandle {
    fn cancel(&self) -> Result<()> {
        let transfer = self.slot.upgrade().and_then(|slot| slot.lock().take());
        let mut transfer = transfer.ok_or(Error::TransferHandleAlreadyComplete)?;
        transfer.set_status(TransferStatus::Cancelled);
        let transfer = Mutex::new(Some(transfer));
        self.queue
            .queue_job(move || {
                if let Some(transfer) = transfer.lock().take() {
                    transfer.complete_transfer();
                }
            })
            .map_err(Error::QueueAsyncJob)
    }
}

impl AsRawDescriptor for WifiDevice {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        -1
    }
}

impl BackendDevice for WifiDevice {
    fn submit_backend_transfer(
        &mut self,
        transfer: BackendTransferType,
    ) -> Result<BackendTransferHandle> {
        let BackendTransferType::VirtualDevice(transfer) = transfer else {
            return Err(Error::MalformedBackendTransfer);
        };
        let endpoint = transfer.endpoint;
        let slot = Arc::new(Mutex::new(Some(transfer)));
        let handle = WifiTransferHandle {
            slot: Arc::downgrade(&slot),
            queue: self.shared.queue.clone(),
        };
        if endpoint == BULK_IN {
            let mut inner = self.shared.inner.lock();
            inner.waiting.push_back(slot);
            if inner.card.has_packets() {
                self.shared.schedule_delivery();
            }
        } else {
            let shared = self.shared.clone();
            self.shared
                .queue
                .queue_job(move || {
                    let Some(mut transfer) = slot.lock().take() else {
                        return;
                    };
                    if endpoint == BULK_OUT {
                        shared.transmit(&mut transfer);
                    } else {
                        shared.control(&mut transfer);
                    }
                    transfer.complete_transfer();
                    shared.deliver();
                })
                .map_err(Error::QueueAsyncJob)?;
        }
        Ok(BackendTransferHandle::new(handle))
    }

    fn detach_event_handler(&self, _event_loop: &Arc<EventLoop>) -> Result<()> {
        Ok(())
    }

    fn request_transfer_buffer(&mut self, size: usize) -> TransferBuffer {
        TransferBuffer::Vector(vec![0; size])
    }

    fn build_bulk_transfer(
        &mut self,
        ep: u8,
        buffer: TransferBuffer,
        _stream: Option<u16>,
    ) -> Result<BackendTransferType> {
        if ep != BULK_IN && ep != BULK_OUT {
            return Err(Error::MalformedBackendTransfer);
        }
        Ok(BackendTransferType::VirtualDevice(VirtualTransfer::new(
            ep, buffer,
        )))
    }

    fn build_interrupt_transfer(
        &mut self,
        _ep: u8,
        _buffer: TransferBuffer,
    ) -> Result<BackendTransferType> {
        Err(Error::MalformedBackendTransfer)
    }

    fn build_isochronous_transfer(
        &mut self,
        _ep: u8,
        _buffer: TransferBuffer,
        _packet_lengths: &[u32],
    ) -> Result<BackendTransferType> {
        Err(Error::MalformedBackendTransfer)
    }

    fn get_control_transfer_state(&mut self) -> Arc<RwLock<ControlTransferState>> {
        self.control.clone()
    }

    fn get_device_state(&mut self) -> Arc<RwLock<DeviceState>> {
        self.state.clone()
    }

    fn get_active_config_descriptor(&mut self) -> Result<ConfigDescriptorTree> {
        self.get_config_descriptor(1)
    }

    fn get_config_descriptor(&mut self, config: u8) -> Result<ConfigDescriptorTree> {
        self.get_device_descriptor_tree()?
            .get_config_descriptor(config)
            .cloned()
            .ok_or(Error::GetConfigDescriptor(usb_util::Error::DescriptorParse))
    }

    fn get_config_descriptor_by_index(&mut self, index: u8) -> Result<ConfigDescriptorTree> {
        self.get_device_descriptor_tree()?
            .get_config_descriptor_by_index(index)
            .cloned()
            .ok_or(Error::GetConfigDescriptor(usb_util::Error::DescriptorParse))
    }

    fn get_device_descriptor_tree(&mut self) -> Result<DeviceDescriptorTree> {
        parse_usbfs_descriptors(&descriptors()).map_err(Error::GetDeviceDescriptor)
    }

    fn get_active_configuration(&mut self) -> Result<u8> {
        Ok(1)
    }

    fn set_active_configuration(&mut self, config: u8) -> Result<()> {
        if config > 1 {
            return Err(Error::BadBackendProviderState);
        }
        Ok(())
    }

    fn clear_feature(&mut self, _value: u16, _index: u16) -> Result<TransferStatus> {
        Ok(TransferStatus::Completed)
    }

    fn create_endpoints(&mut self, _config: &ConfigDescriptorTree) -> Result<()> {
        let mut state = self.state.write().unwrap();
        let endpoint = |address: u8, direction| {
            UsbEndpoint::new(
                state.fail_handle.clone(),
                state.job_queue.clone(),
                address & 0x0f,
                direction,
                EndpointType::Bulk,
            )
        };
        let endpoints = vec![
            endpoint(BULK_IN, EndpointDirection::DeviceToHost),
            endpoint(BULK_OUT, EndpointDirection::HostToDevice),
        ];
        state.endpoints = endpoints;
        Ok(())
    }
}

impl XhciBackendDevice for WifiDevice {
    fn get_backend_type(&self) -> BackendType {
        BackendType::Usb2
    }

    fn get_vid(&self) -> u16 {
        VENDOR_ID
    }

    fn get_pid(&self) -> u16 {
        PRODUCT_ID
    }

    fn set_address(&mut self, _address: UsbDeviceAddress) {}

    fn reset(&mut self) -> Result<()> {
        Ok(())
    }

    fn get_speed(&self) -> Option<DeviceSpeed> {
        Some(DeviceSpeed::High)
    }

    fn alloc_streams(&self, _ep: u8, _num_streams: u16) -> Result<()> {
        Ok(())
    }

    fn free_streams(&self, _ep: u8) -> Result<()> {
        Ok(())
    }

    fn stop(&mut self) {}
}
