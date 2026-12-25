// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Direct scanout on Qualcomm SDE command-mode panels. `output_fence` with offset 0
//! signals PP_DONE (the current frame's DMA read is complete). Neither page-flip
//! events nor connector RETIRE_FENCE have that meaning. Video-mode panels are rejected.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;
use std::rc::{Rc, Weak};

use anyhow::{bail, ensure, Context, Result};
use base::{
    AsRawDescriptor, Event, FromRawDescriptor, RawDescriptor, SafeDescriptor, VolatileSlice,
};
use sync::Waitable;
use vm_control::gpu::DisplayParameters;

use crate::kms_cursor::{self, CursorState};
use crate::{
    DisplayExternalResourceImport, DisplayT, FlipToExtraInfo, GpuDisplayError,
    GpuDisplayFramebuffer, GpuDisplayResult, GpuDisplaySurface, SemaphoreTimepoint, SurfaceType,
    SysDisplayT, DRM_FORMAT_ABGR8888, DRM_FORMAT_ARGB8888, DRM_FORMAT_XBGR8888,
    DRM_FORMAT_XRGB8888,
};

const PLANE: u32 = 0xeeeeeeee;
const CRTC: u32 = 0xcccccccc;
const CONNECTOR: u32 = 0xc0c0c0c0;

// Fixed-width DRM UAPI structures (64-bit Linux/Android). ioctl payloads contain only integers.
macro_rules! uapi {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[repr(C)] #[derive(Default, Clone, Copy)] struct $name { $($field: $ty),* }
    };
}
uapi!(Resources {
    fbs: u64,
    crtcs: u64,
    connectors: u64,
    encoders: u64,
    nfbs: u32,
    ncrtcs: u32,
    nconnectors: u32,
    nencoders: u32,
    minw: u32,
    maxw: u32,
    minh: u32,
    maxh: u32
});
uapi!(Mode {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    refresh: u32,
    flags: u32,
    kind: u32,
    name: [u8; 32]
});
uapi!(Crtc {
    connectors: u64,
    nconnectors: u32,
    id: u32,
    fb: u32,
    x: u32,
    y: u32,
    gamma: u32,
    valid: u32,
    mode: Mode
});
uapi!(Connector {
    encoders: u64,
    modes: u64,
    props: u64,
    values: u64,
    nmodes: u32,
    nprops: u32,
    nencoders: u32,
    encoder: u32,
    id: u32,
    kind: u32,
    kind_id: u32,
    connection: u32,
    mmw: u32,
    mmh: u32,
    subpixel: u32,
    pad: u32
});
uapi!(PlaneResources {
    planes: u64,
    count: u32,
    pad: u32
});
uapi!(PlaneInfo {
    id: u32,
    crtc: u32,
    fb: u32,
    possible: u32,
    gamma: u32,
    nformats: u32,
    formats: u64
});
uapi!(Properties {
    props: u64,
    values: u64,
    count: u32,
    id: u32,
    kind: u32,
    pad: u32
});
uapi!(Property {
    values: u64,
    enums: u64,
    id: u32,
    flags: u32,
    name: [u8; 32],
    nvalues: u32,
    nenums: u32
});
uapi!(ClientCap {
    capability: u64,
    value: u64
});
uapi!(Prime {
    handle: u32,
    flags: u32,
    fd: i32
});
uapi!(GemClose {
    handle: u32,
    pad: u32
});
uapi!(Framebuffer {
    id: u32,
    width: u32,
    height: u32,
    fourcc: u32,
    flags: u32,
    handles: [u32; 4],
    pitches: [u32; 4],
    offsets: [u32; 4],
    modifiers: [u64; 4]
});
uapi!(Atomic {
    flags: u32,
    count: u32,
    objects: u64,
    counts: u64,
    props: u64,
    values: u64,
    reserved: u64,
    user_data: u64
});
uapi!(HeapAlloc {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64
});
uapi!(DmaSync { flags: u64 });
uapi!(CreateBlob { data: u64, length: u32, blob_id: u32 });
uapi!(DestroyBlob { blob_id: u32 });
uapi!(Encoder {
    id: u32,
    kind: u32,
    crtc: u32,
    possible_crtcs: u32,
    possible_clones: u32
});
uapi!(CreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64
});
uapi!(MapDumb {
    handle: u32,
    pad: u32,
    offset: u64
});
uapi!(DestroyDumb { handle: u32 });
uapi!(FbCmd {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32
});

// Catch UAPI layout drift at compile time on the actual Android target.
const _: () = {
    assert!(std::mem::size_of::<Resources>() == 64);
    assert!(std::mem::size_of::<Mode>() == 68);
    assert!(std::mem::size_of::<Crtc>() == 104);
    assert!(std::mem::size_of::<Connector>() == 80);
    assert!(std::mem::size_of::<PlaneInfo>() == 32);
    assert!(std::mem::size_of::<PlaneResources>() == 16);
    assert!(std::mem::size_of::<Properties>() == 32);
    assert!(std::mem::size_of::<Property>() == 64);
    assert!(std::mem::size_of::<Framebuffer>() == 104);
    assert!(std::mem::size_of::<Atomic>() == 56);
    assert!(std::mem::size_of::<HeapAlloc>() == 24);
    assert!(std::mem::size_of::<Encoder>() == 20);
    assert!(std::mem::size_of::<CreateDumb>() == 32);
    assert!(std::mem::size_of::<MapDumb>() == 16);
    assert!(std::mem::size_of::<DestroyDumb>() == 4);
    assert!(std::mem::size_of::<FbCmd>() == 28);
};

fn ioctl<T>(file: &File, number: u8, arg: &mut T) -> Result<()> {
    let direction = if matches!(number, 0x09 | 0x0d) {
        1u64
    } else {
        3u64
    };
    let request = (direction << 30)
        | ((std::mem::size_of::<T>() as u64) << 16)
        | ((b'd' as u64) << 8)
        | number as u64;
    // SAFETY: arg is a properly sized repr(C) UAPI payload, live through the ioctl.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), request as _, arg) };
    ensure!(
        rc >= 0,
        "DRM ioctl {number:#x}: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
/// The processes with `card` open, for the log when the master is not free ("pid name, ...").
fn drm_holders(card: &Path) -> String {
    let mut out = Vec::new();
    let me = std::process::id().to_string();
    if let Ok(procs) = std::fs::read_dir("/proc") {
        for p in procs.flatten() {
            let pid = p.file_name().to_string_lossy().to_string();
            if !pid.bytes().all(|b| b.is_ascii_digit()) || pid == me {
                continue;
            }
            let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
            if fds.flatten().any(|f| std::fs::read_link(f.path()).map(|l| l == card).unwrap_or(false)) {
                let name = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                out.push(format!("{pid} {}", name.trim()));
            }
        }
    }
    if out.is_empty() {
        "no other process seems to".into()
    } else {
        out.join(", ")
    }
}

fn master(file: &File, acquire: bool) -> Result<()> {
    // SAFETY: SET/DROP_MASTER take no argument, file is an open DRM card.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), if acquire { 0x641e } else { 0x641f }) };
    ensure!(rc >= 0, "DRM master: {}", std::io::Error::last_os_error());
    Ok(())
}
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
}
fn bounded(count: u32) -> Result<usize> {
    ensure!(count <= 4096, "unreasonable DRM object count {count}");
    Ok(count as usize)
}
fn properties(file: &File, id: u32, kind: u32) -> Result<BTreeMap<String, (u32, u64)>> {
    let mut p = Properties {
        id,
        kind,
        ..Default::default()
    };
    ioctl(file, 0xb9, &mut p)?;
    let mut ids = vec![0u32; bounded(p.count)?];
    let mut values = vec![0u64; ids.len()];
    p.props = ids.as_mut_ptr() as u64;
    p.values = values.as_mut_ptr() as u64;
    ioctl(file, 0xb9, &mut p)?;
    ensure!(
        p.count as usize == ids.len(),
        "DRM properties changed during enumeration"
    );
    let mut result = BTreeMap::new();
    for (id, value) in ids.into_iter().zip(values) {
        let mut prop = Property {
            id,
            ..Default::default()
        };
        ioctl(file, 0xaa, &mut prop)?;
        result.insert(text(&prop.name), (id, value));
    }
    Ok(result)
}
fn prop(props: &BTreeMap<String, (u32, u64)>, name: &str) -> Result<u32> {
    Ok(props
        .get(name)
        .with_context(|| format!("missing DRM property {name}"))?
        .0)
}

#[derive(Default)]
struct Request(BTreeMap<u32, Vec<(u32, u64)>>);
impl Request {
    fn add(&mut self, object: u32, property: u32, value: u64) {
        self.0.entry(object).or_default().push((property, value));
    }
    fn commit(&self, file: &File, flags: u32) -> Result<()> {
        let objects: Vec<u32> = self.0.keys().copied().collect();
        let counts: Vec<u32> = self.0.values().map(|p| p.len() as u32).collect();
        let props: Vec<u32> = self.0.values().flatten().map(|p| p.0).collect();
        let values: Vec<u64> = self.0.values().flatten().map(|p| p.1).collect();
        ioctl(
            file,
            0xbc,
            &mut Atomic {
                flags,
                count: objects.len() as u32,
                objects: objects.as_ptr() as u64,
                counts: counts.as_ptr() as u64,
                props: props.as_ptr() as u64,
                values: values.as_ptr() as u64,
                ..Default::default()
            },
        )
    }
}
#[derive(Clone)]
struct Plane {
    id: u32,
    props: BTreeMap<String, (u32, u64)>,
    formats: Vec<u32>,
}
impl Plane {
    fn off(&self, req: &mut Request) {
        req.add(self.id, self.props["FB_ID"].0, 0);
        req.add(self.id, self.props["CRTC_ID"].0, 0);
    }
    fn set(&self, req: &mut Request, crtc: u32, fb: u32, src: [u32; 4], dst: [i32; 4]) {
        // SDE retains Android's private scaler/pixel-extension state after detach.
        // A null scaler_v2 pointer clears that state and lets the driver derive
        // scaling from this frame's source/destination rectangles.
        if let Some((scaler, _)) = self.props.get("scaler_v2") {
            req.add(self.id, *scaler, 0);
        }
        for (name, value) in [
            ("FB_ID", fb as u64),
            ("CRTC_ID", crtc as u64),
            ("SRC_X", (src[0] as u64) << 16),
            ("SRC_Y", (src[1] as u64) << 16),
            ("SRC_W", (src[2] as u64) << 16),
            ("SRC_H", (src[3] as u64) << 16),
            ("CRTC_X", dst[0] as i64 as u64),
            ("CRTC_Y", dst[1] as i64 as u64),
            ("CRTC_W", dst[2] as u64),
            ("CRTC_H", dst[3] as u64),
        ] {
            req.add(self.id, self.props[name].0, value);
        }
    }
}
struct Gem {
    file: Rc<File>,
    handle: u32,
}
impl Drop for Gem {
    fn drop(&mut self) {
        let _ = ioctl(
            &self.file,
            0x09,
            &mut GemClose {
                handle: self.handle,
                pad: 0,
            },
        );
    }
}
struct Buffer {
    gem: Rc<Gem>,
    fb: u32,
    width: u32,
    height: u32,
    fourcc: u32,
}
impl Drop for Buffer {
    fn drop(&mut self) {
        let _ = ioctl(&self.gem.file, 0xaf, &mut self.fb);
    }
}
struct CpuBuffer {
    file: File,
    bytes: Vec<u8>,
    buffer: Rc<Buffer>,
}
impl CpuBuffer {
    fn upload(&self) -> Result<()> {
        let fd = self.file.as_raw_fd();
        // SAFETY: mmap maps the complete allocation, which stays alive in self.file.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                self.bytes.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        ensure!(map != libc::MAP_FAILED, "map DMA buffer failed");
        let mut start = DmaSync { flags: 2 }; // START | WRITE
                                              // SAFETY: DMA_BUF_IOCTL_SYNC receives a valid u64 payload.
        let rc = unsafe { libc::ioctl(fd, 0x40086200u64 as _, &mut start) };
        if rc == 0 {
            // SAFETY: the mapping and source both cover bytes.len(), and do not overlap.
            unsafe {
                std::ptr::copy_nonoverlapping(self.bytes.as_ptr(), map.cast(), self.bytes.len());
            }
        }
        let mut end = DmaSync { flags: 2 | 4 }; // END | WRITE
                                                // SAFETY: same valid payload and mapping as above. Always unmap, including on error.
        let finish = unsafe { libc::ioctl(fd, 0x40086200u64 as _, &mut end) };
        unsafe {
            libc::munmap(map, self.bytes.len());
        }
        ensure!(
            rc == 0 && finish == 0,
            "DMA buffer CPU synchronization failed"
        );
        Ok(())
    }
}

struct Device {
    file: Rc<File>,
    crtc: u32,
    width: u32,
    height: u32,
    planes: Vec<Plane>,
    old_planes: Vec<Plane>,
    split: bool,
    output_fence: u32,
    output_offset: u32,
    imports: BTreeMap<u32, Rc<Buffer>>,
    gems: BTreeMap<u32, Weak<Gem>>,
    current: Option<Rc<Buffer>>,
    pending: Option<SafeDescriptor>,
    cursor: Option<Rc<Buffer>>,
    cursor_xy: (i32, i32),
    cursor_visible: bool,
    main_surface: bool,
    cursor_surface: bool,
    gpu_frames: u64,
    cpu_frames: u64,
}
impl Device {
    fn open(path: &Path, split: bool) -> Result<Self> {
        let file = Rc::new(OpenOptions::new().read(true).write(true).open(path)?);
        ioctl(
            &file,
            0x0d,
            &mut ClientCap {
                capability: 2,
                value: 1,
            },
        )?;
        ioctl(
            &file,
            0x0d,
            &mut ClientCap {
                capability: 3,
                value: 1,
            },
        )?;
        master(&file, true)?;
        let mut res = Resources::default();
        ioctl(&file, 0xa0, &mut res)?;
        let mut crtcs = vec![0u32; bounded(res.ncrtcs)?];
        let mut connectors = vec![0u32; bounded(res.nconnectors)?];
        res.crtcs = crtcs.as_mut_ptr() as u64;
        res.connectors = connectors.as_mut_ptr() as u64;
        // Other arrays have null pointers and zero capacity.
        res.nfbs = 0;
        res.nencoders = 0;
        ioctl(&file, 0xa0, &mut res)?;
        ensure!(
            res.ncrtcs as usize == crtcs.len() && res.nconnectors as usize == connectors.len(),
            "DRM topology changed during enumeration"
        );
        let mut active = Vec::new();
        for id in connectors {
            let mut conn = Connector {
                id,
                ..Default::default()
            };
            ioctl(&file, 0xa7, &mut conn)?;
            if conn.kind != 16 || conn.connection != 1 {
                continue;
            }
            let props = properties(&file, id, CONNECTOR)?;
            let crtc = props.get("CRTC_ID").map(|p| p.1 as u32).unwrap_or(0);
            let autorefresh = props.get("autorefresh").map(|p| p.1);
            base::info!("kms: DSI connector {} crtc={} autorefresh={:?}", id, crtc, autorefresh);
            if crtc != 0 {
                ensure!(
                    autorefresh.unwrap_or(0) == 0,
                    "KMS requires command mode with autorefresh disabled"
                );
                active.push(crtc);
            }
        }
        ensure!(active.len() == 1, "expected one active DSI connector");
        let crtc = active[0];
        let index = crtcs
            .iter()
            .position(|id| *id == crtc)
            .context("CRTC index")?;
        ensure!(index < 32, "invalid CRTC index");
        let mut info = Crtc {
            id: crtc,
            ..Default::default()
        };
        ioctl(&file, 0xa1, &mut info)?;
        let mode_name = text(&info.mode.name);
        base::info!("kms: CRTC {} valid={} mode='{}'", crtc, info.valid, mode_name);
        ensure!(
            info.valid != 0 && mode_name.contains("cmd"),
            "KMS supports only SDE command-mode panels"
        );
        let width = info.mode.hdisplay as u32;
        let height = info.mode.vdisplay as u32;
        ensure!(
            width > 0 && height > 0 && width % 2 == 0,
            "invalid panel dimensions"
        );
        let cp = properties(&file, crtc, CRTC)?;
        let output_fence = prop(&cp, "output_fence")?;
        let output_offset = prop(&cp, "output_fence_offset")?;
        let mut pr = PlaneResources::default();
        ioctl(&file, 0xb5, &mut pr)?;
        let mut ids = vec![0u32; bounded(pr.count)?];
        pr.planes = ids.as_mut_ptr() as u64;
        ioctl(&file, 0xb5, &mut pr)?;
        ensure!(pr.count as usize == ids.len(), "plane topology changed");
        let mut planes = Vec::new();
        let mut old_planes = Vec::new();
        for id in ids {
            let mut pi = PlaneInfo {
                id,
                ..Default::default()
            };
            ioctl(&file, 0xb6, &mut pi)?;
            if pi.possible & (1 << index) == 0 {
                continue;
            }
            let mut formats = vec![0u32; bounded(pi.nformats)?];
            pi.formats = formats.as_mut_ptr() as u64;
            ioctl(&file, 0xb6, &mut pi)?;
            ensure!(
                pi.nformats as usize == formats.len(),
                "plane formats changed"
            );
            let props = properties(&file, id, PLANE)?;
            for name in [
                "FB_ID", "CRTC_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X", "CRTC_Y",
                "CRTC_W", "CRTC_H",
            ] {
                prop(&props, name)?;
            }
            let kind = props.get("type").map(|p| p.1).unwrap_or(2);
            let plane = Plane { id, props, formats };
            if kind != 2
                && planes.len() < if split { 3 } else { 2 }
                && plane.formats.contains(&DRM_FORMAT_ABGR8888)
            {
                planes.push(plane);
            } else if pi.crtc == crtc {
                old_planes.push(plane);
            }
        }
        ensure!(
            planes.len() >= if split { 3 } else { 2 },
            "not enough compatible scanout planes"
        );
        base::info!(
            "kms: {}x{}@{} cmd, CRTC {}, planes {:?}, PP_DONE release fence",
            width,
            height,
            info.mode.refresh,
            crtc,
            planes.iter().map(|p| p.id).collect::<Vec<_>>()
        );
        Ok(Self {
            file,
            crtc,
            width,
            height,
            planes,
            old_planes,
            split,
            output_fence,
            output_offset,
            imports: BTreeMap::new(),
            gems: BTreeMap::new(),
            current: None,
            pending: None,
            cursor: None,
            cursor_xy: (0, 0),
            cursor_visible: false,
            main_surface: false,
            cursor_surface: false,
            gpu_frames: 0,
            cpu_frames: 0,
        })
    }
    fn import(
        &mut self,
        fd: i32,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
    ) -> Result<Rc<Buffer>> {
        ensure!(
            width > 0 && height > 0 && width <= 16384 && height <= 16384,
            "invalid buffer dimensions"
        );
        ensure!(stride as u64 >= width as u64 * 4, "short buffer stride");
        ensure!(
            [
                DRM_FORMAT_ABGR8888,
                DRM_FORMAT_ARGB8888,
                DRM_FORMAT_XBGR8888,
                DRM_FORMAT_XRGB8888
            ]
            .contains(&fourcc),
            "unsupported scanout format"
        );
        let mut p = Prime {
            fd,
            ..Default::default()
        };
        ioctl(&self.file, 0x2e, &mut p)?;
        // PRIME returns the same handle on repeated imports. GEM_CLOSE is not reference-counted.
        let gem = self
            .gems
            .get(&p.handle)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let gem = Rc::new(Gem {
                    file: self.file.clone(),
                    handle: p.handle,
                });
                self.gems.insert(p.handle, Rc::downgrade(&gem));
                gem
            });
        let mut fb = Framebuffer {
            width,
            height,
            fourcc,
            ..Default::default()
        };
        fb.handles[0] = p.handle;
        fb.pitches[0] = stride;
        fb.offsets[0] = offset;
        ioctl(&self.file, 0xb8, &mut fb)?;
        Ok(Rc::new(Buffer {
            gem,
            fb: fb.id,
            width,
            height,
            fourcc,
        }))
    }
    fn cpu_buffer(&mut self, width: u32, height: u32, fourcc: u32) -> Result<CpuBuffer> {
        let size = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .context("CPU buffer overflow")?;
        ensure!(
            size <= 256 * 1024 * 1024 && size > 0,
            "CPU buffer too large"
        );
        let heap = File::open("/dev/dma_heap/system")?;
        let mut alloc = HeapAlloc {
            len: size as u64,
            fd_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
            ..Default::default()
        };
        // SAFETY: DMA_HEAP_IOCTL_ALLOC writes a fixed-size allocation payload and returns a new fd.
        ensure!(
            unsafe { libc::ioctl(heap.as_raw_fd(), 0xc0184800u64 as _, &mut alloc) } == 0,
            "DMA heap allocation failed"
        );
        let file = unsafe { File::from_raw_fd(alloc.fd as i32) };
        let buffer = self.import(file.as_raw_fd(), width, height, width * 4, 0, fourcc)?;
        Ok(CpuBuffer {
            file,
            bytes: vec![0; size],
            buffer,
        })
    }
    fn wait(&mut self) -> Result<()> {
        if let Some(fence) = &self.pending {
            let mut p = libc::pollfd {
                fd: fence.as_raw_descriptor(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: p is a valid pollfd. Keep the fence and buffers pinned on a timeout.
            let n = unsafe { libc::poll(&mut p, 1, 1000) };
            ensure!(
                n > 0
                    && p.revents & libc::POLLIN != 0
                    && p.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
                "SDE release fence failed/timed out"
            );
        }
        self.pending = None;
        Ok(())
    }
    fn present(&mut self, buffer: Rc<Buffer>) -> Result<SafeDescriptor> {
        self.wait()?;
        let count = if self.split { 2 } else { 1 };
        ensure!(
            self.planes[..count]
                .iter()
                .all(|p| p.formats.contains(&buffer.fourcc)),
            "scanout planes do not support buffer format"
        );
        let mut req = Request::default();
        for p in &self.old_planes {
            p.off(&mut req);
        }
        ensure!(
            buffer.width % count as u32 == 0,
            "split scanout needs an even source width"
        );
        let w = self.width / count as u32;
        let source_w = buffer.width / count as u32;
        for (i, p) in self.planes[..count].iter().enumerate() {
            p.set(
                &mut req,
                self.crtc,
                buffer.fb,
                [i as u32 * source_w, 0, source_w, buffer.height],
                [i as i32 * w as i32, 0, w as i32, self.height as i32],
            );
        }
        for (index, p) in self.planes.iter().enumerate() {
            if let Some((zpos, _)) = p.props.get("zpos") {
                req.add(p.id, *zpos, index as u64);
            }
            // The desktop is opaque even when the guest's unused alpha bytes are zero.
            // Never inherit Android's per-layer coverage blending for the main scanout.
            if let Some((alpha, _)) = p.props.get("alpha") {
                req.add(p.id, *alpha, 65535);
            }
            if let Some((blend, _)) = p.props.get("blend_op") {
                req.add(p.id, *blend, 1); // SDE opaque
            }
        }
        let cursor_plane = &self.planes[count];
        cursor_plane.off(&mut req);
        if let Some(cursor) = self.cursor.as_ref().filter(|_| self.cursor_visible) {
            let (x, y) = self.cursor_xy;
            let left = x.max(0);
            let top = y.max(0);
            let right = (x as i64 + cursor.width as i64).min(self.width as i64);
            let bottom = (y as i64 + cursor.height as i64).min(self.height as i64);
            if right > left as i64 && bottom > top as i64 {
                // Replace the off properties: no duplicate property entries in an atomic object.
                req.0.remove(&cursor_plane.id);
                if let Some((zpos, _)) = cursor_plane.props.get("zpos") {
                    req.add(cursor_plane.id, *zpos, count as u64);
                }
                ensure!(
                    cursor_plane.formats.contains(&cursor.fourcc),
                    "cursor format unsupported"
                );
                cursor_plane.set(
                    &mut req,
                    self.crtc,
                    cursor.fb,
                    [
                        (left as i64 - x as i64) as u32,
                        (top as i64 - y as i64) as u32,
                        (right - left as i64) as u32,
                        (bottom - top as i64) as u32,
                    ],
                    [
                        left,
                        top,
                        (right - left as i64) as i32,
                        (bottom - top as i64) as i32,
                    ],
                );
            }
        }
        // SDE's private output fence is a pointer to u64, unlike standard OUT_FENCE_PTR (s32).
        let mut output = u64::MAX;
        req.add(self.crtc, self.output_offset, 0);
        req.add(
            self.crtc,
            self.output_fence,
            (&mut output as *mut u64) as u64,
        );
        let result = req.commit(&self.file, 0x200); // NONBLOCK; completion is PP_DONE, not flip event.
        let fence = if output <= i32::MAX as u64 {
            // SAFETY: successful property handling returned a newly owned sync_file fd.
            Some(unsafe { SafeDescriptor::from_raw_descriptor(output as i32) })
        } else {
            None
        };
        result?;
        self.current = Some(buffer);
        self.old_planes.clear();
        let fence = fence.context("SDE did not return an output fence")?;
        self.pending = Some(fence.try_clone()?);
        Ok(fence)
    }
}
impl Drop for Device {
    fn drop(&mut self) {
        base::info!(
            "kms: frames dmabuf={} cpu={}",
            self.gpu_frames,
            self.cpu_frames
        );
        let _ = self.wait();
        let mut req = Request::default();
        for p in self.planes.iter().chain(self.old_planes.iter()) {
            p.off(&mut req);
        }
        if let Err(e) = req.commit(&self.file, 0) {
            base::error!("kms: detach: {e:#}");
        }
        self.current = None;
        self.cursor = None;
        self.imports.clear();
        let _ = master(&self.file, false);
    }
}

struct Surface {
    device: Rc<RefCell<Device>>,
    cursor: bool,
    width: u32,
    height: u32,
    fourcc: u32,
    cpu: Option<CpuBuffer>,
    completion: Option<SafeDescriptor>,
}
impl GpuDisplaySurface for Surface {
    fn framebuffer(&mut self) -> Option<GpuDisplayFramebuffer> {
        if self.cpu.is_none() {
            self.cpu =
                match self
                    .device
                    .borrow_mut()
                    .cpu_buffer(self.width, self.height, self.fourcc)
                {
                    Ok(b) => Some(b),
                    Err(e) => {
                        base::error!("kms: CPU buffer: {e:#}");
                        return None;
                    }
                };
        }
        let cpu = self.cpu.as_mut()?;
        Some(GpuDisplayFramebuffer::new(
            VolatileSlice::new(cpu.bytes.as_mut_slice()),
            self.width * 4,
            4,
            self.fourcc,
        ))
    }
    fn set_buffer_fourcc(&mut self, fourcc: u32) {
        if self.fourcc != fourcc {
            self.cpu = None;
            self.fourcc = fourcc;
        }
    }
    fn flip(&mut self) {
        let result = (|| -> Result<()> {
            let cpu = self.cpu.as_ref().context("missing CPU framebuffer")?;
            let mut dev = self.device.borrow_mut();
            dev.wait()?;
            cpu.upload()?;
            if self.cursor {
                dev.cursor = Some(cpu.buffer.clone());
                dev.cursor_visible = true;
            } else {
                let _ = dev.present(cpu.buffer.clone())?;
                dev.cpu_frames += 1;
                if dev.cpu_frames == 1 {
                    base::info!("kms: first CPU scanout frame");
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            base::error!("kms: CPU flip: {e:#}");
        }
    }
    fn flip_to(
        &mut self,
        id: u32,
        acquire: Option<SemaphoreTimepoint>,
        release: Option<SemaphoreTimepoint>,
        _info: Option<FlipToExtraInfo>,
    ) -> Result<Waitable> {
        ensure!(
            !self.cursor && acquire.is_none() && release.is_none(),
            "unsupported KMS flip"
        );
        let mut dev = self.device.borrow_mut();
        let buffer = dev.imports.get(&id).context("unknown KMS import")?.clone();
        self.completion = Some(dev.present(buffer)?);
        dev.gpu_frames += 1;
        if dev.gpu_frames == 1 {
            base::info!("kms: first direct dmabuf scanout; PP_DONE fence returned");
        }
        Ok(Waitable::signaled())
    }
    fn take_flip_completion_fence(&mut self) -> Option<SafeDescriptor> {
        self.completion.take()
    }
    // A cursor-only commit would re-read the main dmabuf after releasing it to the guest.
    // Stage cursor changes until the next main frame, when its producer fence has been waited.
    fn set_position(&mut self, x: i32, y: i32) {
        if self.cursor {
            self.device.borrow_mut().cursor_xy = (x, y);
        }
    }
    fn set_cursor_visible(&mut self, visible: bool) {
        if self.cursor {
            self.device.borrow_mut().cursor_visible = visible;
        }
    }
}
impl Drop for Surface {
    fn drop(&mut self) {
        let mut dev = self.device.borrow_mut();
        if self.cursor {
            dev.cursor_visible = false;
            dev.cursor_surface = false;
        } else {
            dev.main_surface = false;
        }
    }
}
/// msm_drm only PRIME-imports mem_buf dma-bufs, and guest blobs are udmabufs. DroidVM's udmabuf
/// module (gunyah_host_mod/udmabuf) can export them dressed as mem_buf buffers; its `msm_prime`
/// switch is read at each create, so turning it on here -- before the guest allocates anything --
/// lets every later scanout import directly. Without the module the import is refused and the
/// frame falls back to the CPU copy as before. The previous value is put back on drop.
struct MsmPrime {
    path: std::path::PathBuf,
    previous: String,
}
impl MsmPrime {
    fn enable() -> Option<Self> {
        let path = std::fs::read_dir("/sys/module")
            .ok()?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("udmabuf_gki_"))
            .map(|e| e.path().join("parameters/msm_prime"))
            .find(|p| p.exists());
        let Some(path) = path else {
            base::warn!("kms: udmabuf msm_prime unavailable; guest scanouts will be CPU-copied");
            return None;
        };
        let previous = std::fs::read_to_string(&path).ok()?.trim().to_string();
        if let Err(e) = std::fs::write(&path, "1") {
            base::warn!("kms: cannot enable {}: {e}", path.display());
            return None;
        }
        base::info!("kms: {} enabled (was {previous})", path.display());
        Some(Self { path, previous })
    }
}
impl Drop for MsmPrime {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.path, &self.previous);
    }
}

/// Turns the backlight on at its current level. Zero means that blanking turned it off: use the
/// last level seen then.
fn panel_kick_backlight() {
    static LAST_LEVEL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(2500);
    let _ = std::fs::write("/sys/class/backlight/panel/bl_power", "0\n");
    if let Ok(s) = std::fs::read_to_string("/sys/class/backlight/panel/brightness") {
        let mut cur: i32 = s.trim().parse().unwrap_or(0);
        if cur > 0 {
            LAST_LEVEL.store(cur, std::sync::atomic::Ordering::Relaxed);
        } else {
            cur = LAST_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
        }
        let _ = std::fs::write("/sys/class/backlight/panel/brightness", format!("{cur}\n"));
    }
}

/// A CPU-written scanout buffer for exynos-drm. Not a DRM dumb buffer: exynos-drm never releases the dma-buf
/// behind a dumb buffer (each one stays attached to 19100000.drmdecon, held by nothing, until a phone reboot).
/// The memory is a sealed memfd
/// wrapped as a udmabuf and PRIME-imported, the path the zero-copy guest frames take, which exynos-drm does
/// release (udmabuf count unchanged across a session). udmabuf reaches card1 only (docs/safety.md rule 1).
struct DumbBuf {
    handle: u32,
    fb_id: u32,
    pitch: u32,
    size: usize,
    map: *mut u8,
    memfd: i32,
    dmabuf: i32,
}

#[repr(C)]
struct UdmabufCreate {
    memfd: u32,
    flags: u32,
    offset: u64,
    size: u64,
}

impl DumbBuf {
    /// `depth` 24 makes an XRGB8888 framebuffer, 32 an ARGB8888 one.
    fn create(file: &File, w: u32, h: u32, depth: u32) -> Result<Self> {
        let pitch = w * 4;
        let size = ((pitch as usize * h as usize) + 4095) & !4095;
        let mut buf = Self { handle: 0, fb_id: 0, pitch, size, map: std::ptr::null_mut(), memfd: -1, dmabuf: -1 };
        // SAFETY: plain syscalls on descriptors this function owns; every failure path ends in destroy().
        unsafe {
            let name = b"droidvm-scanout\0";
            buf.memfd = libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as i32;
            if buf.memfd < 0 || libc::ftruncate(buf.memfd, size as libc::off_t) < 0 {
                let err = std::io::Error::last_os_error();
                buf.destroy(file);
                bail!("scanout memfd: {err}");
            }
            // udmabuf requires F_SEAL_SHRINK and refuses F_SEAL_WRITE.
            libc::fcntl(buf.memfd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK);
            let dev = libc::open(b"/dev/udmabuf\0".as_ptr().cast(), libc::O_RDWR | libc::O_CLOEXEC);
            if dev < 0 {
                let err = std::io::Error::last_os_error();
                buf.destroy(file);
                bail!("open /dev/udmabuf: {err}");
            }
            let mut c = UdmabufCreate { memfd: buf.memfd as u32, flags: 0x01 /* UDMABUF_FLAGS_CLOEXEC */, offset: 0, size: size as u64 };
            buf.dmabuf = libc::ioctl(dev, 0x4018_7542u64 as _, &mut c);
            let err = std::io::Error::last_os_error();
            libc::close(dev);
            if buf.dmabuf < 0 {
                buf.destroy(file);
                bail!("UDMABUF_CREATE: {err}");
            }
            let map = libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED,
                buf.memfd, 0);
            if map == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                buf.destroy(file);
                bail!("mmap scanout memfd: {err}");
            }
            buf.map = map as *mut u8;
        }
        let mut p = Prime { fd: buf.dmabuf, ..Default::default() };
        if let Err(e) = ioctl(file, 0x2e, &mut p) {
            buf.destroy(file);
            return Err(e).context("PRIME_FD_TO_HANDLE scanout udmabuf");
        }
        buf.handle = p.handle;
        let mut fb = FbCmd { width: w, height: h, pitch, bpp: 32, depth, handle: buf.handle, ..Default::default() };
        if let Err(e) = ioctl(file, 0xae, &mut fb) {
            buf.destroy(file);
            return Err(e).context("ADDFB scanout udmabuf");
        }
        buf.fb_id = fb.fb_id;
        Ok(buf)
    }

    /// Writes CPU caches back to memory: the display controller does not snoop them.
    fn flush_cpu_cache(&self) {
        #[cfg(target_arch = "aarch64")]
        {
            const LINE: usize = 64;
            let base = self.map as usize;
            for addr in (base..base + self.size).step_by(LINE) {
                // SAFETY: cache maintenance by VA on the page-aligned mapping this buffer owns.
                unsafe { std::arch::asm!("dc civac, {0}", in(reg) addr) };
            }
            // SAFETY: barrier only.
            unsafe { std::arch::asm!("dsb sy") };
        }
    }

    fn destroy(&mut self, file: &File) {
        if !self.map.is_null() && self.size > 0 {
            // SAFETY: map/size came from mmap above.
            unsafe { libc::munmap(self.map.cast(), self.size) };
            self.map = std::ptr::null_mut();
        }
        if self.fb_id != 0 {
            let mut fid = self.fb_id;
            let _ = ioctl(file, 0xaf, &mut fid);
            self.fb_id = 0;
        }
        if self.handle != 0 {
            let _ = ioctl(file, 0x09, &mut GemClose { handle: self.handle, pad: 0 });
            self.handle = 0;
        }
        for fd in [&mut self.dmabuf, &mut self.memfd] {
            if *fd >= 0 {
                // SAFETY: owned descriptor, closed once.
                unsafe { libc::close(*fd) };
                *fd = -1;
            }
        }
    }
}

struct ExynosImport {
    file: Rc<File>,
    _dmabuf_fd: SafeDescriptor,
    _gem: Rc<Gem>,
    fb_id: u32,
}

impl Drop for ExynosImport {
    fn drop(&mut self) {
        let mut fid = self.fb_id;
        let _ = ioctl(&self.file, 0xaf, &mut fid);
    }
}

/// Exynos DRM atomic zero-copy scanout device (/dev/dri/card1).
/// Uses DRM_IOCTL_MODE_ATOMIC on the primary plane (just like Android vendor.hwcomposer-3) so
/// 64B-aligned 1088px-wide (stride=4352) buffers crop cleanly to SRC_W=1080 -> CRTC_W=1080
/// with zero CPU copy and zero diagonal skew. Non-native UEFI frames fall back to DumbBuf.
struct ExynosDevice {
    file: Rc<File>,
    conn_id: u32,
    crtc_id: u32,
    mode: Mode,
    width: u32,
    height: u32,
    primary: Plane,
    old_planes: Vec<Plane>,
    crtc_props: BTreeMap<String, (u32, u64)>,
    /// Full-panel partial-update rectangle, attached to every commit (see commit_primary_atomic).
    full_partial_blob: u32,
    bufs: [DumbBuf; 2],
    front: usize,
    frames: u64,
    dmabuf_frames: u64,
    imports: BTreeMap<u32, Rc<ExynosImport>>,
    gems: BTreeMap<u32, Weak<Gem>>,
    current_import: Option<Rc<ExynosImport>>,
    /// The current framebuffer was flushed again while its flip was pending.
    redraw_pending: bool,
    main_surface: bool,
    cursor_surface: bool,
    cursor: CursorState,
    /// Planes that may be able to show the pointer, best first. One that the driver refuses is
    /// dropped. With none left, the desktop goes on without a pointer.
    cursor_planes: Vec<Plane>,
    /// A plane that has shown the pointer is kept, whatever fails later.
    cursor_plane_works: bool,
    /// Created when the guest first shows a pointer. Only the one not on screen is drawn into.
    cursor_bufs: Option<[DumbBuf; 2]>,
    cursor_front: usize,
    /// Image generation and shift in `cursor_bufs[cursor_front]`.
    cursor_drawn: Option<(u64, (i32, i32))>,
    /// The pointer's plane is enabled on the CRTC.
    cursor_on: bool,
    /// Framebuffer of the last commit on the primary plane, for commits that only move the pointer.
    front_fb: u32,
    /// CRTC `OUT_FENCE_PTR` property. With it, guest flips are committed NONBLOCK and the
    /// out-fence is handed back as the flip completion fence, like upstream's SDE `PP_DONE`
    /// path (`Device::present`): the guest's RESOURCE_FLUSH completes when the panel has the
    /// frame, and the next commit waits for it. Without it, flips stay blocking.
    out_fence_prop: Option<u32>,
    /// Out-fence of the last NONBLOCK commit; waited before the next commit (upstream `wait`).
    pending: Option<SafeDescriptor>,
    blanked: bool,
}

impl ExynosDevice {
    /// Waits for the previous NONBLOCK commit's out-fence (upstream `Device::wait`). A fence that
    /// does not signal within 1 s fails the flip and is dropped, so the display cannot wedge.
    fn wait(&mut self) -> Result<()> {
        if let Some(fence) = self.pending.take() {
            let mut p = libc::pollfd {
                fd: fence.as_raw_descriptor(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: p is a valid pollfd for the duration of the call.
            let n = unsafe { libc::poll(&mut p, 1, 1000) };
            ensure!(
                n > 0
                    && p.revents & libc::POLLIN != 0
                    && p.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
                "exynos out-fence failed/timed out (n={n}, revents={:#x})",
                p.revents
            );
        }
        Ok(())
    }

    fn open(path: &Path) -> Result<Self> {
        let file = Rc::new(OpenOptions::new().read(true).write(true).open(path)?);
        ioctl(
            &file,
            0x0d,
            &mut ClientCap {
                capability: 2, // DRM_CLIENT_CAP_UNIVERSAL_PLANES
                value: 1,
            },
        )?;
        ioctl(
            &file,
            0x0d,
            &mut ClientCap {
                capability: 3, // DRM_CLIENT_CAP_ATOMIC
                value: 1,
            },
        )?;
        // Another client can still be master for a few seconds after One UI's composer was killed
        // (EBUSY). Every SETCRTC would then fail with EACCES and the GPU device could not start. Wait for the master to be free.
        let t0 = std::time::Instant::now();
        let mut got = master(&file, true);
        while got.is_err() && t0.elapsed() < std::time::Duration::from_secs(10) {
            std::thread::sleep(std::time::Duration::from_millis(100));
            got = master(&file, true);
        }
        match &got {
            Ok(()) if t0.elapsed() > std::time::Duration::from_millis(150) => base::info!(
                "kms-exynos: DRM master taken after waiting {} ms",
                t0.elapsed().as_millis()
            ),
            Ok(()) => {}
            Err(e) => base::warn!(
                "kms-exynos: DRM_IOCTL_SET_MASTER still failing after 10 s ({e:#}); {} hold {}; continuing",
                drm_holders(path),
                path.display()
            ),
        }
        let mut res = Resources::default();
        ioctl(&file, 0xa0, &mut res)?;
        let mut crtcs = vec![0u32; bounded(res.ncrtcs.max(1))?];
        let mut conns = vec![0u32; bounded(res.nconnectors.max(1))?];
        let mut encs = vec![0u32; bounded(res.nencoders.max(1))?];
        let mut fbs = vec![0u32; bounded(res.nfbs.max(1))?];
        res.crtcs = crtcs.as_mut_ptr() as u64;
        res.connectors = conns.as_mut_ptr() as u64;
        res.encoders = encs.as_mut_ptr() as u64;
        res.fbs = fbs.as_mut_ptr() as u64;
        ioctl(&file, 0xa0, &mut res)?;
        crtcs.truncate(res.ncrtcs as usize);
        conns.truncate(res.nconnectors as usize);

        let mut best: Option<(i32, u32, u32, Mode)> = None;
        for &cid in &conns {
            let mut c = Connector {
                id: cid,
                ..Default::default()
            };
            if ioctl(&file, 0xa7, &mut c).is_err() || c.connection != 1 || c.nmodes == 0 {
                continue;
            }
            if c.kind == 15 || c.kind == 18 {
                continue;
            }
            let mut modes = vec![Mode::default(); bounded(c.nmodes)?];
            let mut cencs = vec![0u32; bounded(c.nencoders.max(1))?];
            let mut props = vec![0u32; bounded(c.nprops.max(1))?];
            let mut pvals = vec![0u64; bounded(c.nprops.max(1))?];
            c.modes = modes.as_mut_ptr() as u64;
            c.encoders = cencs.as_mut_ptr() as u64;
            c.props = props.as_mut_ptr() as u64;
            c.values = pvals.as_mut_ptr() as u64;
            if ioctl(&file, 0xa7, &mut c).is_err() {
                continue;
            }
            cencs.truncate(c.nencoders as usize);
            let mut crtc_id = 0u32;
            if c.encoder != 0 {
                let mut e = Encoder {
                    id: c.encoder,
                    ..Default::default()
                };
                if ioctl(&file, 0xa6, &mut e).is_ok() && e.crtc != 0 {
                    crtc_id = e.crtc;
                }
            }
            if crtc_id == 0 {
                'enc: for &eid in &cencs {
                    let mut e = Encoder {
                        id: eid,
                        ..Default::default()
                    };
                    if ioctl(&file, 0xa6, &mut e).is_ok() {
                        for (ci, &cr) in crtcs.iter().enumerate() {
                            if ci < 32 && (e.possible_crtcs & (1u32 << ci)) != 0 {
                                crtc_id = cr;
                                break 'enc;
                            }
                        }
                    }
                }
            }
            if crtc_id == 0 {
                continue;
            }
            let prio = match c.kind {
                10 => 100,
                11 => 95,
                12 => 90,
                14 => 80,
                16 => 50,
                _ => 10,
            };
            // DROIDVM_KMS_HZ picks the panel mode with that refresh rate. Else the connector's
            // preferred mode.
            let want_hz: Option<u32> = std::env::var("DROIDVM_KMS_HZ").ok().and_then(|v| v.parse().ok());
            let mode = want_hz
                .and_then(|hz| modes.iter().find(|m| m.refresh == hz).copied())
                .or_else(|| modes.iter().find(|m| (m.kind & 8) != 0).copied())
                .unwrap_or(modes[0]);
            if best.as_ref().map_or(true, |(bp, _, _, _)| prio > *bp) {
                best = Some((prio, cid, crtc_id, mode));
            }
        }
        let (_, conn_id, crtc_id, mode) = best.context("no connected DRM connector/CRTC found")?;
        let crtc_index = crtcs
            .iter()
            .position(|id| *id == crtc_id)
            .context("CRTC index")?;
        ensure!(crtc_index < 32, "invalid CRTC index");
        let width = mode.hdisplay as u32;
        let height = mode.vdisplay as u32;

        // Discover primary plane and any stale HWC planes attached to this CRTC.
        let mut pr = PlaneResources::default();
        ioctl(&file, 0xb5, &mut pr)?;
        let mut pids = vec![0u32; bounded(pr.count)?];
        pr.planes = pids.as_mut_ptr() as u64;
        ioctl(&file, 0xb5, &mut pr)?;
        let mut primary: Option<Plane> = None;
        let mut old_planes = Vec::new();
        let mut cursor_planes: Vec<(u32, Plane)> = Vec::new();
        for pid in pids {
            let mut pi = PlaneInfo {
                id: pid,
                ..Default::default()
            };
            if ioctl(&file, 0xb6, &mut pi).is_err() {
                continue;
            }
            if pi.possible & (1u32 << crtc_index) == 0 {
                continue;
            }
            let mut formats = vec![0u32; bounded(pi.nformats.max(1))?];
            pi.formats = formats.as_mut_ptr() as u64;
            if ioctl(&file, 0xb6, &mut pi).is_err() {
                continue;
            }
            formats.truncate(pi.nformats as usize);
            let Ok(props) = properties(&file, pid, PLANE) else {
                continue;
            };
            let has_std = [
                "FB_ID", "CRTC_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X", "CRTC_Y",
                "CRTC_W", "CRTC_H",
            ]
            .iter()
            .all(|name| props.contains_key(*name));
            if !has_std {
                continue;
            }
            let kind = props.get("type").map(|p| p.1).unwrap_or(0);
            let plane = Plane {
                id: pid,
                props,
                formats,
            };
            if primary.is_none() && kind == 1 {
                primary = Some(plane);
                continue;
            }
            // Type 0 is an overlay plane, type 2 a cursor plane. A plane Android was using comes
            // last: it can still carry private state from Android's last frame.
            if kind != 1
                && (pi.crtc == 0 || pi.crtc == crtc_id)
                && plane.formats.contains(&DRM_FORMAT_ARGB8888)
            {
                let rank = 2 * u32::from(pi.crtc != 0) + u32::from(kind != 2);
                cursor_planes.push((rank, plane.clone()));
            }
            if pi.crtc == crtc_id {
                old_planes.push(plane);
            }
        }
        cursor_planes.sort_by_key(|(rank, _)| *rank);
        let cursor_planes: Vec<Plane> = cursor_planes.into_iter().map(|(_, p)| p).collect();
        base::debug!(
            "kms-exynos: pointer plane candidates {:?}",
            cursor_planes.iter().map(|p| p.id).collect::<Vec<_>>()
        );
        let primary = primary.context("no Exynos primary DRM plane found")?;
        let crtc_props = properties(&file, crtc_id, CRTC).unwrap_or_default();
        // Exynos command-mode DPU only transfers the CRTC's `partial_region` rectangle to the
        // panel on a plain (non-modeset) commit. Android HWC leaves that property at whatever One
        // UI's last frame damaged; a NULL blob keeps the DPU's previous region. So a session could
        // start with every guest frame clipped to a stale strip: the panel kept the cyan modeset
        // frame and nothing else, depending only on what One UI drew last. Pin a full-panel rect.
        // Blob layout (read back from HWC's own blobs): [x | y << 16, w | h << 16].
        let full_partial_blob = if crtc_props.contains_key("partial_region") {
            let rect: [u32; 2] = [0, (width & 0xffff) | ((height & 0xffff) << 16)];
            let mut cb = CreateBlob {
                data: rect.as_ptr() as u64,
                length: std::mem::size_of_val(&rect) as u32,
                blob_id: 0,
            };
            match ioctl(&file, 0xbd, &mut cb) {
                Ok(()) => cb.blob_id,
                Err(e) => {
                    base::warn!("kms-exynos: full partial_region blob not created: {e:#}");
                    0
                }
            }
        } else {
            0
        };

        let b0 = DumbBuf::create(&file, width, height, 24)?;
        let b1 = match DumbBuf::create(&file, width, height, 24) {
            Ok(b) => b,
            Err(e) => {
                let mut b0 = b0;
                b0.destroy(&file);
                return Err(e);
            }
        };
        let stride_px = (b0.pitch / 4) as usize;
        // SAFETY: b0.map covers height * pitch bytes.
        let px0 = unsafe { std::slice::from_raw_parts_mut(b0.map as *mut u32, b0.size / 4) };
        for y in 0..8usize.min(height as usize) {
            for x in 0..width as usize {
                px0[y * stride_px + x] = 0x0038_BDF8;
            }
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        // Force a real panel power cycle before lighting. When HWC dies, Samsung's exynos-drm
        // shutdown runs the panel display-off sequence, but the CRTC can stay ACTIVE in DRM state
        // with the same mode. Every later SETCRTC is then a no-op modeset, the panel's display-on
        // sequence never runs, and correct frames go out to a switched-off panel (seen live:
        // one panel_display_off_seq, no panel_display_on_seq, CRTC ACTIVE=1, black screen).
        // Disabling first makes the enable below always run display-on, whatever HWC left behind.
        let mut off = Crtc {
            id: crtc_id,
            ..Default::default()
        };
        match ioctl(&file, 0xa2, &mut off) {
            Ok(()) => base::info!("kms-exynos: CRTC {crtc_id} disabled before takeover (forces panel display-on)"),
            Err(e) => base::warn!("kms-exynos: CRTC {crtc_id} disable before takeover failed: {e:#}"),
        }
        let mut conn_arr = [conn_id];
        let mut crtc = Crtc {
            connectors: conn_arr.as_mut_ptr() as u64,
            nconnectors: 1,
            id: crtc_id,
            fb: b0.fb_id,
            valid: 1,
            mode,
            ..Default::default()
        };
        if let Err(e) = ioctl(&file, 0xa2, &mut crtc) {
            let mut b0 = b0;
            let mut b1 = b1;
            b0.destroy(&file);
            b1.destroy(&file);
            return Err(e).context("DRM_IOCTL_MODE_SETCRTC");
        }
        panel_kick_backlight();
        base::info!(
            "kms-exynos: {} conn={} crtc={} primary_plane={} old_planes={} mode={}x{}@{}Hz (atomic zero-copy KMS)",
            path.display(),
            conn_id,
            crtc_id,
            primary.id,
            old_planes.len(),
            width,
            height,
            mode.refresh
        );
        let out_fence_prop = crtc_props.get("OUT_FENCE_PTR").map(|p| p.0);
        base::info!(
            "kms-exynos: guest flips {} (CRTC OUT_FENCE_PTR {:?})",
            if out_fence_prop.is_some() {
                "NONBLOCK with out-fence completion"
            } else {
                "blocking, no completion fence"
            },
            out_fence_prop
        );
        Ok(Self {
            file,
            conn_id,
            crtc_id,
            mode,
            width,
            height,
            primary,
            old_planes,
            crtc_props,
            full_partial_blob,
            bufs: [b0, b1],
            front: 0,
            frames: 0,
            dmabuf_frames: 0,
            imports: BTreeMap::new(),
            gems: BTreeMap::new(),
            current_import: None,
            redraw_pending: false,
            main_surface: false,
            cursor_surface: false,
            cursor: CursorState::new(),
            cursor_planes,
            cursor_plane_works: false,
            cursor_bufs: None,
            cursor_front: 0,
            cursor_drawn: None,
            cursor_on: false,
            front_fb: 0,
            out_fence_prop,
            pending: None,
            blanked: false,
        })
    }

    fn import(
        &mut self,
        fd: i32,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
    ) -> Result<Rc<ExynosImport>> {
        // Non-native boot screens (e.g. UEFI 640x480 / 1280x800) fall back to the scaled dumb-FB path.
        ensure!(
            width == self.width && height == self.height,
            "exynos zero-copy requires native panel dimensions {}x{} (got {}x{})",
            self.width,
            self.height,
            width,
            height
        );
        ensure!(
            stride % 4 == 0 && stride as u64 >= width as u64 * 4,
            "invalid exynos stride {stride}"
        );
        // Exynos DPU reads fb->width as pixel stride (config->src.f_w = fb->width).
        // Match Android vendor.hwcomposer-3: fb.width = stride / 4 (1088 for 4352B/row) with
        // DRM_MODE_FB_MODIFIERS (flags=2, mod=0 linear) and atomic SRC_W = 1080 << 16 crop.
        let fb_width = stride / 4;
        let scanout_fourcc = match fourcc {
            DRM_FORMAT_ARGB8888 | DRM_FORMAT_XRGB8888 => DRM_FORMAT_XRGB8888,
            DRM_FORMAT_ABGR8888 | DRM_FORMAT_XBGR8888 => DRM_FORMAT_XBGR8888,
            other => bail!("unsupported exynos scanout format {other:#x}"),
        };
        let mut p = Prime {
            fd,
            ..Default::default()
        };
        ioctl(&self.file, 0x2e, &mut p).context("PRIME_FD_TO_HANDLE on exynos-drm")?;
        let gem = self
            .gems
            .get(&p.handle)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let gem = Rc::new(Gem {
                    file: self.file.clone(),
                    handle: p.handle,
                });
                self.gems.insert(p.handle, Rc::downgrade(&gem));
                gem
            });
        let mut fb = Framebuffer {
            width: fb_width,
            height,
            fourcc: scanout_fourcc,
            flags: 2, // DRM_MODE_FB_MODIFIERS (matches Android HWC linear FB)
            ..Default::default()
        };
        fb.handles[0] = p.handle;
        fb.pitches[0] = stride;
        fb.offsets[0] = offset;
        fb.modifiers[0] = 0; // DRM_FORMAT_MOD_LINEAR
        ioctl(&self.file, 0xb8, &mut fb).context("MODE_ADDFB2 on exynos-drm")?;
        // SAFETY: fd is a live dma-buf descriptor; F_DUPFD_CLOEXEC returns a newly owned fd.
        let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        ensure!(
            dup_fd >= 0,
            "dup udmabuf fd: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: dup_fd was just created by fcntl(F_DUPFD_CLOEXEC) and is exclusively owned here.
        let dmabuf_fd = unsafe { SafeDescriptor::from_raw_descriptor(dup_fd) };
        Ok(Rc::new(ExynosImport {
            file: self.file.clone(),
            _dmabuf_fd: dmabuf_fd,
            _gem: gem,
            fb_id: fb.id,
        }))
    }

    /// Commits `fb_id` on the primary plane. With `want_fence` and a CRTC `OUT_FENCE_PTR`, the
    /// commit is NONBLOCK and its out-fence is returned (and kept for the next `wait`), as
    /// upstream's SDE `Device::present` does; otherwise it blocks and returns None. Callers
    /// must `wait()` first: a NONBLOCK commit still in flight makes the next one fail (EBUSY).
    fn commit_primary_atomic(&mut self, fb_id: u32, want_fence: bool) -> Result<Option<SafeDescriptor>> {
        let pointer = self.prepare_cursor();
        let (result, refused) = kms_cursor::commit_with_fallback(pointer.is_some(), |with| {
            self.commit_planes(fb_id, want_fence, pointer.filter(|_| with))
        });
        if let Some(e) = refused {
            let plane = self.cursor_planes[0].id;
            if self.cursor_plane_works {
                base::warn!("kms-exynos: frame shown without the pointer (plane {plane}): {e:#}");
            } else {
                base::warn!("kms-exynos: plane {plane} cannot show the pointer: {e:#}");
                self.cursor_planes.remove(0);
                if self.cursor_planes.is_empty() {
                    base::error!("kms-exynos: no plane can show the pointer; it stays hidden");
                }
            }
        }
        if result.is_ok() {
            self.front_fb = fb_id;
        }
        result
    }

    /// Draws the pointer into the buffer that is not on screen, unless the current one already
    /// has this image. Returns the buffer and the plane position, or None to show no pointer.
    /// Like a commit, this must come after `wait()`: before that the panel may still read either.
    fn prepare_cursor(&mut self) -> Option<(usize, i32, i32)> {
        if self.blanked || self.cursor_planes.is_empty() {
            return None;
        }
        let place = self.cursor.placement((self.width, self.height))?;
        if self.cursor_bufs.is_none() {
            let make = || DumbBuf::create(&self.file, kms_cursor::SIZE, kms_cursor::SIZE, 32);
            let bufs = make().and_then(|mut a| match make() {
                Ok(b) => Ok([a, b]),
                Err(e) => {
                    a.destroy(&self.file);
                    Err(e)
                }
            });
            match bufs {
                Ok(bufs) => self.cursor_bufs = Some(bufs),
                Err(e) => {
                    base::error!("kms-exynos: no pointer buffers, it stays hidden: {e:#}");
                    self.cursor_planes.clear();
                    return None;
                }
            }
        }
        let want = (self.cursor.generation(), place.shift);
        if self.cursor_drawn != Some(want) {
            let back = 1 - self.cursor_front;
            let buf = &self.cursor_bufs.as_ref()?[back];
            // SAFETY: map covers size bytes, is page-aligned, and stays mapped while buf lives.
            let dst = unsafe { std::slice::from_raw_parts_mut(buf.map as *mut u32, buf.size / 4) };
            self.cursor.draw(dst, place.shift);
            buf.flush_cpu_cache();
            self.cursor_front = back;
            self.cursor_drawn = Some(want);
        }
        Some((self.cursor_front, place.x, place.y))
    }

    /// Commits a pointer change that no guest frame has carried along.
    fn poll_cursor(&mut self) {
        if self.blanked
            || self.front_fb == 0
            || !self.cursor.is_due(std::time::Instant::now())
            || self.flip_pending()
        {
            return;
        }
        let showing = !self.cursor_planes.is_empty()
            && self.cursor.placement((self.width, self.height)).is_some();
        if !showing && !self.cursor_on {
            self.cursor.settle();
            return;
        }
        let fb_id = self.front_fb;
        if let Err(e) = self.wait().and_then(|()| self.commit_primary_atomic(fb_id, true)) {
            base::warn!("kms-exynos: pointer update failed: {e:#}");
            self.cursor.settle();
        }
    }

    fn poll_interval(&self) -> std::time::Duration {
        let soon = !self.blanked && (self.cursor.is_dirty() || self.redraw_pending);
        std::time::Duration::from_millis(if soon { 4 } else { 50 })
    }

    fn commit_planes(
        &mut self,
        fb_id: u32,
        want_fence: bool,
        pointer: Option<(usize, i32, i32)>,
    ) -> Result<Option<SafeDescriptor>> {
        let mut req = Request::default();
        // Clear any stale Android HWC partial-update damage rect on the CRTC so Exynos DPU
        // always sends the full 1080x2340 frame to the command-mode OLED panel.
        if let Some((pr, _)) = self.crtc_props.get("partial_region") {
            req.add(self.crtc_id, *pr, self.full_partial_blob as u64);
        }
        if let Some((mo, _)) = self.crtc_props.get("modeset_only") {
            req.add(self.crtc_id, *mo, 0);
        }
        for p in &self.old_planes {
            p.off(&mut req);
        }
        self.primary.set(
            &mut req,
            self.crtc_id,
            fb_id,
            [0, 0, self.width, self.height],
            [0, 0, self.width as i32, self.height as i32],
        );
        if let Some((alpha, _)) = self.primary.props.get("alpha") {
            req.add(self.primary.id, *alpha, 65535);
        }
        if let Some((blend, _)) = self.primary.props.get("pixel blend mode") {
            req.add(self.primary.id, *blend, 0); // None / Opaque (matches Android HWC)
        }
        if let Some((zpos, _)) = self.primary.props.get("zpos") {
            req.add(self.primary.id, *zpos, 0);
        }
        if let Some((rot, _)) = self.primary.props.get("rotation") {
            req.add(self.primary.id, *rot, 1); // DRM_MODE_ROTATE_0
        }
        match (pointer, self.cursor_planes.first(), self.cursor_bufs.as_ref()) {
            (Some((idx, x, y)), Some(plane), Some(bufs)) => {
                // It may also be one of old_planes: replace the "off" from above.
                req.0.remove(&plane.id);
                let size = kms_cursor::SIZE;
                plane.set(
                    &mut req,
                    self.crtc_id,
                    bufs[idx].fb_id,
                    [0, 0, size, size],
                    [x, y, size as i32, size as i32],
                );
                for (name, value) in [
                    ("alpha", 65535),
                    ("pixel blend mode", 0), // DRM_MODE_BLEND_PREMULTI, as guests draw pointers
                    ("zpos", 1),
                    ("rotation", 1), // DRM_MODE_ROTATE_0
                ] {
                    if let Some((prop, _)) = plane.props.get(name) {
                        req.add(plane.id, *prop, value);
                    }
                }
            }
            (_, Some(plane), _) if self.cursor_on => {
                req.0.remove(&plane.id);
                plane.off(&mut req);
            }
            _ => {}
        }
        let fence_prop = self.out_fence_prop.filter(|_| want_fence);
        // Standard OUT_FENCE_PTR points at an s32 the kernel fills with a sync_file fd.
        let mut out_fd: i32 = -1;
        if let Some(prop) = fence_prop {
            req.add(self.crtc_id, prop, (&mut out_fd as *mut i32) as u64);
        }
        let result = req.commit(&self.file, if fence_prop.is_some() { 0x200 } else { 0 });
        let fence = if out_fd >= 0 {
            // SAFETY: the kernel returned a newly owned sync_file fd through OUT_FENCE_PTR.
            Some(unsafe { SafeDescriptor::from_raw_descriptor(out_fd) })
        } else {
            None
        };
        result?;
        self.old_planes.clear();
        self.cursor_on = pointer.is_some();
        self.cursor.settle();
        if self.cursor_on && !self.cursor_plane_works {
            self.cursor_plane_works = true;
            base::info!("kms-exynos: pointer shown on plane {}", self.cursor_planes[0].id);
        }
        if fence_prop.is_some() {
            let fence = fence.context("exynos-drm did not return an out-fence")?;
            self.pending = Some(fence.try_clone()?);
            return Ok(Some(fence));
        }
        Ok(None)
    }

    fn enter_blank(&mut self) {
        self.blanked = true;
        let _ = self.wait();
        // The CRTC is about to go: take the pointer's plane off it first.
        if self.cursor_on {
            let fb_id = self.front_fb;
            if let Err(e) = self.commit_primary_atomic(fb_id, false) {
                base::warn!("kms-exynos: hiding the pointer before blanking failed: {e:#}");
            }
        }
        // Disable CRTC via SETCRTC so exynos-drm runs panel_display_off_seq (true hardware sleep).
        let mut off = Crtc {
            id: self.crtc_id,
            ..Default::default()
        };
        match ioctl(&self.file, 0xa2, &mut off) {
            Ok(()) => base::debug!("kms-exynos: blanked panel via CRTC disable"),
            Err(e) => {
                base::warn!("kms-exynos: CRTC disable failed ({e:#}), falling back to black FB");
                // SAFETY: self.bufs[0].map is a valid mmap of self.bufs[0].size bytes.
                unsafe { std::ptr::write_bytes(self.bufs[0].map, 0, self.bufs[0].size); }
                self.bufs[0].flush_cpu_cache();
                if let Err(e2) = self.commit_primary_atomic(self.bufs[0].fb_id, false) {
                    base::warn!("kms-exynos: black FB commit failed: {e2:#}");
                }
            }
        }
    }

    fn exit_blank(&mut self) {
        self.blanked = false;
        let wake_fb = self
            .current_import
            .as_ref()
            .map(|imp| imp.fb_id)
            .unwrap_or(self.bufs[0].fb_id);
        let _ = self.wait();
        let mut conn_arr = [self.conn_id];
        let mut crtc = Crtc {
            connectors: conn_arr.as_mut_ptr() as u64,
            nconnectors: 1,
            id: self.crtc_id,
            fb: wake_fb,
            valid: 1,
            mode: self.mode,
            ..Default::default()
        };
        match ioctl(&self.file, 0xa2, &mut crtc) {
            Ok(()) => base::debug!("kms-exynos: woke panel via SETCRTC (fb={wake_fb})"),
            Err(e) => base::warn!("kms-exynos: wake SETCRTC failed ({e:#})"),
        }
        panel_kick_backlight();
        if let Err(e) = self.commit_primary_atomic(wake_fb, true) {
            base::warn!("kms-exynos: wake atomic commit failed: {e:#}");
        }
    }

    fn poll_blank(&mut self) {
        let want_blank = std::path::Path::new("/data/local/tmp/droidvm-kms-blank").exists();
        if want_blank && !self.blanked {
            self.enter_blank();
        } else if !want_blank && self.blanked {
            self.exit_blank();
        }
    }

    /// Presents an update that `present_import` skipped. The worker calls this at least every
    /// 50 ms, so the last update of a burst always reaches the panel.
    fn poll_redraw(&mut self) {
        if !self.redraw_pending || self.blanked || self.flip_pending() {
            return;
        }
        self.redraw_pending = false;
        if let Some(imp) = self.current_import.clone() {
            if let Err(e) = self.present_import(imp) {
                base::warn!("kms-exynos: deferred redraw failed: {e:#}");
            }
        }
    }

    fn flip_pending(&self) -> bool {
        let Some(pending) = self.pending.as_ref() else {
            return false;
        };
        let mut pfd = libc::pollfd {
            fd: pending.as_raw_descriptor(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid pollfd on owned sync_file fd.
        unsafe { libc::poll(&mut pfd, 1, 0) == 0 }
    }

    fn present_import(&mut self, imp: Rc<ExynosImport>) -> Result<Option<SafeDescriptor>> {
        // When host Power-button screen blanking is active, keep the panel off while retaining
        // current_import so waking restores the latest guest framebuffer immediately.
        if std::path::Path::new("/data/local/tmp/droidvm-kms-blank").exists() {
            if !self.blanked {
                self.enter_blank();
            }
            self.current_import = Some(imp);
            return Ok(None);
        }
        if self.blanked {
            self.current_import = Some(imp.clone());
            self.exit_blank();
            return Ok(None);
        }
        // UEFI GOP / GRUB flushes once per character (~2400 flushes to the exact same fb_id).
        // If we are still inside the same 120 Hz VSYNC window on the same framebuffer and the
        // previous out-fence is still pending, leave the update to `poll_redraw` instead of
        // stalling until VSYNC.
        if self.current_import.as_ref().map(|c| c.fb_id) == Some(imp.fb_id) && self.flip_pending() {
            self.redraw_pending = true;
            return Ok(None);
        }
        self.redraw_pending = false;
        // The previous guest frame must have reached the panel before the next commit.
        self.wait()?;
        if self.dmabuf_frames == 0 {
            // Hand-over from the boot/dumb framebuffers to the guest's own scanout: do it as a full
            // modeset (legacy SETCRTC), the one operation seen to reach the panel even in sessions
            // where plain flips never did (the cyan boot frame is one). Plain atomic flips follow.
            let mut conn_arr = [self.conn_id];
            let mut crtc = Crtc {
                connectors: conn_arr.as_mut_ptr() as u64,
                nconnectors: 1,
                id: self.crtc_id,
                fb: imp.fb_id,
                valid: 1,
                mode: self.mode,
                ..Default::default()
            };
            match ioctl(&self.file, 0xa2, &mut crtc) {
                Ok(()) => base::debug!("kms-exynos: guest scanout handed over by full modeset (fb={})", imp.fb_id),
                Err(e) => base::warn!("kms-exynos: hand-over modeset failed ({e:#}); continuing with atomic flips"),
            }
            panel_kick_backlight();
            let _ = std::fs::write("/sys/class/sec/tsp/enabled", "2,1\n");
        }
        let fence = self
            .commit_primary_atomic(imp.fb_id, true)
            .context("exynos atomic zero-copy flip")?;
        self.current_import = Some(imp);
        self.cursor
            .main_presented((self.width, self.height), std::time::Instant::now());
        self.dmabuf_frames += 1;
        self.frames += 1;
        if self.frames <= 3 {
            panel_kick_backlight();
            let _ = std::fs::write("/sys/class/sec/tsp/enabled", "2,1\n");
        }
        Ok(fence)
    }

    fn present_idx(&mut self, idx: usize, guest_size: (u32, u32)) -> Result<()> {
        self.wait()?;
        self.bufs[idx].flush_cpu_cache();
        self.redraw_pending = false;
        let fb_id = self.bufs[idx].fb_id;
        // Use NONBLOCK atomic commit with out-fence so UEFI/GRUB character flushes don't stall
        // synchronously on VSYNC inside the ioctl.
        let _ = self.commit_primary_atomic(fb_id, true)
            .context("exynos atomic dumb-FB flip")?;
        self.front = idx;
        self.cursor
            .main_presented(guest_size, std::time::Instant::now());
        self.frames += 1;
        if self.frames <= 3 {
            panel_kick_backlight();
            let _ = std::fs::write("/sys/class/sec/tsp/enabled", "2,1\n");
        }
        if self.frames == 1 || self.frames % 300 == 0 {
            base::debug!("kms-exynos: dumb-FB frame #{}", self.frames);
        }
        Ok(())
    }
}

impl Drop for ExynosDevice {
    fn drop(&mut self) {
        base::info!(
            "kms-exynos: closing after {} frames (atomic zero-copy={}, cpu={})",
            self.frames,
            self.dmabuf_frames,
            self.frames.saturating_sub(self.dmabuf_frames)
        );
        self.cursor.remove(std::time::Instant::now());
        // Take the guest's buffer off the plane with a commit before its framebuffer and handle go away.
        // A framebuffer that was still being scanned out when crosvm exited stayed pinned in exynos-drm
        // for good.
        if let Err(e) = self.wait() {
            base::warn!("kms-exynos: last out-fence before close: {e:#}");
        }
        // Swap the primary plane back to our own non-udmabuf dumb FB and wait on its out-fence
        // so exynos-drm synchronously unpins the last guest udmabuf before we destroy imports
        // and close /dev/dri/card1.
        if self.dmabuf_frames > 0 {
            let fb_id = self.bufs[0].fb_id;
            if let Err(e) = self.commit_primary_atomic(fb_id, false) {
                base::warn!("kms-exynos: dumb-FB handover before close failed: {e:#}");
            } else if let Err(e) = self.wait() {
                base::warn!("kms-exynos: dumb-FB out-fence before close failed: {e:#}");
            }
        }
        let mut req = Request::default();
        self.primary.off(&mut req);
        if let Some(plane) = self.cursor_planes.first().filter(|_| self.cursor_on) {
            plane.off(&mut req);
        }
        if let Err(e) = req.commit(&self.file, 0) {
            base::warn!("kms-exynos: plane-off commit before close failed: {e:#}");
        }
        self.current_import = None;
        self.imports.clear();
        self.bufs[0].destroy(&self.file);
        self.bufs[1].destroy(&self.file);
        for buf in self.cursor_bufs.iter_mut().flatten() {
            buf.destroy(&self.file);
        }
        if self.full_partial_blob != 0 {
            let mut db = DestroyBlob { blob_id: self.full_partial_blob };
            let _ = ioctl(&self.file, 0xbe, &mut db);
        }
        let _ = master(&self.file, false);
    }
}

struct ExynosSurface {
    device: Rc<RefCell<ExynosDevice>>,
    cursor: bool,
    width: u32,
    height: u32,
    staging: Vec<u8>,
    sx_lut: Vec<usize>,
    /// Out-fence of the last zero-copy flip, for `take_flip_completion_fence` (upstream `Surface`).
    completion: Option<SafeDescriptor>,
}

impl ExynosSurface {
    fn new(device: Rc<RefCell<ExynosDevice>>, cursor: bool, width: u32, height: u32) -> Self {
        let (dw, dh) = {
            let d = device.borrow();
            (d.width, d.height)
        };
        let needs_scale = !cursor && (width != dw || height != dh);
        let staging = if cursor {
            vec![0u8; (kms_cursor::SIZE * kms_cursor::SIZE * 4) as usize]
        } else if needs_scale {
            vec![0u8; (width as usize) * (height as usize) * 4]
        } else {
            Vec::new()
        };
        let sx_lut = if needs_scale && dw > 0 {
            (0..dw as usize)
                .map(|dx| ((dx as u64) * (width as u64) / (dw as u64)) as usize)
                .collect()
        } else {
            Vec::new()
        };
        Self {
            device,
            cursor,
            width,
            height,
            staging,
            sx_lut,
            completion: None,
        }
    }
}

impl GpuDisplaySurface for ExynosSurface {
    fn framebuffer(&mut self) -> Option<GpuDisplayFramebuffer> {
        if self.cursor {
            return Some(GpuDisplayFramebuffer::new(
                VolatileSlice::new(self.staging.as_mut_slice()),
                kms_cursor::SIZE * 4,
                4,
                DRM_FORMAT_ARGB8888,
            ));
        }
        let dev = self.device.borrow();
        if self.width == dev.width && self.height == dev.height {
            let back = 1 - dev.front;
            let buf = &dev.bufs[back];
            // SAFETY: buf.map stays mapped for the lifetime of ExynosDevice (held by Rc in self).
            let slice = unsafe { VolatileSlice::from_raw_parts(buf.map, buf.size) };
            Some(GpuDisplayFramebuffer::new(
                slice,
                buf.pitch,
                4,
                DRM_FORMAT_XRGB8888,
            ))
        } else {
            let need = (self.width as usize) * (self.height as usize) * 4;
            if self.staging.len() != need {
                self.staging.resize(need, 0);
            }
            Some(GpuDisplayFramebuffer::new(
                VolatileSlice::new(self.staging.as_mut_slice()),
                self.width * 4,
                4,
                DRM_FORMAT_XRGB8888,
            ))
        }
    }

    fn flip(&mut self) {
        let mut dev = self.device.borrow_mut();
        if self.cursor {
            dev.cursor.set_image(&self.staging, std::time::Instant::now());
            dev.poll_cursor();
            return;
        }
        let back = 1 - dev.front;
        if self.width != dev.width || self.height != dev.height {
            let sw = self.width as usize;
            let sh = self.height as usize;
            let dw = dev.width as usize;
            let dh = dev.height as usize;
            if sw > 0 && sh > 0 && self.staging.len() >= sw * sh * 4 && self.sx_lut.len() == dw {
                let dst_stride = (dev.bufs[back].pitch / 4) as usize;
                // SAFETY: staging is 4-byte aligned u8 slice of sw*sh*4 bytes; dst is mapped dumb FB.
                let src_px = unsafe {
                    std::slice::from_raw_parts(self.staging.as_ptr() as *const u32, sw * sh)
                };
                let dst_px = unsafe {
                    std::slice::from_raw_parts_mut(
                        dev.bufs[back].map as *mut u32,
                        dev.bufs[back].size / 4,
                    )
                };
                // Build each scaled row in cached RAM, then burst-copy (memcpy) into the
                // write-combining dumb FB mapping instead of 4-byte scalar WC writes.
                let mut row_buf = vec![0u32; dw];
                for dy in 0..dh {
                    let sy = ((dy as u64) * (sh as u64) / (dh as u64)) as usize;
                    let srow = &src_px[sy * sw..(sy + 1) * sw];
                    for (dst, &sx) in row_buf.iter_mut().zip(self.sx_lut.iter()) {
                        *dst = srow[sx];
                    }
                    let drow = &mut dst_px[dy * dst_stride..dy * dst_stride + dw];
                    drow.copy_from_slice(&row_buf);
                }
            }
        }
        if let Err(e) = dev.present_idx(back, (self.width, self.height)) {
            base::error!("kms-exynos: dumb-FB present failed: {e:#}");
        }
    }

    fn flip_to(
        &mut self,
        id: u32,
        acquire: Option<SemaphoreTimepoint>,
        release: Option<SemaphoreTimepoint>,
        _info: Option<FlipToExtraInfo>,
    ) -> Result<Waitable> {
        ensure!(
            !self.cursor && acquire.is_none() && release.is_none(),
            "unsupported Exynos KMS flip"
        );
        let mut dev = self.device.borrow_mut();
        let imp = dev
            .imports
            .get(&id)
            .context("unknown Exynos KMS import")?
            .clone();
        self.completion = dev.present_import(imp)?;
        Ok(Waitable::signaled())
    }

    fn take_flip_completion_fence(&mut self) -> Option<SafeDescriptor> {
        self.completion.take()
    }

    fn set_position(&mut self, x: i32, y: i32) {
        if self.cursor {
            let mut dev = self.device.borrow_mut();
            dev.cursor.set_position(x, y, std::time::Instant::now());
        }
    }

    fn set_cursor_hotspot(&mut self, hot_x: u32, hot_y: u32) {
        if self.cursor {
            self.device.borrow_mut().cursor.set_hotspot(hot_x, hot_y);
        }
    }

    fn set_cursor_visible(&mut self, visible: bool) {
        if self.cursor {
            let mut dev = self.device.borrow_mut();
            dev.cursor.set_visible(visible, std::time::Instant::now());
        }
    }

    /// The guest moved the pointer without changing its image.
    fn commit(&mut self) -> GpuDisplayResult<()> {
        if self.cursor {
            self.device.borrow_mut().poll_cursor();
        }
        Ok(())
    }
}

impl Drop for ExynosSurface {
    fn drop(&mut self) {
        let mut dev = self.device.borrow_mut();
        if self.cursor {
            dev.cursor.remove(std::time::Instant::now());
            dev.poll_cursor();
            dev.cursor_surface = false;
        } else {
            dev.main_surface = false;
        }
    }
}

enum KmsBackend {
    Sde(Rc<RefCell<Device>>),
    Exynos(Rc<RefCell<ExynosDevice>>),
}

pub struct DisplayKms {
    backend: KmsBackend,
    event: Event,
    _msm_prime: Option<MsmPrime>,
}
impl DisplayKms {
    pub fn new(path: &Path, split: bool) -> GpuDisplayResult<Self> {
        let (backend, msm_prime) = match Device::open(path, split) {
            Ok(dev) => (KmsBackend::Sde(Rc::new(RefCell::new(dev))), MsmPrime::enable()),
            Err(sde_err) => {
                base::info!(
                    "kms: SDE open failed ({sde_err:#}); trying Exynos atomic KMS on {}",
                    path.display()
                );
                let exynos = ExynosDevice::open(path).map_err(|e| {
                    GpuDisplayError::Listen(format!("KMS {}: {e:#}", path.display()))
                })?;
                // Never enable Qualcomm msm_prime on Exynos.
                (KmsBackend::Exynos(Rc::new(RefCell::new(exynos))), None)
            }
        };
        Ok(Self {
            backend,
            event: Event::new()?,
            _msm_prime: msm_prime,
        })
    }
}
impl AsRawDescriptor for DisplayKms {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.event.as_raw_descriptor()
    }
}
impl SysDisplayT for DisplayKms {}
impl DisplayT for DisplayKms {
    fn is_exynos_kms(&self) -> bool {
        matches!(self.backend, KmsBackend::Exynos(_))
    }
    fn poll_exynos_blank(&mut self) {
        if let KmsBackend::Exynos(ref exy) = self.backend {
            let mut exy = exy.borrow_mut();
            exy.poll_blank();
            exy.poll_redraw();
            exy.poll_cursor();
        }
    }
    fn exynos_poll_interval(&self) -> std::time::Duration {
        match &self.backend {
            KmsBackend::Exynos(exy) => exy.borrow().poll_interval(),
            KmsBackend::Sde(_) => std::time::Duration::from_millis(50),
        }
    }
    fn create_surface(
        &mut self,
        parent: Option<u32>,
        _id: u32,
        _scanout: Option<u32>,
        params: &DisplayParameters,
        _kind: SurfaceType,
    ) -> GpuDisplayResult<Box<dyn GpuDisplaySurface>> {
        let cursor = parent.is_some();
        // virtio-gpu cursors have no DisplayParameters; the passed default is a desktop size.
        let (width, height) = if cursor { (64, 64) } else { params.get_virtual_display_size() };
        match &self.backend {
            KmsBackend::Sde(device) => {
                let mut dev = device.borrow_mut();
                if width == 0 || height == 0 || width > 16384 || height > 16384
                    || (cursor && dev.cursor_surface)
                    || (!cursor && dev.main_surface)
                {
                    return Err(GpuDisplayError::CreateSurface);
                }
                if cursor {
                    dev.cursor_surface = true;
                } else {
                    dev.main_surface = true;
                }
                Ok(Box::new(Surface {
                    device: device.clone(),
                    cursor,
                    width,
                    height,
                    fourcc: DRM_FORMAT_ARGB8888,
                    cpu: None,
                    completion: None,
                }))
            }
            KmsBackend::Exynos(device) => {
                {
                    let mut dev = device.borrow_mut();
                    if width == 0 || height == 0 || width > 16384 || height > 16384
                        || (cursor && dev.cursor_surface)
                        || (!cursor && dev.main_surface)
                    {
                        return Err(GpuDisplayError::CreateSurface);
                    }
                    if cursor {
                        dev.cursor_surface = true;
                    } else {
                        dev.main_surface = true;
                    }
                }
                Ok(Box::new(ExynosSurface::new(device.clone(), cursor, width, height)))
            }
        }
    }
    fn import_resource(
        &mut self,
        id: u32,
        _surface: u32,
        resource: DisplayExternalResourceImport,
    ) -> Result<()> {
        let DisplayExternalResourceImport::Dmabuf {
            descriptor,
            offset,
            stride,
            modifiers,
            linear_layout_verified,
            width,
            height,
            fourcc,
        } = resource
        else {
            bail!("KMS requires dmabuf");
        };
        ensure!(
            modifiers == 0 || (modifiers == 0x00ff_ffff_ffff_ffff && linear_layout_verified),
            "KMS requires verified linear layout"
        );
        match &self.backend {
            KmsBackend::Sde(device) => {
                let mut dev = device.borrow_mut();
                let buffer = dev.import(
                    descriptor.as_raw_descriptor(),
                    width,
                    height,
                    stride,
                    offset,
                    fourcc,
                )?;
                dev.imports.insert(id, buffer);
                Ok(())
            }
            KmsBackend::Exynos(device) => {
                let mut dev = device.borrow_mut();
                let imp = dev.import(
                    descriptor.as_raw_descriptor(),
                    width,
                    height,
                    stride,
                    offset,
                    fourcc,
                )?;
                dev.imports.insert(id, imp);
                Ok(())
            }
        }
    }
    fn release_import(&mut self, id: u32, _surface: u32) {
        match &self.backend {
            KmsBackend::Sde(device) => {
                device.borrow_mut().imports.remove(&id);
            }
            KmsBackend::Exynos(device) => {
                device.borrow_mut().imports.remove(&id);
            }
        }
    }
}
