// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The guest's pointer for the Exynos KMS backend: what it looks like, where it goes, and when
//! moving it is worth a commit of its own. Nothing here touches DRM.
use std::time::{Duration, Instant};

/// Side of the cursor plane, in pixels. The virtio-gpu driver only uses 64x64 cursors.
pub const SIZE: u32 = 64;
const PIXELS: usize = (SIZE * SIZE) as usize;

/// While the guest draws at least this often, its next frame carries the pointer along. A commit
/// just for the pointer would take a refresh away from that frame.
const MAIN_ACTIVE: Duration = Duration::from_millis(25);
/// The longest a change waits for such a frame.
const MAX_WAIT: Duration = Duration::from_millis(12);

/// Where the plane goes and how far the image is shifted inside it. The plane always lies fully
/// on the panel, because the display controller may refuse very small or cropped planes. At an
/// edge the image moves within the plane instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub x: i32,
    pub y: i32,
    pub shift: (i32, i32),
}

pub struct CursorState {
    pixels: Vec<u32>,
    has_image: bool,
    generation: u64,
    position: (i32, i32),
    hotspot: (i32, i32),
    visible: bool,
    dirty_since: Option<Instant>,
    last_main: Option<Instant>,
    main_size: (u32, u32),
}

impl CursorState {
    pub fn new() -> Self {
        Self {
            pixels: vec![0; PIXELS],
            has_image: false,
            generation: 0,
            position: (0, 0),
            hotspot: (0, 0),
            visible: false,
            dirty_since: None,
            last_main: None,
            main_size: (0, 0),
        }
    }

    fn mark(&mut self, now: Instant) {
        self.dirty_since.get_or_insert(now);
    }

    /// Takes a new 64x64 ARGB8888 image.
    pub fn set_image(&mut self, bytes: &[u8], now: Instant) {
        if bytes.len() < PIXELS * 4 {
            return;
        }
        for (pixel, raw) in self.pixels.iter_mut().zip(bytes.chunks_exact(4)) {
            *pixel = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        }
        self.has_image = true;
        self.generation += 1;
        self.mark(now);
    }

    pub fn set_position(&mut self, x: i32, y: i32, now: Instant) {
        if self.position != (x, y) {
            self.position = (x, y);
            self.mark(now);
        }
    }

    pub fn set_hotspot(&mut self, x: u32, y: u32) {
        self.hotspot = (x.min(SIZE) as i32, y.min(SIZE) as i32);
    }

    pub fn set_visible(&mut self, visible: bool, now: Instant) {
        if self.visible != visible {
            self.visible = visible;
            self.mark(now);
        }
    }

    /// The cursor surface is gone, and its image with it.
    pub fn remove(&mut self, now: Instant) {
        self.set_visible(false, now);
        self.has_image = false;
    }

    /// A guest frame of this size reached the panel.
    pub fn main_presented(&mut self, size: (u32, u32), now: Instant) {
        self.main_size = size;
        self.last_main = Some(now);
    }

    /// The pointer on the panel now matches this state, or cannot be made to.
    pub fn settle(&mut self) {
        self.dirty_since = None;
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty_since.is_some()
    }

    /// Whether the pointer should get a commit of its own now.
    pub fn is_due(&self, now: Instant) -> bool {
        let Some(since) = self.dirty_since else {
            return false;
        };
        let main_active = self
            .last_main
            .is_some_and(|t| now.saturating_duration_since(t) < MAIN_ACTIVE);
        !main_active || now.saturating_duration_since(since) >= MAX_WAIT
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Where to show the pointer on this panel, or None when no part of it is visible.
    pub fn placement(&self, panel: (u32, u32)) -> Option<Placement> {
        if !self.visible || !self.has_image || panel.0 < SIZE || panel.1 < SIZE {
            return None;
        }
        // Guest frames that don't match the panel are scaled up to it. Keep the pointer's tip on
        // the same spot; the image itself is not scaled.
        let scale = |pos: i32, hot: i32, main: u32, panel: u32| -> i64 {
            if main == 0 || main == panel {
                return pos as i64;
            }
            (pos as i64 + hot as i64) * panel as i64 / main as i64 - hot as i64
        };
        let x = scale(self.position.0, self.hotspot.0, self.main_size.0, panel.0);
        let y = scale(self.position.1, self.hotspot.1, self.main_size.1, panel.1);
        let px = x.clamp(0, (panel.0 - SIZE) as i64);
        let py = y.clamp(0, (panel.1 - SIZE) as i64);
        let (dx, dy) = (x - px, y - py);
        if dx.abs() >= SIZE as i64 || dy.abs() >= SIZE as i64 {
            return None;
        }
        Some(Placement {
            x: px as i32,
            y: py as i32,
            shift: (dx as i32, dy as i32),
        })
    }

    /// Draws the image, shifted, into a 64x64 plane buffer. The rest becomes transparent.
    pub fn draw(&self, dst: &mut [u32], shift: (i32, i32)) {
        let size = SIZE as i32;
        for (i, pixel) in dst.iter_mut().take(PIXELS).enumerate() {
            let sx = i as i32 % size - shift.0;
            let sy = i as i32 / size - shift.1;
            *pixel = if (0..size).contains(&sx) && (0..size).contains(&sy) {
                self.pixels[(sy * size + sx) as usize]
            } else {
                0
            };
        }
    }
}

/// Runs `commit(true)`, which includes the pointer. If that fails, runs `commit(false)`, so that
/// a pointer the display controller refuses never costs the desktop its frame. Returns the
/// result, and the pointer's error if only the commit without it worked.
pub fn commit_with_fallback<T, E>(
    has_pointer: bool,
    mut commit: impl FnMut(bool) -> Result<T, E>,
) -> (Result<T, E>, Option<E>) {
    if !has_pointer {
        return (commit(false), None);
    }
    match commit(true) {
        Ok(value) => (Ok(value), None),
        Err(refused) => match commit(false) {
            Ok(value) => (Ok(value), Some(refused)),
            Err(e) => (Err(e), None),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PANEL: (u32, u32) = (1080, 2340);

    fn image() -> Vec<u8> {
        (0..PIXELS as u32).flat_map(|i| (0xff00_0000 | i).to_le_bytes()).collect()
    }
    fn shown(x: i32, y: i32) -> CursorState {
        let now = Instant::now();
        let mut c = CursorState::new();
        c.main_presented(PANEL, now);
        c.set_visible(true, now);
        c.set_image(&image(), now);
        c.set_position(x, y, now);
        c
    }

    #[test]
    fn hidden_until_shown_with_an_image() {
        let now = Instant::now();
        let mut c = CursorState::new();
        assert_eq!(c.placement(PANEL), None);
        c.set_visible(true, now);
        assert_eq!(c.placement(PANEL), None);
        c.set_image(&image(), now);
        assert!(c.placement(PANEL).is_some());
        c.remove(now);
        c.set_visible(true, now);
        assert_eq!(c.placement(PANEL), None, "a new surface must not show the old image");
    }

    #[test]
    fn plane_stays_on_the_panel() {
        for x in -80..1160 {
            for y in [-80, -63, -1, 0, 1000, 2276, 2277, 2339, 2340] {
                let Some(p) = shown(x, y).placement(PANEL) else {
                    assert!(x <= -64 || y <= -64 || x >= 1080 || y >= 2340);
                    continue;
                };
                assert!(p.x >= 0 && p.y >= 0 && p.x <= 1080 - 64 && p.y <= 2340 - 64);
                assert_eq!((p.x + p.shift.0, p.y + p.shift.1), (x, y));
            }
        }
    }

    #[test]
    fn draw_shifts_and_clears() {
        let c = shown(-10, 2330);
        let p = c.placement(PANEL).unwrap();
        assert_eq!(p.shift, (-10, 54));
        let mut dst = vec![0xdead_beef; PIXELS];
        c.draw(&mut dst, p.shift);
        assert_eq!(dst[0], 0);
        assert_eq!(dst[54 * 64], 0xff00_0000 | 10);
        assert_eq!(dst[54 * 64 + 53], 0xff00_0000 | 63);
        assert_eq!(dst[54 * 64 + 54], 0);
    }

    #[test]
    fn scaled_guest_keeps_the_tip_in_place() {
        let now = Instant::now();
        let mut c = shown(270 - 5, 585 - 7);
        c.set_hotspot(5, 7);
        c.main_presented((540, 1170), now);
        let p = c.placement(PANEL).unwrap();
        assert_eq!((p.x + 5, p.y + 7), (540, 1170));
    }

    #[test]
    fn moves_ride_on_frames_only_while_there_are_frames() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut c = shown(1, 1);
        c.settle();
        c.main_presented(PANEL, t);
        assert!(!c.is_due(t));
        c.set_position(2, 2, t + ms(1));
        c.set_position(3, 3, t + ms(9));
        assert!(!c.is_due(t + ms(10)));
        assert!(c.is_due(t + ms(13)), "waits from the first change, not the last");
        c.settle();
        c.set_position(4, 4, t + ms(200));
        assert!(c.is_due(t + ms(200)), "a still desktop moves the pointer at once");
        c.settle();
        c.set_position(4, 4, t + ms(300));
        assert!(!c.is_dirty());
    }

    #[test]
    fn refused_pointer_never_costs_the_frame() {
        let mut calls = Vec::new();
        let (r, refused) = commit_with_fallback(true, |p| {
            calls.push(p);
            if p { Err("no plane") } else { Ok(7) }
        });
        assert_eq!((r, refused), (Ok(7), Some("no plane")));
        assert_eq!(calls, [true, false]);
        let (r, refused) = commit_with_fallback(true, |_| Err::<i32, _>("busy"));
        assert_eq!((r, refused), (Err("busy"), None), "not the pointer's fault");
        let (r, refused) = commit_with_fallback(false, |p| if p { Err("x") } else { Ok(1) });
        assert_eq!((r, refused), (Ok(1), None));
    }
}
