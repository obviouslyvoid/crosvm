// Copyright 2020 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::sync::Arc;

use anyhow::Context;
use base::errno_result;
use base::ioctl_with_ref;
use base::warn;
use base::Error;
use base::Event;
use base::Result;
use base::SafeDescriptor;
use hypervisor::kvm::KvmVcpu;
use hypervisor::kvm::KvmVm;
use hypervisor::DeviceKind;
use hypervisor::IrqRoute;
use hypervisor::IrqSource;
use hypervisor::Vm;
use kvm_sys::*;
use snapshot::AnySnapshot;
use sync::Mutex;

use crate::IrqChip;
use crate::IrqChipAArch64;

/// Default ARM routing table.  AARCH64_GIC_NR_SPIS pins go to VGIC.
fn kvm_default_irq_routing_table() -> Vec<IrqRoute> {
    let mut routes: Vec<IrqRoute> = Vec::new();

    for i in 0..AARCH64_GIC_NR_SPIS {
        routes.push(IrqRoute::gic_irq_route(i));
    }

    routes
}

/// Message-based interrupts (`--mbi-spis`): the SPIs behind the guest's GICv2m frame.
///
/// There is no ITS, so an MSI message is a write of an INTID to the frame's doorbell, and KVM can
/// deliver it as an edge on that SPI: the vector's own GSI is routed to the SPI's pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Mbi {
    base_spi: u32,
    count: u32,
    doorbell: u64,
}

impl Mbi {
    /// The route that raises the SPI an MSI message names, or `None` if it names none of them.
    fn route(&self, route: &IrqRoute) -> Option<IrqRoute> {
        let IrqSource::Msi { address, data } = route.source else {
            return Some(*route);
        };
        let spi = data.checked_sub(32)?;
        if address != self.doorbell || !(self.base_spi..self.base_spi + self.count).contains(&spi) {
            return None;
        }
        Some(IrqRoute {
            gsi: route.gsi,
            source: IrqRoute::gic_irq_route(spi).source,
        })
    }
}

/// IrqChip implementation where the entire IrqChip is emulated by KVM.
///
/// This implementation will use the KVM API to create and configure the in-kernel irqchip.
pub struct KvmKernelIrqChip {
    pub(super) vm: KvmVm,
    pub(super) vcpus: Arc<Mutex<Vec<Option<KvmVcpu>>>>,
    vgic: SafeDescriptor,
    device_kind: DeviceKind,
    pub(super) routes: Arc<Mutex<Vec<IrqRoute>>>,
    mbi: Arc<Mutex<Option<Mbi>>>,
}

// These constants indicate the address space used by the ARM vGIC.
const AARCH64_GIC_DIST_SIZE: u64 = 0x10000;
const AARCH64_GIC_CPUI_SIZE: u64 = 0x20000;

// These constants indicate the placement of the GIC registers in the physical
// address space.
const AARCH64_GIC_DIST_BASE: u64 = 0x40000000 - AARCH64_GIC_DIST_SIZE;
const AARCH64_GIC_CPUI_BASE: u64 = AARCH64_GIC_DIST_BASE - AARCH64_GIC_CPUI_SIZE;
const AARCH64_GIC_REDIST_SIZE: u64 = 0x20000;

// Number of SPIs the board wires itself.
pub const AARCH64_GIC_NR_SPIS: u32 = 32;
// Number of SPIs after those that `--mbi-spis` can use. The size of the vGIC is set when it is
// created, before the board says how many it wants, so there is always room for them.
const AARCH64_GIC_NR_MBI_SPIS: u32 = 64;
// The SPIs plus the SGIs (16) and PPIs (16). KVM takes a multiple of 32.
pub const AARCH64_GIC_NR_IRQS: u32 = 32 + AARCH64_GIC_NR_SPIS + AARCH64_GIC_NR_MBI_SPIS;

impl KvmKernelIrqChip {
    /// Construct a new KvmKernelIrqchip.
    pub fn new(vm: KvmVm, num_vcpus: usize) -> Result<KvmKernelIrqChip> {
        let cpu_if_addr: u64 = AARCH64_GIC_CPUI_BASE;
        let dist_if_addr: u64 = AARCH64_GIC_DIST_BASE;
        let redist_addr: u64 = dist_if_addr - (AARCH64_GIC_REDIST_SIZE * num_vcpus as u64);
        let raw_cpu_if_addr = &cpu_if_addr as *const u64;
        let raw_dist_if_addr = &dist_if_addr as *const u64;
        let raw_redist_addr = &redist_addr as *const u64;

        let cpu_if_attr = kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V2_ADDR_TYPE_CPU as u64,
            addr: raw_cpu_if_addr as u64,
            flags: 0,
        };
        let redist_attr = kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V3_ADDR_TYPE_REDIST as u64,
            addr: raw_redist_addr as u64,
            flags: 0,
        };
        let mut dist_attr = kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            addr: raw_dist_if_addr as u64,
            attr: 0,
            flags: 0,
        };

        let (vgic, device_kind, cpu_redist_attr, dist_attr_attr) =
            match vm.create_device(DeviceKind::ArmVgicV3) {
                Err(_) => (
                    vm.create_device(DeviceKind::ArmVgicV2)?,
                    DeviceKind::ArmVgicV2,
                    cpu_if_attr,
                    KVM_VGIC_V2_ADDR_TYPE_DIST as u64,
                ),
                Ok(vgic) => (
                    vgic,
                    DeviceKind::ArmVgicV3,
                    redist_attr,
                    KVM_VGIC_V3_ADDR_TYPE_DIST as u64,
                ),
            };
        dist_attr.attr = dist_attr_attr;

        // SAFETY:
        // Safe because we allocated the struct that's being passed in
        let ret = unsafe { ioctl_with_ref(&vgic, KVM_SET_DEVICE_ATTR, &cpu_redist_attr) };
        if ret != 0 {
            return errno_result();
        }

        // SAFETY:
        // Safe because we allocated the struct that's being passed in
        let ret = unsafe { ioctl_with_ref(&vgic, KVM_SET_DEVICE_ATTR, &dist_attr) };
        if ret != 0 {
            return errno_result();
        }

        // We need to tell the kernel how many irqs to support with this vgic
        let nr_irqs: u32 = AARCH64_GIC_NR_IRQS;
        let nr_irqs_ptr = &nr_irqs as *const u32;
        let nr_irqs_attr = kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            attr: 0,
            addr: nr_irqs_ptr as u64,
            flags: 0,
        };
        // SAFETY:
        // Safe because we allocated the struct that's being passed in
        let ret = unsafe { ioctl_with_ref(&vgic, KVM_SET_DEVICE_ATTR, &nr_irqs_attr) };
        if ret != 0 {
            return errno_result();
        }

        Ok(KvmKernelIrqChip {
            vm,
            vcpus: Arc::new(Mutex::new((0..num_vcpus).map(|_| None).collect())),
            vgic,
            device_kind,
            routes: Arc::new(Mutex::new(kvm_default_irq_routing_table())),
            mbi: Arc::new(Mutex::new(None)),
        })
    }

    /// Attempt to create a shallow clone of this aarch64 KvmKernelIrqChip instance.
    pub(super) fn arch_try_clone(&self) -> Result<Self> {
        Ok(KvmKernelIrqChip {
            vm: self.vm.try_clone()?,
            vcpus: self.vcpus.clone(),
            vgic: self.vgic.try_clone()?,
            device_kind: self.device_kind,
            routes: self.routes.clone(),
            mbi: self.mbi.clone(),
        })
    }

    /// The route to give KVM for `route`, or `None` for an MSI message nothing can deliver.
    pub(super) fn arch_route(&self, route: IrqRoute) -> Option<IrqRoute> {
        let Some(mbi) = *self.mbi.lock() else {
            return Some(route);
        };
        let routed = mbi.route(&route);
        if routed.is_none() {
            warn!(
                "MBI: gsi {} message {:?} is not an MBI SPI, dropped",
                route.gsi, route.source
            );
        }
        routed
    }
}

impl IrqChipAArch64 for KvmKernelIrqChip {
    fn try_box_clone(&self) -> Result<Box<dyn IrqChipAArch64>> {
        Ok(Box::new(self.try_clone()?))
    }

    fn as_irq_chip(&self) -> &dyn IrqChip {
        self
    }

    fn as_irq_chip_mut(&mut self) -> &mut dyn IrqChip {
        self
    }

    fn get_vgic_version(&self) -> DeviceKind {
        self.device_kind
    }

    /// Route each SPI and give it an edge line, for a guest that writes the frame's doorbell.
    fn enable_mbi(&mut self, base_spi: u32, count: u32, doorbell: u64) -> Result<Vec<Event>> {
        if base_spi != AARCH64_GIC_NR_SPIS || count > AARCH64_GIC_NR_MBI_SPIS {
            return Err(Error::new(libc::EINVAL));
        }
        let spis = base_spi..base_spi + count;
        {
            let mut routes = self.routes.lock();
            routes.retain(|r| !spis.contains(&r.gsi));
            routes.extend(spis.clone().map(IrqRoute::gic_irq_route));
            self.vm.set_gsi_routing(&routes)?;
        }
        let mut events = Vec::new();
        for spi in spis {
            let event = Event::new()?;
            self.vm.register_irqfd(spi, &event, None)?;
            events.push(event);
        }
        *self.mbi.lock() = Some(Mbi {
            base_spi,
            count,
            doorbell,
        });
        Ok(events)
    }

    fn snapshot(&self, _cpus_num: usize) -> anyhow::Result<AnySnapshot> {
        if self.device_kind == DeviceKind::ArmVgicV3 {
            let save_gic_attr = kvm_device_attr {
                group: KVM_DEV_ARM_VGIC_GRP_CTRL,
                attr: KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES as u64,
                addr: 0,
                flags: 0,
            };
            // SAFETY:
            // Safe because we allocated the struct that's being passed in
            // Safe because the device interrupts get stored in guest memory
            let ret = unsafe { ioctl_with_ref(&self.vgic, KVM_SET_DEVICE_ATTR, &save_gic_attr) };
            if ret != 0 {
                return errno_result()
                    .context("ioctl KVM_SET_DEVICE_ATTR for save_gic_attr failed.")?;
            }
        }
        AnySnapshot::to_any(())
    }

    fn restore(&mut self, _data: AnySnapshot, _vcpus_num: usize) -> anyhow::Result<()> {
        // SAVE_PENDING_TABLES operation wrote the pending tables into guest memory.
        // Assumption is that no work is necessary on restore of IrqChip.
        Ok(())
    }

    fn finalize(&self) -> Result<()> {
        let init_gic_attr = kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: KVM_DEV_ARM_VGIC_CTRL_INIT as u64,
            addr: 0,
            flags: 0,
        };

        // SAFETY:
        // Safe because we allocated the struct that's being passed in
        let ret = unsafe { ioctl_with_ref(&self.vgic, KVM_SET_DEVICE_ATTR, &init_gic_attr) };
        if ret != 0 {
            return errno_result();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MBI: Mbi = Mbi {
        base_spi: 32,
        count: 64,
        doorbell: 0x7040,
    };

    fn msi(address: u64, data: u32) -> IrqRoute {
        IrqRoute {
            gsi: 200,
            source: IrqSource::Msi { address, data },
        }
    }

    #[test]
    fn an_msi_message_raises_the_spi_it_names() {
        // INTID 64 is SPI 32, the first of the frame's.
        for (data, spi) in [(64, 32), (127, 95)] {
            let route = MBI.route(&msi(0x7040, data)).unwrap();
            assert_eq!(route.gsi, 200);
            assert_eq!(route.source, IrqRoute::gic_irq_route(spi).source);
        }
    }

    #[test]
    fn a_message_for_something_else_is_dropped() {
        for route in [
            msi(0x7040, 63),
            msi(0x7040, 128),
            msi(0x7040, 0),
            msi(0x8040, 64),
        ] {
            assert!(MBI.route(&route).is_none());
        }
    }

    #[test]
    fn a_wired_line_keeps_its_route() {
        let line = IrqRoute::gic_irq_route(5);
        assert_eq!(MBI.route(&line).unwrap().source, line.source);
    }
}
