#![cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64")),
    allow(dead_code)
)]

mod affinity;
mod boot;
mod irq;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod kvm;
mod memory;
mod mmio;
mod net;
mod notify;
mod pci;
mod pl011;
mod pl031;
mod slot;
mod snapshot;
mod virtio;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};

use crate::memory::{DEFAULT_SLOT_MAX_RAM_MIB, MAX_RAM_SIZE, MIN_RAM_SIZE};
use crate::net::{parse_forward, parse_mac, ForwardSpec, DEFAULT_GUEST_MAC};
use crate::notify::validate_notify_fd;
use crate::pl011::DEFAULT_CONSOLE_MAX_BYTES;
use crate::virtio::blk::DiskSyncMode;
use crate::virtio::cow::{
    parse_byte_size, DiskMode, IsolationProfile, DEFAULT_DISK_QUOTA, DEFAULT_DISK_RAM_BUDGET,
    MAX_COW_CHAIN_DEPTH,
};
use crate::virtio::fs::{parse_share_spec, ShareConfig};
use crate::virtio::metal::{
    parse_gpu_bar_size, parse_metal_api_level, GpuFamily, GpuMode, GpuProfile,
    DEFAULT_LINUX_GPU_MIB, DEFAULT_MAX_GPU_SLOTS, MAX_GPU_MIB, MIN_GPU_MIB,
};

const PCI_SLOT_VIRTIO_RNG: u8 = 31;

#[derive(Debug, Clone)]
struct DiskSpec {
    path: PathBuf,
    read_only: bool,
}

#[derive(Debug, Clone)]
struct CliConfig {
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    restore: Option<PathBuf>,
    slot_wait_fd: Option<RawFd>,
    max_ram_mib: usize,
    ready_fd: Option<RawFd>,
    control_sock: Option<PathBuf>,
    root_disk: Option<PathBuf>,
    root_disk_base: Option<PathBuf>,
    disk_layers: Vec<PathBuf>,
    cow_store: Option<PathBuf>,
    disk_mode: DiskMode,
    disk_ram_budget: u64,
    disk_quota: u64,
    auto_remove: bool,
    extra_disks: Vec<DiskSpec>,
    shares: Vec<ShareConfig>,
    notify_fd: Option<RawFd>,
    watch_paths: Vec<PathBuf>,
    memory_mib: usize,
    cpus: usize,
    boot_args: String,
    cmdline_file: Option<PathBuf>,
    console_log: Option<PathBuf>,
    console_max: u64,
    pin_cpus: Option<String>,
    state_file: Option<PathBuf>,
    disk_sync: DiskSyncMode,
    mac: [u8; 6],
    mac_explicit: bool,
    forwards: Vec<ForwardSpec>,
    restrict: bool,
    hugepages: bool,
    isolation: IsolationProfile,
    net_unix: Option<PathBuf>,
    gpu: bool,
    gpu_memory_mib: usize,
    gpu_bar_size: Option<u64>,
    gpu_max_slots: u32,
    gpu_worker: Option<(&'static str, PathBuf)>,
    gpu_trace: Option<PathBuf>,
    gpu_profile: GpuProfile,
}

fn default_linux_gpu_mib(memory_mib: usize) -> usize {
    if memory_mib >= 2048 {
        (memory_mib / 2).min(1024)
    } else {
        DEFAULT_LINUX_GPU_MIB
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: kido-vmm (--kernel PATH --initrd PATH | --restore SNAPSHOT_DIR | --slot-wait FD) \
         [--disk PATH [--disk-base PATH] [--disk-layer PATH ...] [--cow-store DIR]] \
         [--disk-mode auto|ephemeral|persistent] [--disk-ram-budget SIZE] [--disk-quota SIZE] [--rm] \
         [--extra-disk PATH] [--extra-disk-ro PATH] \
         [--share NAME=DIR] [--share-ro NAME=DIR] [--notify-fd N --watch DIR ...] \
         [--memory MIB] [--max-ram-mib MIB] [--cpus N] [--boot-args STR | --cmdline-file PATH] \
         [--console-log PATH | --console PATH] [--console-max BYTES] [--pin-cpus LIST] \
         [--state-file PATH] [--control-sock PATH] [--ready-fd N] [--disk-sync full|none] \
         [--mac AA:BB:CC:DD:EE:FF] [--forward tcp|udp:HOST_IP:HOST_PORT:[GUEST_IP:]GUEST_PORT] \
         [--restrict | --net-unix PATH] [--hugepages] [--isolation standard|strict] \
         [--gpu] [--gpu-memory MIB] [--gpu-bar-size SIZE] [--gpu-max-slots N] \
         [--gpu-worker PATH] [--gpu-trace PATH] \
         [--gpu-mode auto|compute|graphics] [--gpu-min-metal 2|3|4] [--gpu-max-metal 2|3|4] \
         [--gpu-min-family FAMILY] [--gpu-max-family FAMILY] [--version]"
    );
    std::process::exit(2);
}

fn validate_passed_fd(fd: RawFd, flag: &str) -> Result<RawFd, String> {
    if fd < 3 {
        return Err(format!("invalid {flag} '{fd}' (must be >= 3)"));
    }
    Ok(fd)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliConfig, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let mut kernel: Option<PathBuf> = None;
    let mut initrd: Option<PathBuf> = None;
    let mut restore: Option<PathBuf> = None;
    let mut slot_wait_fd: Option<RawFd> = None;
    let mut max_ram_mib: usize = DEFAULT_SLOT_MAX_RAM_MIB;
    let mut ready_fd: Option<RawFd> = None;
    let mut control_sock: Option<PathBuf> = None;
    let mut root_disk: Option<PathBuf> = None;
    let mut root_disk_base: Option<PathBuf> = None;
    let mut disk_layers: Vec<PathBuf> = Vec::new();
    let mut cow_store: Option<PathBuf> = None;
    let mut disk_mode = DiskMode::Auto;
    let mut disk_ram_budget: u64 = DEFAULT_DISK_RAM_BUDGET;
    let mut disk_quota: u64 = DEFAULT_DISK_QUOTA;
    let mut auto_remove = false;
    let mut extra_disks: Vec<DiskSpec> = Vec::new();
    let mut shares: Vec<ShareConfig> = Vec::new();
    let mut notify_fd: Option<RawFd> = None;
    let mut watch_paths: Vec<PathBuf> = Vec::new();
    let mut memory_mib: usize = 1024;
    let mut cpus: usize = 1;
    let mut boot_args: Option<String> = None;
    let mut cmdline_file: Option<PathBuf> = None;
    let mut console_log: Option<PathBuf> = None;
    let mut console_max: u64 = DEFAULT_CONSOLE_MAX_BYTES;
    let mut pin_cpus: Option<String> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut disk_sync = DiskSyncMode::Full;
    let mut mac = DEFAULT_GUEST_MAC;
    let mut mac_explicit = false;
    let mut forwards: Vec<ForwardSpec> = Vec::new();
    let mut restrict = false;
    let mut hugepages = false;
    let mut isolation = IsolationProfile::Standard;
    let mut net_unix: Option<PathBuf> = None;
    let mut gpu = false;
    let mut gpu_memory_mib: usize = 0;
    let mut gpu_bar_size: Option<u64> = None;
    let mut gpu_max_slots: u32 = DEFAULT_MAX_GPU_SLOTS;
    let mut gpu_worker_flag: Option<PathBuf> = None;
    let mut vk_worker_flag: Option<PathBuf> = None;
    let mut gpu_trace: Option<PathBuf> = None;
    let mut gpu_profile = GpuProfile::default();
    let mut has_gpu_profile_flag = false;

    while let Some(flag) = iter.next() {
        if flag == "--restrict" {
            restrict = true;
            continue;
        }
        if flag == "--gpu" {
            gpu = true;
            continue;
        }
        if flag == "--hugepages" {
            hugepages = true;
            continue;
        }
        if flag == "--rm" {
            auto_remove = true;
            continue;
        }
        let (flag_name, inline_val) = match flag.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (flag, None),
        };
        let val = match inline_val {
            Some(v) => v,
            None => iter
                .next()
                .ok_or_else(|| format!("missing value for {flag_name}"))?,
        };
        match flag_name.as_str() {
            "--kernel" => kernel = Some(PathBuf::from(val)),
            "--initrd" => initrd = Some(PathBuf::from(val)),
            "--restore" => restore = Some(PathBuf::from(val)),
            "--slot-wait" => {
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --slot-wait '{val}'"))?;
                slot_wait_fd = Some(validate_passed_fd(fd, "--slot-wait")?);
            }
            "--max-ram-mib" => {
                max_ram_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-ram-mib '{val}'"))?;
            }
            "--ready-fd" => {
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --ready-fd '{val}'"))?;
                ready_fd = Some(validate_passed_fd(fd, "--ready-fd")?);
            }
            "--control-sock" => control_sock = Some(PathBuf::from(val)),
            "--disk" => root_disk = Some(PathBuf::from(val)),
            "--disk-base" => root_disk_base = Some(PathBuf::from(val)),
            "--disk-layer" => {
                if disk_layers.len() >= MAX_COW_CHAIN_DEPTH {
                    return Err(format!(
                        "too many --disk-layer entries (max {MAX_COW_CHAIN_DEPTH})"
                    ));
                }
                disk_layers.push(PathBuf::from(val));
            }
            "--cow-store" => cow_store = Some(PathBuf::from(val)),
            "--disk-mode" => disk_mode = DiskMode::parse(&val)?,
            "--disk-ram-budget" => disk_ram_budget = parse_byte_size(&val)?,
            "--disk-quota" => disk_quota = parse_byte_size(&val)?,
            "--isolation" => isolation = IsolationProfile::parse(&val)?,
            "--extra-disk" => extra_disks.push(DiskSpec {
                path: PathBuf::from(val),
                read_only: false,
            }),
            "--extra-disk-ro" => extra_disks.push(DiskSpec {
                path: PathBuf::from(val),
                read_only: true,
            }),
            "--share" => shares.push(parse_share_spec(&val, false)?),
            "--share-ro" => shares.push(parse_share_spec(&val, true)?),
            "--notify-fd" => {
                if notify_fd.is_some() {
                    return Err("duplicate --notify-fd".to_string());
                }
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --notify-fd '{val}'"))?;
                validate_notify_fd(fd)?;
                notify_fd = Some(fd);
            }
            "--watch" => {
                if !val.starts_with('/') {
                    return Err(format!("bad --watch '{val}': not an absolute path"));
                }
                watch_paths.push(PathBuf::from(val));
            }
            "--memory" => {
                memory_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --memory '{val}'"))?;
            }
            "--cpus" => {
                cpus = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cpus '{val}'"))?;
            }
            "--boot-args" => boot_args = Some(val),
            "--cmdline-file" => cmdline_file = Some(PathBuf::from(val)),
            "--console-log" | "--console" => {
                if val == "-" {
                    console_log = None;
                } else {
                    console_log = Some(PathBuf::from(val));
                }
            }
            "--console-max" => {
                console_max = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --console-max '{val}'"))?;
            }
            "--pin-cpus" => pin_cpus = Some(val),
            "--state-file" => state_file = Some(PathBuf::from(val)),
            "--disk-sync" => match val.as_str() {
                "full" | "fsync" => disk_sync = DiskSyncMode::Full,
                "none" => disk_sync = DiskSyncMode::None,
                _ => return Err(format!("invalid --disk-sync '{val}' (expected full|none)")),
            },
            "--mac" => {
                mac = parse_mac(&val)?;
                mac_explicit = true;
            }
            "--forward" => forwards.push(parse_forward(&val)?),
            "--net-unix" => {
                if !val.starts_with('/') {
                    return Err(format!("bad --net-unix '{val}': not an absolute path"));
                }
                net_unix = Some(PathBuf::from(val));
            }
            "--gpu-memory" => {
                gpu_memory_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --gpu-memory '{val}'"))?;
            }
            "--gpu-bar-size" => {
                gpu_bar_size = Some(parse_gpu_bar_size(&val)?);
            }
            "--gpu-max-slots" => {
                let n = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --gpu-max-slots '{val}'"))?;
                if n == 0 {
                    return Err("--gpu-max-slots must be >= 1".to_string());
                }
                gpu_max_slots = n;
            }
            "--gpu-worker" => gpu_worker_flag = Some(PathBuf::from(val)),
            "--vk-worker" => vk_worker_flag = Some(PathBuf::from(val)),
            "--gpu-trace" => gpu_trace = Some(PathBuf::from(val)),
            "--gpu-mode" => {
                gpu_profile.mode = GpuMode::parse(&val)?;
                has_gpu_profile_flag = true;
            }
            "--gpu-min-metal" => {
                let level = parse_metal_api_level(&val)?
                    .ok_or_else(|| "empty value for --gpu-min-metal".to_string())?;
                gpu_profile.min_metal = Some(level);
                has_gpu_profile_flag = true;
            }
            "--gpu-max-metal" => {
                let level = parse_metal_api_level(&val)?
                    .ok_or_else(|| "empty value for --gpu-max-metal".to_string())?;
                gpu_profile.max_metal = Some(level);
                has_gpu_profile_flag = true;
            }
            "--gpu-min-family" => {
                let fam = GpuFamily::parse(&val)?
                    .ok_or_else(|| "empty value for --gpu-min-family".to_string())?;
                gpu_profile.min_family = Some(fam);
                has_gpu_profile_flag = true;
            }
            "--gpu-max-family" => {
                let fam = GpuFamily::parse(&val)?
                    .ok_or_else(|| "empty value for --gpu-max-family".to_string())?;
                gpu_profile.max_family = Some(fam);
                has_gpu_profile_flag = true;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    if slot_wait_fd.is_some() {
        if restore.is_some() || kernel.is_some() || initrd.is_some() {
            return Err(
                "--slot-wait cannot be combined with --restore, --kernel, or --initrd".to_string(),
            );
        }
        let max_ram_bytes = max_ram_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| format!("--max-ram-mib {max_ram_mib} overflows"))?;
        if !(MIN_RAM_SIZE..=MAX_RAM_SIZE).contains(&max_ram_bytes) {
            return Err(format!(
                "--max-ram-mib {max_ram_mib} MiB out of range ({}..={} MiB)",
                MIN_RAM_SIZE >> 20,
                MAX_RAM_SIZE >> 20
            ));
        }
    } else if restore.is_some() {
        if gpu || !shares.is_empty() || notify_fd.is_some() || !watch_paths.is_empty() {
            return Err(
                "--restore cannot be combined with --gpu, --share, --notify-fd, or --watch"
                    .to_string(),
            );
        }
    } else {
        if kernel.is_none() {
            return Err("--kernel is required".to_string());
        }
        if initrd.is_none() {
            return Err("--initrd is required".to_string());
        }
    }
    if restrict && net_unix.is_some() {
        return Err("--restrict and --net-unix cannot be combined".to_string());
    }
    if cpus == 0 || cpus > 32 {
        return Err(format!("--cpus {cpus} out of range 1..=32"));
    }
    let ram_bytes = memory_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| format!("--memory {memory_mib} overflows"))?;
    if !(MIN_RAM_SIZE..=MAX_RAM_SIZE).contains(&ram_bytes) {
        return Err(format!(
            "--memory {memory_mib} MiB out of range ({}..={} MiB)",
            MIN_RAM_SIZE >> 20,
            MAX_RAM_SIZE >> 20
        ));
    }
    let gpu_worker = match (gpu_worker_flag, vk_worker_flag) {
        (Some(_), Some(_)) => {
            return Err("--gpu-worker and --vk-worker cannot be used together".to_string());
        }
        (Some(p), None) => Some(("--gpu-worker", p)),
        (None, Some(p)) => Some(("--vk-worker", p)),
        (None, None) => None,
    };
    if gpu_memory_mib != 0 && !gpu {
        return Err("--gpu-memory requires --gpu".to_string());
    }
    if gpu_trace.is_some() && !gpu {
        return Err("--gpu-trace requires --gpu".to_string());
    }
    if has_gpu_profile_flag && !gpu {
        return Err(
            "--gpu-mode/--gpu-min-metal/--gpu-max-metal/--gpu-min-family/--gpu-max-family require --gpu"
                .to_string(),
        );
    }
    gpu_profile.validate_config()?;
    if gpu {
        if gpu_memory_mib == 0 {
            gpu_memory_mib = default_linux_gpu_mib(memory_mib);
        }
        if !(MIN_GPU_MIB..=MAX_GPU_MIB).contains(&gpu_memory_mib) {
            return Err(format!(
                "--gpu-memory {gpu_memory_mib} MiB out of range ({MIN_GPU_MIB}..={MAX_GPU_MIB} MiB)"
            ));
        }
    }
    let mut seen_shares = std::collections::HashSet::new();
    for sh in &shares {
        if !seen_shares.insert(sh.name.as_str()) {
            return Err(format!("duplicate share name '{}'", sh.name));
        }
    }
    // Slot 3 is reserved for dormant virtio-metal; slot 31 is reserved for virtio-rng.
    let max_extra_disks = 27 - usize::from(!shares.is_empty());
    if extra_disks.len() > max_extra_disks {
        return Err(format!(
            "too many extra disks ({}, max {max_extra_disks})",
            extra_disks.len()
        ));
    }
    if slot_wait_fd.is_some() && (gpu || !shares.is_empty()) {
        return Err("--slot-wait cannot be combined with --gpu or --share".to_string());
    }
    let resolved_disk_mode = disk_mode.resolve(auto_remove);
    if root_disk_base.is_some()
        && root_disk.is_none()
        && resolved_disk_mode != DiskMode::Ephemeral
    {
        return Err("--disk-base requires --disk (or --disk-mode=ephemeral)".to_string());
    }

    Ok(CliConfig {
        kernel,
        initrd,
        restore,
        slot_wait_fd,
        max_ram_mib,
        ready_fd,
        control_sock,
        root_disk,
        root_disk_base,
        disk_layers,
        cow_store,
        disk_mode: resolved_disk_mode,
        disk_ram_budget,
        disk_quota,
        auto_remove,
        extra_disks,
        shares,
        notify_fd,
        watch_paths,
        memory_mib,
        cpus,
        boot_args: boot_args.unwrap_or_default(),
        cmdline_file,
        console_log,
        console_max,
        pin_cpus,
        state_file,
        disk_sync,
        mac,
        mac_explicit,
        forwards,
        restrict,
        hugepages,
        isolation,
        net_unix,
        gpu,
        gpu_memory_mib,
        gpu_bar_size,
        gpu_max_slots,
        gpu_worker,
        gpu_trace,
        gpu_profile,
    })
}

fn write_state(path: Option<&Path>, state: &str) {
    let Some(path) = path else {
        return;
    };
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
    {
        if writeln!(f, "{state}").is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

fn resolve_boot_args(cfg: &CliConfig) -> Result<String, String> {
    if let Some(ref path) = cfg.cmdline_file {
        let mut raw = fs::read_to_string(path)
            .map_err(|e| format!("read --cmdline-file '{}': {e}", path.display()))?;
        let _ = fs::remove_file(path);
        let trimmed = raw.trim().to_string();
        unsafe {
            crate::boot::zeroize_bytes(raw.as_bytes_mut());
        }
        return Ok(trimmed);
    }
    Ok(cfg.boot_args.trim().to_string())
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn raise_nofile_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        let target: libc::rlim_t = 131_072;
        let desired = if rl.rlim_max == libc::RLIM_INFINITY {
            target
        } else {
            rl.rlim_max.min(target)
        };
        if desired > rl.rlim_cur {
            rl.rlim_cur = desired;
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
struct FsShutdownGuard(Option<std::sync::Arc<crate::virtio::fs::VirtioFs>>);

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
impl Drop for FsShutdownGuard {
    fn drop(&mut self) {
        if let Some(fs) = self.0.take() {
            fs.shutdown();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn open_root_disk(cfg: &CliConfig, disk_idx: usize) -> Result<Option<std::sync::Arc<crate::virtio::blk::VirtioBlk>>, String> {
    use crate::virtio::blk::VirtioBlk;
    use crate::virtio::cow::{DiskMode, MemCowConfig};

    let resolved_mode = cfg.disk_mode.resolve(cfg.auto_remove);
    if resolved_mode == DiskMode::Ephemeral {
        let base_path = cfg
            .root_disk_base
            .as_ref()
            .or(cfg.root_disk.as_ref())
            .ok_or_else(|| "ephemeral disk mode requires --disk-base or --disk".to_string())?;
        let spill_dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
        let blk = VirtioBlk::open_ephemeral(
            base_path,
            &cfg.disk_layers,
            false,
            cfg.disk_sync,
            MemCowConfig {
                ram_budget: cfg.disk_ram_budget,
                disk_quota: cfg.disk_quota,
                isolation: cfg.isolation,
                spill_dir,
            },
            disk_idx,
        )?;
        return Ok(Some(std::sync::Arc::new(blk)));
    }

    let Some(ref root_path) = cfg.root_disk else {
        return Ok(None);
    };
    let blk = if cfg.root_disk_base.is_some()
        || cfg.cow_store.is_some()
        || !cfg.disk_layers.is_empty()
    {
        VirtioBlk::open_cow_with_options(
            cfg.root_disk_base.as_deref(),
            root_path,
            &cfg.disk_layers,
            cfg.cow_store.as_deref(),
            false,
            cfg.disk_sync,
            cfg.isolation,
            disk_idx,
        )?
    } else {
        VirtioBlk::open(root_path, false, cfg.disk_sync, disk_idx)?
    };
    Ok(Some(std::sync::Arc::new(blk)))
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn run_slot_wait(mut cfg: CliConfig, ctrl_raw_fd: RawFd) -> Result<(), String> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::Arc;

    use crate::boot::{decode_pa_bits, ecam_layout_for_pa_bits, GicVersion};
    use crate::kvm::{setup_control_signalfd, KvmVm};
    use crate::memory::{MemoryMappingOptions, ReservedMemory, RAM_BASE};
    use crate::slot::{format_slot_ready, recv_slot_claim, write_fd_line};
    use crate::snapshot::{current_host_page_size, ParsedSnapshot};

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm-slot".as_ptr(), 0, 0, 0);
    }
    let ctrl_fd = unsafe { OwnedFd::from_raw_fd(ctrl_raw_fd) };
    let sig_fd = setup_control_signalfd()?;

    let max_ram_bytes = cfg.max_ram_mib * 1024 * 1024;
    let reserved = ReservedMemory::reserve(RAM_BASE, max_ram_bytes)
        .map_err(|e| format!("reserve slot VA hole ({} MiB): {e}", cfg.max_ram_mib))?;
    let mut vm = KvmVm::create_empty_slot(cfg.cpus)?;
    let gic_str = match vm.gic_version() {
        GicVersion::V3 => "v3",
        GicVersion::V2 => "v2",
    };
    let page_size = current_host_page_size();
    let ready_line = format_slot_ready(
        cfg.cpus,
        gic_str,
        vm.ipa_bits(),
        page_size,
        cfg.max_ram_mib,
    );
    write_fd_line(ctrl_fd.as_raw_fd(), &ready_line)?;

    // Wait for exactly ONE Claim over ctrl_fd; on EOF (daemon shutdown) exit cleanly.
    let received = match recv_slot_claim(ctrl_fd.as_raw_fd(), cfg.console_max) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => {
            let _ = write_fd_line(
                ctrl_fd.as_raw_fd(),
                &format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
            );
            return Err(e);
        }
    };

    let claim = received.claim;
    if let Some(ref work_dir) = claim.work_dir {
        if let Err(e) = std::env::set_current_dir(work_dir) {
            let msg = format!("chdir '{}': {e}", work_dir.display());
            let _ = write_fd_line(ctrl_fd.as_raw_fd(), &format!("ERR {msg}\n"));
            return Err(msg);
        }
    }
    unsafe {
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
    }

    let parsed = match ParsedSnapshot::load_from_fds(received.state_file, received.hotset_file) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_fd_line(
                ctrl_fd.as_raw_fd(),
                &format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
            );
            return Err(e);
        }
    };

    if parsed.state.meta.host_page_size != page_size {
        let msg = format!(
            "snapshot host page size {} does not match current host page size {page_size}",
            parsed.state.meta.host_page_size
        );
        let _ = write_fd_line(ctrl_fd.as_raw_fd(), &format!("ERR {msg}\n"));
        return Err(msg);
    }
    if parsed.state.meta.num_cpus as usize != cfg.cpus {
        let msg = format!(
            "slot has {} vCPUs, snapshot requires {}",
            cfg.cpus, parsed.state.meta.num_cpus
        );
        let _ = write_fd_line(ctrl_fd.as_raw_fd(), &format!("ERR {msg}\n"));
        return Err(msg);
    }
    if parsed.state.meta.gic_version != vm.gic_version() {
        let msg = format!(
            "slot GIC {:?} does not match snapshot {:?}",
            vm.gic_version(),
            parsed.state.meta.gic_version
        );
        let _ = write_fd_line(ctrl_fd.as_raw_fd(), &format!("ERR {msg}\n"));
        return Err(msg);
    }

    let ram_size = usize::try_from(parsed.state.meta.ram_size)
        .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
    let ram_meta = received
        .ram_file
        .metadata()
        .map_err(|e| format!("stat claimed ram_fd: {e}"))?;
    if !ram_meta.is_file() || ram_meta.len() != ram_size as u64 {
        let msg = format!(
            "claimed ram_fd invalid length {} (expected {ram_size})",
            ram_meta.len()
        );
        let _ = write_fd_line(ctrl_fd.as_raw_fd(), &format!("ERR {msg}\n"));
        return Err(msg);
    }

    let map_opts = MemoryMappingOptions::fork_restore(claim.hugepages, claim.isolation);
    let mem = match reserved.map_private_fixed(received.ram_file.as_raw_fd(), ram_size, map_opts) {
        Ok(m) => Arc::new(m),
        Err(e) => {
            let _ = write_fd_line(
                ctrl_fd.as_raw_fd(),
                &format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
            );
            return Err(e);
        }
    };
    drop(received.ram_file);

    if let Err(e) = vm.attach_memory(Arc::clone(&mem)) {
        let _ = write_fd_line(
            ctrl_fd.as_raw_fd(),
            &format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        );
        return Err(e);
    }

    let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
    let ecam = ecam_layout_for_pa_bits(pa_bits);
    if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
        let msg = format!(
            "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
            parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
        );
        let _ = write_fd_line(ctrl_fd.as_raw_fd(), &format!("ERR {msg}\n"));
        return Err(msg);
    }

    // Apply claim configuration into CliConfig and enter the shared restore/run engine.
    cfg.disk_mode = claim.disk_mode;
    cfg.root_disk = claim.root_disk;
    cfg.root_disk_base = claim.root_disk_base;
    cfg.disk_layers = claim.disk_layers;
    cfg.cow_store = claim.cow_store;
    cfg.disk_ram_budget = claim.disk_ram_budget;
    cfg.disk_quota = claim.disk_quota;
    cfg.disk_sync = claim.disk_sync;
    cfg.extra_disks = claim
        .extra_disks
        .into_iter()
        .map(|d| DiskSpec {
            path: d.path,
            read_only: d.read_only,
        })
        .collect();
    if let Some(m) = claim.mac {
        cfg.mac = m;
        cfg.mac_explicit = true;
    }
    cfg.forwards = claim.forwards;
    cfg.restrict = claim.restrict;
    cfg.net_unix = claim.net_unix;
    cfg.console_log = claim.console_log;
    cfg.console_max = claim.console_max;
    cfg.state_file = claim.state_file;
    cfg.control_sock = claim.control_sock;
    cfg.pin_cpus = claim.pin_cpus;
    cfg.hugepages = claim.hugepages;
    cfg.isolation = claim.isolation;

    // One-shot invariant: process ALWAYS exits after running one claimed VM; never recycled.
    run_prepared_vm(
        cfg,
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        Some(parsed),
        Some(ctrl_fd),
        "CLAIMED ok\n",
    )
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    use std::os::unix::io::{FromRawFd, OwnedFd};
    use std::sync::Arc;

    use crate::boot::{
        build_fdt, decode_pa_bits, ecam_layout_for_pa_bits, load_kernel_and_initrd,
        read_urandom_seed, write_fdt_to_ram, zeroize_bytes, FdtConfig,
    };
    use crate::kvm::{setup_control_signalfd, KvmVm};
    use crate::memory::{GuestMemory, MemoryMappingOptions, RAM_BASE};
    use crate::snapshot::{
        current_host_page_size, ParsedSnapshot, SnapshotDir, RAM_FILE_NAME,
    };

    if let Some(ctrl_fd) = cfg.slot_wait_fd {
        return run_slot_wait(cfg, ctrl_fd);
    }

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
    }

    let ready_fd = cfg
        .ready_fd
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });

    write_state(cfg.state_file.as_deref(), "starting");
    let sig_fd = setup_control_signalfd()?;

    let (mem, vm, ecam, pa_bits, parsed_snap) = if let Some(ref snap_dir_path) = cfg.restore {
        // Mandatory baseline: open snapshot directory strictly read-only with O_NOFOLLOW | O_CLOEXEC.
        let snap_dir = SnapshotDir::open_readonly(snap_dir_path)?;
        let parsed = ParsedSnapshot::load_from_dir(&snap_dir)?;
        let cur_page = current_host_page_size();
        if parsed.state.meta.host_page_size != cur_page {
            return Err(format!(
                "snapshot host page size {} does not match current host page size {cur_page}",
                parsed.state.meta.host_page_size
            ));
        }
        let ram_size = usize::try_from(parsed.state.meta.ram_size)
            .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
        let ram_file = snap_dir
            .open_file_ro(RAM_FILE_NAME)
            .map_err(|e| format!("open snapshot '{RAM_FILE_NAME}': {e}"))?;
        let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, cfg.isolation);
        let mem = Arc::new(GuestMemory::map_private_opened_file(
            parsed.state.meta.ram_base,
            &ram_file,
            ram_size,
            map_opts,
        )?);
        drop(ram_file);
        drop(snap_dir);

        let vm = KvmVm::create_for_restore(
            Arc::clone(&mem),
            parsed.state.meta.num_cpus as usize,
            parsed.state.meta.gic_version,
            parsed.state.meta.ipa_bits,
        )?;
        let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
        let ecam = ecam_layout_for_pa_bits(pa_bits);
        if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
            return Err(format!(
                "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
            ));
        }
        (mem, vm, ecam, pa_bits, Some(parsed))
    } else {
        let mut boot_args = resolve_boot_args(&cfg)?;
        let ram_size = cfg.memory_mib * 1024 * 1024;
        let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation);
        let mem = Arc::new(
            GuestMemory::allocate_with_options(RAM_BASE, ram_size, map_opts)
                .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
        );
        let kernel = cfg
            .kernel
            .as_ref()
            .ok_or_else(|| "--kernel is required".to_string())?;
        let initrd = cfg
            .initrd
            .as_ref()
            .ok_or_else(|| "--initrd is required".to_string())?;
        let loaded = load_kernel_and_initrd(&mem, kernel, initrd)?;

        let vm = KvmVm::create(Arc::clone(&mem), cfg.cpus)?;
        let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
        let ecam = ecam_layout_for_pa_bits(pa_bits);
        let ecam_end = ecam
            .base
            .checked_add(ecam.size)
            .ok_or_else(|| "ECAM address overflow".to_string())?;
        if mem.base() < ecam_end && mem.end() > ecam.base {
            return Err(format!(
                "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                mem.base(),
                mem.end(),
                ecam.base,
                ecam_end
            ));
        }

        let rng_seed = read_urandom_seed()?;
        let mut dtb = build_fdt(&FdtConfig {
            ram_base: RAM_BASE,
            ram_size: ram_size as u64,
            cpu_mpidrs: vm.mpidrs(),
            gic_version: vm.gic_version(),
            ecam,
            boot_args: &boot_args,
            initrd_start: loaded.initrd_gpa,
            initrd_end: loaded.initrd_end,
            rng_seed,
        })?;
        let fdt_res = write_fdt_to_ram(&mem, &dtb);
        unsafe {
            zeroize_bytes(boot_args.as_bytes_mut());
        }
        drop(boot_args);
        zeroize_bytes(&mut dtb);
        drop(dtb);
        fdt_res?;

        vm.configure_vcpu0_boot()?;
        (mem, vm, ecam, pa_bits, None)
    };

    run_prepared_vm(
        cfg,
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        parsed_snap,
        ready_fd,
        "READY\n",
    )
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_vm(
    cfg: CliConfig,
    sig_fd: std::os::unix::io::OwnedFd,
    mem: std::sync::Arc<crate::memory::GuestMemory>,
    vm: crate::kvm::KvmVm,
    ecam: crate::boot::EcamLayout,
    pa_bits: u32,
    parsed_snap: Option<crate::snapshot::ParsedSnapshot>,
    ready_fd: Option<std::os::unix::io::OwnedFd>,
    ready_msg: &'static str,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::affinity::resolve_and_pin_process;
    use crate::boot::{default_gpu_bar_size_for_pa_bits, PL011_SPI};
    use crate::irq::SpiMux;
    use crate::kvm::SnapshotContext;
    use crate::mmio::MmioBus;
    use crate::net::NetEngine;
    use crate::notify::{close_raw_fd, NotifyHandle};
    use crate::pci::{
        pci_intx_spi, PciBus, ShmBarConfig, PCI_DEVICE_VIRTIO_METAL, PCI_DEVICE_VIRTIO_RNG,
    };
    use crate::pl011::{ConsoleSink, Pl011};
    use crate::pl031::Pl031;
    use crate::virtio::blk::{VirtioBlk, VirtioBlkAdapter};
    use crate::virtio::fs::{VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};
    use crate::virtio::metal::{
        AttachRequest, Bar4SliceMapper, HotplugPolicy, VirtioMetal, VirtioMetalAdapter,
    };
    use crate::virtio::net::{NetChannel, VirtioNet};
    use crate::virtio::pci::VirtioPciDevice;
    use crate::virtio::rng::VirtioRng;

    let mut notify_handle: Option<NotifyHandle> = match cfg.notify_fd {
        Some(fd) if cfg.watch_paths.is_empty() => {
            close_raw_fd(fd);
            None
        }
        Some(fd) => match NotifyHandle::start(fd, cfg.watch_paths.clone()) {
            Ok(h) => Some(h),
            Err(e) => {
                eprintln!("kido-vmm: notifications off: {e}");
                None
            }
        },
        None => None,
    };

    let pin_cpus = resolve_and_pin_process(cfg.pin_cpus.as_deref())?;

    // Hot-page prefetch (MADV_POPULATE_READ) + Stage-2 KVM_PRE_FAULT_MEMORY before vCPU entry.
    if let Some(ref parsed) = parsed_snap {
        if let Some(ref hotset) = parsed.hotset {
            mem.prefetch_hot_extents(&hotset.extents);
            let _ = vm.prefault_hotset(hotset);
        }
    }

    // Keep frozen guest MAC for initial NetEngine delivery on restore (NetEngine auto-learns
    // any updated guest MAC on first TX frame after OpForkInit).
    let net_mac = parsed_snap
        .as_ref()
        .map(|p| p.state.meta.guest_mac)
        .unwrap_or(cfg.mac);
    let device_mac = if cfg.mac_explicit { cfg.mac } else { net_mac };

    let net_channel = NetChannel::new();
    let net_engine = NetEngine::bind(
        Arc::clone(&net_channel),
        net_mac,
        &cfg.forwards,
        cfg.restrict,
        cfg.net_unix.clone(),
    )?;

    let spi_mux = SpiMux::new(vm.spi_backend());

    let sink = match cfg.console_log {
        Some(ref path) => ConsoleSink::rotating_file(path.clone(), cfg.console_max)
            .map_err(|e| format!("open console log '{}': {e}", path.display()))?,
        None => ConsoleSink::stdout(),
    };
    let pl011 = Arc::new(Pl011::new(sink, spi_mux.line(PL011_SPI, 0)));
    let pl031 = Arc::new(Pl031::new());

    let mut pci_bus = PciBus::new();
    let mut disk_sizes: Vec<u64> = Vec::new();
    let mut root_blk_arc: Option<Arc<VirtioBlk>> = None;

    let mut disk_idx = 0usize;
    if let Some(blk) = open_root_disk(&cfg, disk_idx)? {
        disk_sizes.push(blk.disk_bytes());
        root_blk_arc = Some(Arc::clone(&blk));
        disk_idx += 1;
        let spi = pci_intx_spi(1, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(blk)),
            Arc::clone(&mem),
            spi_mux.line(spi, 1),
        ));
        pci_bus.add_virtio_device(1, vpci)?;
    }

    let vnet = VirtioNet::new(device_mac, Arc::clone(&net_channel));
    let net_spi = pci_intx_spi(2, 1);
    let net_vpci = Arc::new(VirtioPciDevice::new(
        Box::new(vnet),
        Arc::clone(&mem),
        spi_mux.line(net_spi, 2),
    ));
    let net_vpci_rx = Arc::clone(&net_vpci);
    net_channel.set_wake_guest_rx(Arc::new(move || {
        net_vpci_rx.inject_queue(0);
    }));
    pci_bus.add_virtio_device(2, net_vpci)?;

    let attach_metal_slot = match parsed_snap {
        Some(ref parsed) => parsed
            .state
            .devices
            .pci
            .slots
            .iter()
            .any(|s| s.dev_num == 3 && s.pci_device_id == PCI_DEVICE_VIRTIO_METAL),
        None => {
            if cfg.gpu && pa_bits < 40 {
                return Err(format!(
                    "--gpu requires at least 40-bit KVM IPA for 64-bit GPU shared memory BAR (got {pa_bits}-bit)"
                ));
            }
            pa_bits >= 40
        }
    };

    let mut metal_dev: Option<Arc<VirtioMetal>> = None;
    let extra_disk_slot_base: usize = if attach_metal_slot {
        let mut bar_size = cfg
            .gpu_bar_size
            .unwrap_or_else(|| default_gpu_bar_size_for_pa_bits(pa_bits));
        if bar_size > ecam.mmio64_size {
            if cfg.gpu_bar_size.is_some() {
                return Err(format!(
                    "--gpu-bar-size {bar_size:#x} exceeds host {pa_bits}-bit IPA 64-bit PCI MMIO window ({:#x})",
                    ecam.mmio64_size
                ));
            }
            bar_size = ecam.mmio64_size;
        }
        let bar4_mapper = vm.bar4_mapper();
        let policy = HotplugPolicy {
            max_slots: cfg.gpu_max_slots,
            ..Default::default()
        };
        let metal = VirtioMetal::new_dormant(
            bar_size,
            policy,
            Some(Arc::clone(&bar4_mapper) as Arc<dyn Bar4SliceMapper>),
            cfg.gpu_worker.clone(),
            cfg.gpu_trace.clone(),
        )?;
        let metal_spi = pci_intx_spi(3, 1);
        let metal_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioMetalAdapter(Arc::clone(&metal))),
            Arc::clone(&mem),
            spi_mux.line(metal_spi, 3),
        ));
        metal.set_vpci(&metal_vpci);
        let shm_cfg = ShmBarConfig::new_in_window(
            bar_size,
            ecam.mmio64_base,
            ecam.mmio64_size,
            bar4_mapper as Arc<dyn crate::pci::ShmRegionMapper>,
        )?;
        pci_bus.add_virtio_device_with_shm(3, metal_vpci, Some(shm_cfg))?;
        if cfg.gpu {
            let shm_bytes = (cfg.gpu_memory_mib as u64) << 20;
            metal.attach_initial_slot(AttachRequest {
                spec: "auto".to_string(),
                slot_id: Some(0),
                memory_bytes: shm_bytes,
                profile: cfg.gpu_profile.clone(),
                ..Default::default()
            })?;
        }
        metal_dev = Some(metal);
        4
    } else {
        3
    };

    let mut fs_dev = FsShutdownGuard(None);
    let mut next_slot = extra_disk_slot_base;
    if !cfg.shares.is_empty() {
        let fs = VirtioFs::new(DEFAULT_FS_TAG, &cfg.shares)?;
        let fs_slot = next_slot as u8;
        let fs_spi = pci_intx_spi(fs_slot, 1);
        let fs_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioFsAdapter(Arc::clone(&fs))),
            Arc::clone(&mem),
            spi_mux.line(fs_spi, fs_slot as u32),
        ));
        fs.start_workers(Arc::clone(&fs_vpci), Arc::clone(&mem))?;
        fs_dev.0 = Some(fs);
        pci_bus.add_virtio_device(fs_slot, fs_vpci)?;
        next_slot += 1;
    }

    for (i, spec) in cfg.extra_disks.iter().enumerate() {
        let dev_num = (next_slot + i) as u8;
        let blk = VirtioBlk::open(&spec.path, spec.read_only, cfg.disk_sync, disk_idx)?;
        disk_sizes.push(blk.disk_bytes());
        disk_idx += 1;
        let spi = pci_intx_spi(dev_num, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(blk),
            Arc::clone(&mem),
            spi_mux.line(spi, dev_num as u32),
        ));
        pci_bus.add_virtio_device(dev_num, vpci)?;
    }

    // Attach virtio-rng at slot 31 on cold boot, and on restore whenever the snapshot includes it.
    let attach_rng = match parsed_snap {
        None => true,
        Some(ref p) => p
            .state
            .devices
            .pci
            .slots
            .iter()
            .any(|s| s.dev_num == PCI_SLOT_VIRTIO_RNG && s.pci_device_id == PCI_DEVICE_VIRTIO_RNG),
    };
    let rng_vpci = if attach_rng {
        let rng = VirtioRng::new()?;
        if parsed_snap.is_some() {
            rng.reseed_for_fork()?;
        }
        let rng_spi = pci_intx_spi(PCI_SLOT_VIRTIO_RNG, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(rng),
            Arc::clone(&mem),
            spi_mux.line(rng_spi, PCI_SLOT_VIRTIO_RNG as u32),
        ));
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_RNG, Arc::clone(&vpci))?;
        Some(vpci)
    } else {
        None
    };

    let pci_bus = Arc::new(pci_bus);

    if let Some(ref parsed) = parsed_snap {
        let snap = &parsed.state;
        if disk_sizes != snap.meta.disk_sizes {
            return Err(format!(
                "restored disk layout mismatch: snapshot {:?}, attached {:?}",
                snap.meta.disk_sizes, disk_sizes
            ));
        }
        spi_mux.restore(snap.devices.spi_sources);
        pl011.restore(&snap.devices.pl011)?;
        pl031.restore(&snap.devices.pl031);
        pci_bus.restore(&snap.devices.pci)?;
        vm.restore_state(snap)?;
        if snap.vgic.level_spi.is_empty() {
            spi_mux.sync_active_levels();
        }
        // Push fresh 64-byte CSPRNG entropy into any queued virtio-rng descriptor immediately.
        if let Some(ref vpci) = rng_vpci {
            vpci.inject_queue(0);
        }
    }
    drop(parsed_snap);

    let mmio = Arc::new(MmioBus::new(
        Arc::clone(&pl011),
        Arc::clone(&pl031),
        Arc::clone(&pci_bus),
        ecam,
    ));

    let net_shutdown = Arc::new(AtomicBool::new(false));
    let (net_pause, net_handle) = net_engine.spawn(Arc::clone(&net_shutdown))?;

    write_state(cfg.state_file.as_deref(), "running");
    let state_pause = cfg.state_file.clone();
    let state_resume = cfg.state_file.clone();
    let pci_pause = Arc::clone(&pci_bus);
    let pl011_pause = Arc::clone(&pl011);
    let net_on_pause = Arc::clone(&net_pause);
    let net_on_resume = Arc::clone(&net_pause);

    let snap_ctx = SnapshotContext {
        control_sock: cfg.control_sock.clone(),
        allow_snapshot: cfg.shares.is_empty(),
        mem: Arc::clone(&mem),
        ecam,
        guest_mac: device_mac,
        disk_sizes,
        root_blk: root_blk_arc,
        spi_mux: Arc::clone(&spi_mux),
        pl011: Arc::clone(&pl011),
        pl031: Arc::clone(&pl031),
        pci_bus: Arc::clone(&pci_bus),
        ready_fd,
        ready_msg,
        metal: metal_dev.clone(),
    };

    let res = vm.run(
        mmio,
        &pin_cpus,
        &sig_fd,
        snap_ctx,
        move || {
            net_on_pause.pause();
            pci_pause.flush_all();
            pl011_pause.flush();
            write_state(state_pause.as_deref(), "paused");
        },
        move || {
            net_on_resume.resume();
            write_state(state_resume.as_deref(), "running");
        },
    );

    net_shutdown.store(true, Ordering::Release);
    net_pause.wake_shutdown();
    let _ = net_handle.join();
    if let Some(fs) = fs_dev.0.take() {
        fs.shutdown();
    }
    if let Some(nh) = notify_handle.take() {
        nh.shutdown();
    }
    if let Some(metal) = metal_dev.take() {
        metal.shutdown();
    }
    drop(sig_fd);

    pci_bus.flush_all();
    pl011.flush();

    match res {
        Ok(()) => {
            write_state(cfg.state_file.as_deref(), "stopped");
            Ok(())
        }
        Err(e) => {
            write_state(cfg.state_file.as_deref(), "error");
            Err(e)
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn run_vm(_cfg: CliConfig) -> Result<(), String> {
    Err("kido-vmm Linux KVM execution requires Linux aarch64".to_string())
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 2 && raw_args[1] == "--version" {
        println!("kido-vmm {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if raw_args.len() <= 1 || raw_args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
    }
    let cfg = match parse_args(raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kido-vmm: {e}");
            usage();
        }
    };
    if let Err(e) = run_vm(cfg) {
        eprintln!("kido-vmm: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ForwardProto;

    #[test]
    fn cli_parses_all_m0_m1_m2_flags() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/boot/kernel",
                "--initrd",
                "/boot/initrd.cpio",
                "--disk",
                "/var/root.img",
                "--extra-disk",
                "/var/rw.img",
                "--extra-disk-ro",
                "/var/ro.img",
                "--memory",
                "1024",
                "--cpus",
                "4",
                "--boot-args",
                "serial=3 ext4-uuid=test",
                "--console-log",
                "/tmp/console.log",
                "--pin-cpus",
                "4-7",
                "--mac",
                "02:dc:72:01:02:03",
                "--forward",
                "tcp:127.0.0.1:12345:1023",
                "--forward",
                "udp:127.0.0.1:9999:10.0.2.15:9999",
                "--restrict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        assert_eq!(cfg.kernel, Some(PathBuf::from("/boot/kernel")));
        assert_eq!(cfg.initrd, Some(PathBuf::from("/boot/initrd.cpio")));
        assert_eq!(cfg.root_disk, Some(PathBuf::from("/var/root.img")));
        assert_eq!(cfg.extra_disks.len(), 2);
        assert!(!cfg.extra_disks[0].read_only);
        assert!(cfg.extra_disks[1].read_only);
        assert_eq!(cfg.memory_mib, 1024);
        assert_eq!(cfg.cpus, 4);
        assert_eq!(cfg.mac, [0x02, 0xdc, 0x72, 0x01, 0x02, 0x03]);
        assert_eq!(cfg.forwards.len(), 2);
        assert_eq!(cfg.forwards[0].proto, ForwardProto::Tcp);
        assert_eq!(cfg.forwards[1].proto, ForwardProto::Udp);
        assert!(cfg.restrict);
    }

    #[test]
    fn cli_parses_net_unix_and_rejects_it_with_restrict() {
        let args = |extra: &[&str]| {
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i"]
                .iter()
                .chain(extra)
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        };
        let cfg = parse_args(args(&["--net-unix", "/run/proxy/net.sock"])).unwrap();
        assert_eq!(cfg.net_unix, Some(PathBuf::from("/run/proxy/net.sock")));
        assert!(!cfg.restrict);
        assert_eq!(parse_args(args(&[])).unwrap().net_unix, None);
        assert!(parse_args(args(&["--net-unix", "net.sock"])).is_err());
        assert!(parse_args(args(&["--net-unix", "/n.sock", "--restrict"])).is_err());
    }

    #[test]
    fn cli_parses_restore_and_control_sock_and_rejects_restore_with_gpu() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--control-sock",
                "control.sock",
                "--disk",
                "disk.cow",
                "--disk-base",
                "base.img",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg.restore, Some(PathBuf::from("/var/snapshots/s1")));
        assert_eq!(cfg.control_sock, Some(PathBuf::from("control.sock")));
        assert!(cfg.kernel.is_none());
        assert!(cfg.initrd.is_none());

        assert!(parse_args(
            ["kido-vmm", "--restore", "/var/snapshots/s1", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--share",
                "m0=/tmp/rw",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--watch",
                "/tmp/rw",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn cmdline_file_is_read_and_immediately_unlinked() {
        let path = std::env::temp_dir().join(format!(
            "kido-vmm-cmdline-test-{}.txt",
            std::process::id()
        ));
        fs::write(&path, "serial=3 kido_secret=supersecret\n").unwrap();
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--cmdline-file",
                path.to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let args = resolve_boot_args(&cfg).unwrap();
        assert_eq!(args, "serial=3 kido_secret=supersecret");
        assert!(!path.exists());
    }

    #[test]
    fn cli_parses_shares_and_rejects_invalid_or_duplicate() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "m0=/tmp/rw",
                "--share-ro",
                "m1=/tmp/ro",
                "--watch",
                "/tmp/rw",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg.shares.len(), 2);
        assert_eq!(cfg.shares[0].name, "m0");
        assert!(!cfg.shares[0].read_only);
        assert_eq!(cfg.shares[1].name, "m1");
        assert!(cfg.shares[1].read_only);
        assert_eq!(cfg.watch_paths, vec![PathBuf::from("/tmp/rw")]);

        // Duplicate share name rejected
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "m0=/tmp/a",
                "--share-ro",
                "m0=/tmp/b",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());

        // Relative share path or traversal share name rejected
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "../evil=/tmp/a",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "m0=relative/dir",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn gpu_memory_default_scales_with_ram_and_allows_explicit_override() {
        let small = parse_args(
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i", "--memory", "1024", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(small.gpu_memory_mib, 512);

        let medium = parse_args(
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i", "--memory", "2048", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(medium.gpu_memory_mib, 1024);

        let large = parse_args(
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i", "--memory", "4096", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(large.gpu_memory_mib, 1024);

        let explicit = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--memory",
                "4096",
                "--gpu",
                "--gpu-memory",
                "1536",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(explicit.gpu_memory_mib, 1536);
    }

    #[test]
    fn gpu_worker_flags_and_conflict_rejection() {
        let primary = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-worker",
                "/usr/libexec/example/metal-worker",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            primary.gpu_worker,
            Some(("--gpu-worker", PathBuf::from("/usr/libexec/example/metal-worker")))
        );

        let alias = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--vk-worker",
                "/usr/libexec/kido/kido-vk-worker",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            alias.gpu_worker,
            Some(("--vk-worker", PathBuf::from("/usr/libexec/kido/kido-vk-worker")))
        );

        let conflict = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-worker",
                "/a",
                "--vk-worker",
                "/b",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(conflict.is_err());
        assert!(conflict.unwrap_err().contains("cannot be used together"));
    }

    #[test]
    fn gpu_trace_flag_requires_gpu_and_parses_path() {
        let missing_gpu = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-trace",
                "/tmp/trace.json",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(missing_gpu.is_err());
        assert!(missing_gpu.unwrap_err().contains("--gpu-trace requires --gpu"));

        let ok = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-trace",
                "/tmp/trace.json",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ok.gpu_trace, Some(PathBuf::from("/tmp/trace.json")));
    }

    #[test]
    fn cli_parses_phase2_slot_wait_cow_and_isolation_flags() {
        use crate::virtio::cow::{DiskMode, IsolationProfile};

        let slot = parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--cpus",
                "4",
                "--max-ram-mib",
                "2048",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(slot.slot_wait_fd, Some(3));
        assert_eq!(slot.cpus, 4);
        assert_eq!(slot.max_ram_mib, 2048);
        assert_eq!(slot.isolation, IsolationProfile::Strict);

        // --slot-wait conflicts with --restore and --gpu
        assert!(parse_args(
            ["kido-vmm", "--slot-wait", "3", "--restore", "/tmp/snap"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            ["kido-vmm", "--slot-wait", "3", "--gpu"]
                .into_iter()
                .map(String::from)
        )
        .is_err());

        // Ephemeral fork restore flags + ready-fd + hugepages + layers
        let ephem = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/tmp/snap",
                "--ready-fd",
                "4",
                "--disk-mode",
                "auto",
                "--rm",
                "--disk-base",
                "/tmp/base.img",
                "--disk-layer",
                "/tmp/l1.cow",
                "--disk-ram-budget",
                "64M",
                "--disk-quota",
                "512M",
                "--hugepages",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ephem.ready_fd, Some(4));
        assert_eq!(ephem.disk_mode, DiskMode::Ephemeral);
        assert_eq!(ephem.disk_ram_budget, 64 * 1024 * 1024);
        assert_eq!(ephem.disk_quota, 512 * 1024 * 1024);
        assert!(ephem.hugepages);
        assert_eq!(ephem.isolation, IsolationProfile::Strict);
        assert_eq!(ephem.disk_layers, vec![PathBuf::from("/tmp/l1.cow")]);

        // --disk-mode=auto without --rm resolves deterministically to Persistent
        let persist = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/tmp/snap",
                "--disk-mode",
                "auto",
                "--disk",
                "/tmp/disk.img",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(persist.disk_mode, DiskMode::Persistent);
        assert!(!persist.hugepages);
    }

    #[test]
    fn gpu_bar_size_and_max_slots_flags_parse_and_validate() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-bar-size",
                "1T",
                "--gpu-max-slots",
                "64",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg.gpu_bar_size, Some(1u64 << 40));
        assert_eq!(cfg.gpu_max_slots, 64);

        let bar4t = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-bar-size",
                "4TiB",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(bar4t.gpu_bar_size, Some(4u64 << 40));

        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-max-slots",
                "0",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn gpu_profile_flags_require_gpu_and_validate() {
        let missing = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-mode",
                "compute",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(missing.is_err());
        assert!(missing.unwrap_err().contains("require --gpu"));

        let contradictory = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-min-metal",
                "4",
                "--gpu-max-metal",
                "3",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(contradictory.is_err());
        assert!(contradictory.unwrap_err().contains("exceeds"));

        let bad_fam = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-min-family",
                "apple9",
                "--gpu-max-family",
                "apple7",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(bad_fam.is_err());
        assert!(bad_fam.unwrap_err().contains("exceeds"));

        let ok = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-mode",
                "compute",
                "--gpu-min-metal",
                "2",
                "--gpu-max-metal",
                "metal3",
                "--gpu-min-family",
                "common3",
                "--gpu-max-family",
                "apple7",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ok.gpu_profile.mode, GpuMode::Compute);
        assert_eq!(ok.gpu_profile.min_metal, Some(2));
        assert_eq!(ok.gpu_profile.max_metal, Some(3));
        assert_eq!(ok.gpu_profile.min_family, Some(GpuFamily::Common(3)));
        assert_eq!(ok.gpu_profile.max_family, Some(GpuFamily::Apple(7)));
    }
}
