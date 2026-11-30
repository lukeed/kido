use std::fs::File;
use std::io;
#[cfg(test)]
use std::io::Write;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;

use crate::net::{parse_forward, parse_mac, ForwardSpec, DEFAULT_GUEST_MAC};
use crate::virtio::blk::DiskSyncMode;
use crate::virtio::cow::{
    DiskMode, IsolationProfile, DEFAULT_DISK_QUOTA, DEFAULT_DISK_RAM_BUDGET, MAX_COW_CHAIN_DEPTH,
};

const MAX_CLAIM_BYTES: usize = 16 * 1024;
const MAX_CLAIM_FDS: usize = 4;

#[derive(Debug, Clone)]
pub struct SlotExtraDisk {
    pub path: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct SlotClaim {
    pub work_dir: Option<PathBuf>,
    pub disk_mode: DiskMode,
    pub root_disk: Option<PathBuf>,
    pub root_disk_base: Option<PathBuf>,
    pub disk_layers: Vec<PathBuf>,
    pub cow_store: Option<PathBuf>,
    pub disk_ram_budget: u64,
    pub disk_quota: u64,
    pub disk_sync: DiskSyncMode,
    pub extra_disks: Vec<SlotExtraDisk>,
    pub mac: Option<[u8; 6]>,
    pub forwards: Vec<ForwardSpec>,
    pub restrict: bool,
    pub net_unix: Option<PathBuf>,
    pub console_log: Option<PathBuf>,
    pub console_max: u64,
    pub state_file: Option<PathBuf>,
    pub control_sock: Option<PathBuf>,
    pub pin_cpus: Option<String>,
    pub hugepages: bool,
    pub isolation: IsolationProfile,
    pub has_hotset: bool,
}

pub struct ReceivedClaim {
    pub claim: SlotClaim,
    pub ram_file: File,
    pub state_file: File,
    pub hotset_file: Option<File>,
}

pub fn format_slot_ready(
    cpus: usize,
    gic: &str,
    ipa_bits: u32,
    page_size: u32,
    max_ram_mib: usize,
) -> String {
    format!(
        "SLOT_READY cpus={cpus} gic={gic} ipa_bits={ipa_bits} page_size={page_size} max_ram_mib={max_ram_mib}\n"
    )
}

pub fn write_fd_line(fd: RawFd, line: &str) -> Result<(), String> {
    let bytes = line.as_bytes();
    let mut done = 0usize;
    while done < bytes.len() {
        let n = unsafe {
            libc::write(
                fd,
                bytes.as_ptr().add(done).cast::<libc::c_void>(),
                bytes.len() - done,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("write fd {fd}: {err}"));
        }
        if n == 0 {
            return Err(format!("short write on fd {fd}"));
        }
        done += n as usize;
    }
    Ok(())
}

pub fn signal_ready_fd(fd: Option<OwnedFd>, msg: &str) {
    if let Some(owned) = fd {
        let _ = write_fd_line(owned.as_raw_fd(), msg);
        drop(owned);
    }
}

pub fn parse_slot_claim(raw: &str, default_console_max: u64) -> Result<SlotClaim, String> {
    if raw.len() > MAX_CLAIM_BYTES {
        return Err(format!(
            "slot claim payload {} bytes exceeds limit {MAX_CLAIM_BYTES}",
            raw.len()
        ));
    }
    if raw.contains('\0') {
        return Err("slot claim contains NUL byte".to_string());
    }
    let mut lines = raw.lines();
    let first = lines
        .next()
        .ok_or_else(|| "empty slot claim payload".to_string())?;
    if first != "CLAIM" {
        return Err(format!("expected CLAIM header, got '{first}'"));
    }

    let mut claim = SlotClaim {
        work_dir: None,
        disk_mode: DiskMode::Persistent,
        root_disk: None,
        root_disk_base: None,
        disk_layers: Vec::new(),
        cow_store: None,
        disk_ram_budget: DEFAULT_DISK_RAM_BUDGET,
        disk_quota: DEFAULT_DISK_QUOTA,
        disk_sync: DiskSyncMode::Full,
        extra_disks: Vec::new(),
        mac: None,
        forwards: Vec::new(),
        restrict: false,
        net_unix: None,
        console_log: None,
        console_max: default_console_max,
        state_file: None,
        control_sock: None,
        pin_cpus: None,
        hugepages: false,
        isolation: IsolationProfile::Standard,
        has_hotset: false,
    };

    let mut saw_end = false;
    for line in lines {
        if line == "END" {
            saw_end = true;
            break;
        }
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("malformed slot claim line '{line}'"))?;
        match k {
            "work_dir" => claim.work_dir = Some(PathBuf::from(v)),
            "disk_mode" => claim.disk_mode = DiskMode::parse(v)?,
            "disk" => claim.root_disk = Some(PathBuf::from(v)),
            "disk_base" => claim.root_disk_base = Some(PathBuf::from(v)),
            "disk_layer" => {
                if claim.disk_layers.len() >= MAX_COW_CHAIN_DEPTH {
                    return Err("too many disk_layer entries in slot claim".to_string());
                }
                claim.disk_layers.push(PathBuf::from(v));
            }
            "cow_store" => claim.cow_store = Some(PathBuf::from(v)),
            "disk_ram_budget" => {
                claim.disk_ram_budget = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid disk_ram_budget '{v}'"))?;
            }
            "disk_quota" => {
                claim.disk_quota = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid disk_quota '{v}'"))?;
            }
            "disk_sync" => {
                claim.disk_sync = match v {
                    "full" | "fsync" => DiskSyncMode::Full,
                    "none" => DiskSyncMode::None,
                    _ => return Err(format!("invalid disk_sync '{v}'")),
                };
            }
            "extra_disk" => claim.extra_disks.push(SlotExtraDisk {
                path: PathBuf::from(v),
                read_only: false,
            }),
            "extra_disk_ro" => claim.extra_disks.push(SlotExtraDisk {
                path: PathBuf::from(v),
                read_only: true,
            }),
            "mac" => claim.mac = Some(parse_mac(v)?),
            "forward" => claim.forwards.push(parse_forward(v)?),
            "restrict" => claim.restrict = parse_bool01(k, v)?,
            "net_unix" => {
                if !v.starts_with('/') {
                    return Err(format!("bad net_unix '{v}': not an absolute path"));
                }
                claim.net_unix = Some(PathBuf::from(v));
            }
            "console_log" => claim.console_log = Some(PathBuf::from(v)),
            "console_max" => {
                claim.console_max = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid console_max '{v}'"))?;
            }
            "state_file" => claim.state_file = Some(PathBuf::from(v)),
            "control_sock" => claim.control_sock = Some(PathBuf::from(v)),
            "pin_cpus" => claim.pin_cpus = Some(v.to_string()),
            "hugepages" => claim.hugepages = parse_bool01(k, v)?,
            "isolation" => claim.isolation = IsolationProfile::parse(v)?,
            "has_hotset" => claim.has_hotset = parse_bool01(k, v)?,
            other => return Err(format!("unknown slot claim key '{other}'")),
        }
    }
    if !saw_end {
        return Err("slot claim missing END terminator".to_string());
    }
    if claim.extra_disks.len() > 28 {
        return Err("too many extra disks in slot claim".to_string());
    }
    if claim.mac.is_none() {
        let _ = DEFAULT_GUEST_MAC;
    }
    Ok(claim)
}

fn parse_bool01(key: &str, val: &str) -> Result<bool, String> {
    match val {
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(format!("invalid boolean for {key}: '{val}'")),
    }
}

/// Receives a single Claim message + `SCM_RIGHTS` file descriptors (`ram_fd`, `state_fd`,
/// and optional `hotset_fd`) from `ctrl_fd`. Returns `Ok(None)` on clean EOF (daemon shutdown).
pub fn recv_slot_claim(
    ctrl_fd: RawFd,
    default_console_max: u64,
) -> Result<Option<ReceivedClaim>, String> {
    let mut payload = Vec::with_capacity(1024);
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut chunk = [0u8; 4096];

    loop {
        let cmsg_space = unsafe {
            libc::CMSG_SPACE((MAX_CLAIM_FDS * std::mem::size_of::<RawFd>()) as libc::c_uint)
        } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];
        let mut iov = libc::iovec {
            iov_base: chunk.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: chunk.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space as _;

        #[cfg(target_os = "linux")]
        let recv_flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let recv_flags = 0;

        let n = unsafe { libc::recvmsg(ctrl_fd, &mut msg, recv_flags) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("recvmsg on slot ctrl_fd: {err}"));
        }

        // Extract any SCM_RIGHTS fds safely and ensure CLOEXEC on every received fd.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let data_len = ((*cmsg).cmsg_len as usize).saturating_sub(hdr_len);
                    let count = data_len / std::mem::size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                    for i in 0..count {
                        let fd = std::ptr::read_unaligned(data_ptr.add(i));
                        if fd >= 0 {
                            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                            fds.push(OwnedFd::from_raw_fd(fd));
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err("slot claim control message truncated (too many fds)".to_string());
        }

        if n == 0 {
            if payload.is_empty() && fds.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF while reading slot claim".to_string());
        }

        payload.extend_from_slice(&chunk[..n as usize]);
        if payload.len() > MAX_CLAIM_BYTES {
            return Err(format!(
                "slot claim exceeded maximum {MAX_CLAIM_BYTES} bytes"
            ));
        }

        if let Ok(text) = std::str::from_utf8(&payload) {
            if text.ends_with("\nEND\n") || text == "END\n" {
                let claim = parse_slot_claim(text, default_console_max)?;
                let want_fds = if claim.has_hotset { 3 } else { 2 };
                if fds.len() != want_fds {
                    return Err(format!(
                        "slot claim expected {want_fds} SCM_RIGHTS fds, got {}",
                        fds.len()
                    ));
                }
                let mut iter = fds.into_iter();
                let ram_file = File::from(iter.next().unwrap());
                let state_file = File::from(iter.next().unwrap());
                let hotset_file = iter.next().map(File::from);
                return Ok(Some(ReceivedClaim {
                    claim,
                    ram_file,
                    state_file,
                    hotset_file,
                }));
            }
        }
    }
}

/// Sends a Claim payload + `SCM_RIGHTS` fds over a Unix domain socket (used in tests and helpers).
#[cfg(test)]
pub fn send_slot_claim(sock_fd: RawFd, payload: &str, fds: &[RawFd]) -> io::Result<()> {
    let bytes = payload.as_bytes();
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: bytes.len(),
    };
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of_val(fds) as libc::c_uint) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as libc::c_uint) as _;
            let dst = libc::CMSG_DATA(cmsg).cast::<RawFd>();
            for (i, &fd) in fds.iter().enumerate() {
                std::ptr::write_unaligned(dst.add(i), fd);
            }
        }
    }
    let n = unsafe { libc::sendmsg(sock_fd, &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = io::stdout().flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn slot_claim_roundtrips_with_scm_rights_over_unix_socketpair() {
        let (a, b) = UnixStream::pair().unwrap();
        let tmp = std::env::temp_dir().join(format!("kido-slot-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let ram_p = tmp.join("ram.bin");
        let state_p = tmp.join("state.bin");
        let hot_p = tmp.join("hotset.bin");
        std::fs::write(&ram_p, b"RAM_BYTES").unwrap();
        std::fs::write(&state_p, b"STATE_BYTES").unwrap();
        std::fs::write(&hot_p, b"HOT_BYTES").unwrap();

        let rf = File::open(&ram_p).unwrap();
        let sf = File::open(&state_p).unwrap();
        let hf = File::open(&hot_p).unwrap();

        let body = "CLAIM\ndisk_mode=ephemeral\ndisk_base=/tmp/base.img\ndisk_ram_budget=67108864\ndisk_quota=1073741824\nmac=02:dc:72:11:22:33\nisolation=strict\nhugepages=1\nhas_hotset=1\nEND\n";
        send_slot_claim(
            a.as_raw_fd(),
            body,
            &[rf.as_raw_fd(), sf.as_raw_fd(), hf.as_raw_fd()],
        )
        .unwrap();

        let mut got = recv_slot_claim(b.as_raw_fd(), 1024).unwrap().unwrap();
        assert_eq!(got.claim.disk_mode, DiskMode::Ephemeral);
        assert_eq!(got.claim.disk_ram_budget, 67_108_864);
        assert_eq!(got.claim.disk_quota, 1_073_741_824);
        assert_eq!(got.claim.isolation, IsolationProfile::Strict);
        assert!(got.claim.hugepages);
        assert_eq!(got.claim.mac, Some([0x02, 0xdc, 0x72, 0x11, 0x22, 0x33]));

        let mut s = String::new();
        got.ram_file.read_to_string(&mut s).unwrap();
        assert_eq!(s, "RAM_BYTES");
        s.clear();
        got.state_file.read_to_string(&mut s).unwrap();
        assert_eq!(s, "STATE_BYTES");
        s.clear();
        got.hotset_file.unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "HOT_BYTES");

        drop(a);
        assert!(recv_slot_claim(b.as_raw_fd(), 1024).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn slot_claim_carries_net_unix() {
        let claim = parse_slot_claim("CLAIM\nnet_unix=/run/proxy/net.sock\nEND\n", 1024).unwrap();
        assert_eq!(claim.net_unix, Some(PathBuf::from("/run/proxy/net.sock")));
        assert_eq!(parse_slot_claim("CLAIM\nEND\n", 1024).unwrap().net_unix, None);
        assert!(parse_slot_claim("CLAIM\nnet_unix=net.sock\nEND\n", 1024).is_err());
    }

    #[test]
    fn slot_claim_rejects_malformed_and_fd_mismatch() {
        assert!(parse_slot_claim("BAD\nEND\n", 1024).is_err());
        assert!(parse_slot_claim("CLAIM\ndisk_mode=bogus\nEND\n", 1024).is_err());
        assert!(parse_slot_claim("CLAIM\nunknown_key=1\nEND\n", 1024).is_err());
        assert!(parse_slot_claim("CLAIM\nno_end=1\n", 1024).is_err());
        assert!(parse_slot_claim("CLAIM\nmac=bad\0\nEND\n", 1024).is_err());
    }
}
