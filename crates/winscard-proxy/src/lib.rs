//! Proxy winscard.dll (Connect/ATR verified on real hardware 2026-12-28).
//!
//! Placement: next to the target application executable,
//! matching the application's bitness. The real %SystemRoot%\System32\
//! winscard.dll is loaded by absolute path; every reader except the
//! virtual RW-5100 reader is forwarded to it unchanged, so existing
//! readers keep working.
//!
//! The virtual reader is advertised only when BOTH hold:
//!   1. winscard-proxy.ini beside this DLL has EnableVirtualReader=1
//!      (or env RW5100_PROXY_ENABLE=1), and
//!   2. a WinUSB device interface for the RW-5100 is present
//!      (binding the interface to WinUSB needs a signed driver package
//!      or an equivalent local setup; see README).
//! With the gate off this DLL is a pure forwarder, which is the safe first
//! test that placement/bitness/forwarding are correct.

#![cfg(windows)]

mod transport;
mod virtual_reader;

use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::Mutex;

pub type Long = i32;
pub const SCARD_S_SUCCESS: Long = 0;
pub const SCARD_E_INVALID_HANDLE: Long = 0x8010_0003u32 as i32;
pub const SCARD_E_INVALID_PARAMETER: Long = 0x8010_0004u32 as i32;
pub const SCARD_E_INSUFFICIENT_BUFFER: Long = 0x8010_0008u32 as i32;
pub const SCARD_E_UNKNOWN_READER: Long = 0x8010_0009u32 as i32;
pub const SCARD_E_TIMEOUT: Long = 0x8010_000Au32 as i32;
pub const SCARD_E_NO_SMARTCARD: Long = 0x8010_000Cu32 as i32;
pub const SCARD_E_PROTO_MISMATCH: Long = 0x8010_000Fu32 as i32;
pub const SCARD_E_NOT_READY: Long = 0x8010_0010u32 as i32;
pub const SCARD_E_READER_UNAVAILABLE: Long = 0x8010_0017u32 as i32;
pub const SCARD_E_UNSUPPORTED_FEATURE: Long = 0x8010_0022u32 as i32;
pub const SCARD_W_REMOVED_CARD: Long = 0x8010_0069u32 as i32;
pub const SCARD_W_UNRESPONSIVE_CARD: Long = 0x8010_006Cu32 as i32;
pub const SCARD_AUTOALLOCATE: u32 = 0xFFFF_FFFF;

#[repr(C)]
pub struct ScardIoRequest {
    pub protocol: u32,
    pub pci_length: u32,
}
#[no_mangle]
pub static g_rgSCardT0Pci: ScardIoRequest = ScardIoRequest { protocol: 1, pci_length: 8 };
#[no_mangle]
pub static g_rgSCardT1Pci: ScardIoRequest = ScardIoRequest { protocol: 2, pci_length: 8 };
#[no_mangle]
pub static g_rgSCardRawPci: ScardIoRequest = ScardIoRequest { protocol: 0x0001_0000, pci_length: 8 };

// ---------------------------------------------------------------- real DLL
static REAL_MODULE: Mutex<usize> = Mutex::new(0);
static OUR_ALLOCATIONS: Mutex<Option<HashSet<usize>>> = Mutex::new(None);

extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetModuleFileNameW(module: *mut c_void, buffer: *mut u16, size: u32) -> u32;
    fn LocalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

pub fn real_module() -> *mut c_void {
    let mut guard = REAL_MODULE.lock().unwrap();
    if *guard != 0 {
        return *guard as *mut c_void;
    }
    unsafe {
        let mut dir = [0u16; 260];
        let n = GetSystemDirectoryW(dir.as_mut_ptr(), 260) as usize;
        if n == 0 {
            return std::ptr::null_mut();
        }
        let mut path: Vec<u16> = dir[..n].to_vec();
        path.extend("\\winscard.dll".encode_utf16());
        path.push(0);
        let module = LoadLibraryW(path.as_ptr());
        *guard = module as usize;
        module
    }
}

pub fn real_proc(name: &[u8]) -> *mut c_void {
    let module = real_module();
    if module.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { GetProcAddress(module, name.as_ptr()) }
}

/// Directory containing this DLL (for the .ini gate file).
pub fn dll_dir() -> Option<std::path::PathBuf> {
    unsafe {
        // Address of a function in this DLL as the module handle substitute:
        // GetModuleFileNameW accepts an HMODULE; obtain it via the module
        // that contains real_proc's code by using a static's address with
        // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS would need kernel32 call.
        extern "system" {
            fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut *mut c_void) -> i32;
        }
        let mut module: *mut c_void = std::ptr::null_mut();
        let anchor = dll_dir as *const u16;
        if GetModuleHandleExW(0x4 /* FROM_ADDRESS */, anchor, &mut module) == 0 {
            return None;
        }
        let mut buf = [0u16; 1024];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), 1024) as usize;
        if n == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..n]);
        std::path::Path::new(&path).parent().map(|p| p.to_path_buf())
    }
}

/// Read one key from winscard-proxy.ini beside this DLL.
pub fn ini_value(key: &str) -> Option<String> {
    let dir = dll_dir()?;
    let text = std::fs::read_to_string(dir.join("winscard-proxy.ini")).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn virtual_enabled() -> bool {
    if std::env::var("RW5100_PROXY_ENABLE").map(|v| v == "1").unwrap_or(false) {
        return true;
    }
    ini_value("EnableVirtualReader").map(|v| v == "1").unwrap_or(false)
}

/// Boolean ini key: true only for an explicit `key=1`.
pub fn ini_bool(key: &str) -> bool {
    ini_value(key).map(|v| v == "1").unwrap_or(false)
}

pub fn reader_name() -> String {
    ini_value("ReaderName")
        .unwrap_or_else(|| "RW-5100 USB Smart Card Reader 0".to_string())
}

// ------------------------------------------------------------ debug log
// Enabled only when the ini has LogFile=<path> (relative paths are
// resolved beside this DLL). Used for real-hardware bring-up: USB
// command/reply frames are dumped in hex. APDU payloads are NOT logged
// (lengths only), so card IDs / CAS data never reach the log; the ATR
// is logged, which is fine.
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn log_enabled() -> bool {
    ini_value("LogFile").is_some()
}

pub fn log_line(msg: &str) {
    let Some(rel) = ini_value("LogFile") else { return };
    let path = {
        let p = std::path::PathBuf::from(&rel);
        if p.is_absolute() {
            p
        } else {
            match dll_dir() {
                Some(dir) => dir.join(p),
                None => p,
            }
        }
    };
    let _guard = LOG_LOCK.lock().unwrap();
    use std::io::Write;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{stamp}] {msg}");
    }
}

pub fn hex_dump(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

fn track_allocation(ptr: *mut c_void) {
    let mut guard = OUR_ALLOCATIONS.lock().unwrap();
    guard.get_or_insert_with(HashSet::new).insert(ptr as usize);
}
fn untrack_allocation(ptr: *const c_void) -> bool {
    let mut guard = OUR_ALLOCATIONS.lock().unwrap();
    match guard.as_mut() {
        Some(set) => set.remove(&(ptr as usize)),
        None => false,
    }
}

// ------------------------------------------------------------ generic fwd
macro_rules! forward {
    ($name:ident, $arity:tt) => {
        forward!(@impl $name, $arity);
    };
    (@impl $name:ident, 0) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name() -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn() -> usize = std::mem::transmute(p);
            f()
        }
    };
    (@impl $name:ident, 1) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize) -> usize = std::mem::transmute(p);
            f(a)
        }
    };
    (@impl $name:ident, 2) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize) -> usize = std::mem::transmute(p);
            f(a, b)
        }
    };
    (@impl $name:ident, 3) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize, c: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize, usize) -> usize = std::mem::transmute(p);
            f(a, b, c)
        }
    };
    (@impl $name:ident, 4) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize, c: usize, d: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize, usize, usize) -> usize = std::mem::transmute(p);
            f(a, b, c, d)
        }
    };
    (@impl $name:ident, 5) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize, c: usize, d: usize, e: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize, usize, usize, usize) -> usize = std::mem::transmute(p);
            f(a, b, c, d, e)
        }
    };
    (@impl $name:ident, 6) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize, c: usize, d: usize, e: usize, g: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize, usize, usize, usize, usize) -> usize = std::mem::transmute(p);
            f(a, b, c, d, e, g)
        }
    };
    (@impl $name:ident, 7) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize, c: usize, d: usize, e: usize, g: usize, h: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize, usize, usize, usize, usize, usize) -> usize = std::mem::transmute(p);
            f(a, b, c, d, e, g, h)
        }
    };
    (@impl $name:ident, 8) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name(a: usize, b: usize, c: usize, d: usize, e: usize, g: usize, h: usize, i: usize) -> usize {
            let p = real_proc(concat!(stringify!($name), "\0").as_bytes());
            if p.is_null() { return SCARD_E_NOT_READY as u32 as usize; }
            let f: unsafe extern "system" fn(usize, usize, usize, usize, usize, usize, usize, usize) -> usize = std::mem::transmute(p);
            f(a, b, c, d, e, g, h, i)
        }
    };
}

// Context handling: forward to the real winscard first. If the real
// Smart Card service is not running (SCARD_E_NO_SERVICE, seen on the
// test PC) but the virtual reader is advertised, hand out a synthetic
// context so the virtual reader stays reachable; other readers are
// unaffected because a real context is preferred whenever available.
static SYNTHETIC_CONTEXTS: Mutex<Option<(HashSet<usize>, usize)>> = Mutex::new(None);

fn make_synthetic_context() -> usize {
    let mut guard = SYNTHETIC_CONTEXTS.lock().unwrap();
    let (set, next) = guard.get_or_insert_with(|| (HashSet::new(), 1));
    let ctx = if cfg!(target_pointer_width = "64") {
        0x5257_0000_0000_0000usize | *next
    } else {
        0x5257_0000usize | *next
    };
    *next += 1;
    set.insert(ctx);
    ctx
}

fn is_synthetic_context(ctx: usize) -> bool {
    let guard = SYNTHETIC_CONTEXTS.lock().unwrap();
    guard.as_ref().map(|(set, _)| set.contains(&ctx)).unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "system" fn SCardEstablishContext(
    scope: u32, reserved1: *const c_void, reserved2: *const c_void, context: *mut usize,
) -> Long {
    if context.is_null() {
        return SCARD_E_INVALID_PARAMETER;
    }
    let p = real_proc(b"SCardEstablishContext\0");
    if !p.is_null() {
        let f: unsafe extern "system" fn(u32, *const c_void, *const c_void, *mut usize) -> Long =
            std::mem::transmute(p);
        let rc = f(scope, reserved1, reserved2, context);
        if rc == SCARD_S_SUCCESS {
            return rc;
        }
        if virtual_reader::advertise() {
            *context = make_synthetic_context();
            return SCARD_S_SUCCESS;
        }
        return rc;
    }
    if virtual_reader::advertise() {
        *context = make_synthetic_context();
        return SCARD_S_SUCCESS;
    }
    SCARD_E_NOT_READY
}

#[no_mangle]
pub unsafe extern "system" fn SCardReleaseContext(context: usize) -> Long {
    if is_synthetic_context(context) {
        let mut guard = SYNTHETIC_CONTEXTS.lock().unwrap();
        if let Some((set, _)) = guard.as_mut() {
            set.remove(&context);
        }
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardReleaseContext\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize) -> Long = std::mem::transmute(p);
    f(context)
}

#[no_mangle]
pub unsafe extern "system" fn SCardIsValidContext(context: usize) -> Long {
    if is_synthetic_context(context) {
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardIsValidContext\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize) -> Long = std::mem::transmute(p);
    f(context)
}

// Groups / card-type database: pure forwarding.
forward!(SCardListReaderGroupsA, 3);
forward!(SCardListReaderGroupsW, 3);
forward!(SCardListCardsA, 6);
forward!(SCardListCardsW, 6);
forward!(SCardListInterfacesA, 4);
forward!(SCardListInterfacesW, 4);
forward!(SCardGetProviderIdA, 3);
forward!(SCardGetProviderIdW, 3);
forward!(SCardGetCardTypeProviderNameA, 5);
forward!(SCardGetCardTypeProviderNameW, 5);
forward!(SCardIntroduceReaderGroupA, 2);
forward!(SCardIntroduceReaderGroupW, 2);
forward!(SCardForgetReaderGroupA, 2);
forward!(SCardForgetReaderGroupW, 2);
forward!(SCardIntroduceReaderA, 3);
forward!(SCardIntroduceReaderW, 3);
forward!(SCardForgetReaderA, 2);
forward!(SCardForgetReaderW, 2);
forward!(SCardAddReaderToGroupA, 3);
forward!(SCardAddReaderToGroupW, 3);
forward!(SCardRemoveReaderFromGroupA, 3);
forward!(SCardRemoveReaderFromGroupW, 3);
forward!(SCardIntroduceCardTypeA, 8);
forward!(SCardIntroduceCardTypeW, 8);
forward!(SCardSetCardTypeProviderNameA, 4);
forward!(SCardSetCardTypeProviderNameW, 4);
forward!(SCardForgetCardTypeA, 2);
forward!(SCardForgetCardTypeW, 2);
forward!(SCardAccessStartedEvent, 0);
forward!(SCardReleaseStartedEvent, 0);
forward!(SCardAccessNewReaderEvent, 0);
forward!(SCardReleaseNewReaderEvent, 0);
forward!(SCardReleaseAllEvents, 0);
forward!(SCardAudit, 2);
#[no_mangle]
pub unsafe extern "system" fn SCardCancel(context: usize) -> Long {
    if is_synthetic_context(context) {
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardCancel\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize) -> Long = std::mem::transmute(p);
    f(context)
}
forward!(SCardUIDlgSelectCardA, 1);
forward!(SCardUIDlgSelectCardW, 1);
forward!(GetOpenCardNameA, 1);
forward!(GetOpenCardNameW, 1);
forward!(SCardDlgExtendedError, 0);
forward!(SCardReadCacheA, 7);
forward!(SCardReadCacheW, 7);
forward!(SCardWriteCacheA, 7);
forward!(SCardWriteCacheW, 7);
forward!(SCardGetReaderIconA, 3);
forward!(SCardGetReaderIconW, 3);
forward!(SCardGetDeviceTypeIdA, 3);
forward!(SCardGetDeviceTypeIdW, 3);
forward!(SCardListReadersWithDeviceInstanceIdA, 4);
forward!(SCardListReadersWithDeviceInstanceIdW, 4);
forward!(SCardGetReaderDeviceInstanceIdA, 4);
forward!(SCardGetReaderDeviceInstanceIdW, 4);
// LocateCards: forwarded as-is; the virtual reader is not matched by ATR
// database lookups (known limitation).
forward!(SCardLocateCardsA, 4);
forward!(SCardLocateCardsW, 4);
forward!(SCardLocateCardsByATRA, 5);
forward!(SCardLocateCardsByATRW, 5);

#[no_mangle]
pub unsafe extern "system" fn SCardFreeMemory(context: usize, mem: *const c_void) -> Long {
    if untrack_allocation(mem) {
        LocalFree(mem as *mut c_void);
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardFreeMemory\0");
    if p.is_null() {
        return SCARD_E_NOT_READY;
    }
    let f: unsafe extern "system" fn(usize, *const c_void) -> Long = std::mem::transmute(p);
    f(context, mem)
}

// ------------------------------------------------------------- ListReaders
unsafe fn list_readers_w(context: usize, groups: *const u16, out: *mut u16, len: *mut u32) -> Long {
    type F = unsafe extern "system" fn(usize, *const u16, *mut u16, *mut u32) -> Long;
    let p = real_proc(b"SCardListReadersW\0");
    if p.is_null() {
        return SCARD_E_NOT_READY;
    }
    let real: F = std::mem::transmute(p);
    if !virtual_reader::advertise() {
        return real(context, groups, out, len);
    }
    // Fetch real list (may be empty / error when no real readers).
    let mut real_len = 0u32;
    let rc = real(context, groups, std::ptr::null_mut(), &mut real_len);
    let mut names: Vec<String> = Vec::new();
    if rc == SCARD_S_SUCCESS && real_len > 1 {
        let mut buf = vec![0u16; real_len as usize];
        let mut l = real_len;
        if real(context, groups, buf.as_mut_ptr(), &mut l) == SCARD_S_SUCCESS {
            for s in buf.split(|w| *w == 0).filter(|s| !s.is_empty()) {
                names.push(String::from_utf16_lossy(s));
            }
        }
    }
    names.push(reader_name());
    let mut merged: Vec<u16> = Vec::new();
    for n in &names {
        merged.extend(n.encode_utf16());
        merged.push(0);
    }
    merged.push(0);
    write_multi_sz_w(merged, out, len)
}

unsafe fn write_multi_sz_w(data: Vec<u16>, out: *mut u16, len: *mut u32) -> Long {
    if len.is_null() {
        return SCARD_E_INVALID_PARAMETER;
    }
    if *len == SCARD_AUTOALLOCATE {
        let bytes = data.len() * 2;
        let mem = LocalAlloc(0x40 /* LMEM_ZEROINIT */, bytes) as *mut u16;
        if mem.is_null() {
            return SCARD_E_NOT_READY;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), mem, data.len());
        track_allocation(mem as *mut c_void);
        *(out as *mut *mut u16) = mem;
        *len = data.len() as u32;
        return SCARD_S_SUCCESS;
    }
    if out.is_null() || (*len as usize) < data.len() {
        *len = data.len() as u32;
        return if out.is_null() { SCARD_S_SUCCESS } else { SCARD_E_INSUFFICIENT_BUFFER };
    }
    std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
    *len = data.len() as u32;
    SCARD_S_SUCCESS
}

#[no_mangle]
pub unsafe extern "system" fn SCardListReadersW(
    context: usize, groups: *const u16, out: *mut u16, len: *mut u32,
) -> Long {
    list_readers_w(context, groups, out, len)
}

#[no_mangle]
pub unsafe extern "system" fn SCardListReadersA(
    context: usize, groups: *const u8, out: *mut u8, len: *mut u32,
) -> Long {
    // Route through the W implementation and narrow (reader names are ASCII
    // in practice; non-ASCII bytes become '?').
    let groups_w: Option<Vec<u16>> = if groups.is_null() {
        None
    } else {
        let mut v = Vec::new();
        let mut p = groups;
        loop {
            v.push(*p as u16);
            if *p == 0 {
                // multi-sz: stop at double NUL
                if *p.add(1) == 0 {
                    v.push(0);
                    break;
                }
            }
            p = p.add(1);
        }
        Some(v)
    };
    if len.is_null() {
        return SCARD_E_INVALID_PARAMETER;
    }
    let auto = *len == SCARD_AUTOALLOCATE;
    let mut wlen = if auto { SCARD_AUTOALLOCATE } else { 0 };
    let gptr = groups_w.as_ref().map(|v| v.as_ptr()).unwrap_or(std::ptr::null());
    if auto {
        let mut wout: *mut u16 = std::ptr::null_mut();
        let rc = list_readers_w(context, gptr, &mut wout as *mut _ as *mut u16, &mut wlen);
        if rc != SCARD_S_SUCCESS {
            return rc;
        }
        let w = std::slice::from_raw_parts(wout, wlen as usize);
        let bytes: Vec<u8> = w.iter().map(|c| if *c < 128 { *c as u8 } else { b'?' }).collect();
        let mem = LocalAlloc(0x40, bytes.len()) as *mut u8;
        if mem.is_null() {
            SCardFreeMemory(context, wout as *const c_void);
            return SCARD_E_NOT_READY;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), mem, bytes.len());
        track_allocation(mem as *mut c_void);
        SCardFreeMemory(context, wout as *const c_void);
        *(out as *mut *mut u8) = mem;
        *len = bytes.len() as u32;
        return SCARD_S_SUCCESS;
    }
    let rc = list_readers_w(context, gptr, std::ptr::null_mut(), &mut wlen);
    if rc != SCARD_S_SUCCESS {
        return rc;
    }
    if out.is_null() || *len < wlen {
        *len = wlen;
        return if out.is_null() { SCARD_S_SUCCESS } else { SCARD_E_INSUFFICIENT_BUFFER };
    }
    let mut buf = vec![0u16; wlen as usize];
    let mut l = wlen;
    let rc = list_readers_w(context, gptr, buf.as_mut_ptr(), &mut l);
    if rc != SCARD_S_SUCCESS {
        return rc;
    }
    for (i, c) in buf.iter().enumerate() {
        *out.add(i) = if *c < 128 { *c as u8 } else { b'?' };
    }
    *len = l;
    SCARD_S_SUCCESS
}

// ------------------------------------------------------- Connect / handles
unsafe fn read_wide(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut v = Vec::new();
    let mut p = ptr;
    while *p != 0 {
        v.push(*p);
        p = p.add(1);
        if v.len() > 512 {
            return None;
        }
    }
    Some(String::from_utf16_lossy(&v))
}
unsafe fn read_narrow(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut v = Vec::new();
    let mut p = ptr;
    while *p != 0 {
        v.push(*p);
        p = p.add(1);
        if v.len() > 512 {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&v).into_owned())
}

#[no_mangle]
pub unsafe extern "system" fn SCardConnectW(
    context: usize, reader: *const u16, share: u32, preferred: u32,
    card: *mut usize, active: *mut u32,
) -> Long {
    if virtual_reader::advertise() {
        if let Some(name) = read_wide(reader) {
            if name == reader_name() {
                return match virtual_reader::connect(preferred) {
                    Ok((handle, protocol)) => {
                        if !card.is_null() { *card = handle; }
                        if !active.is_null() { *active = protocol; }
                        SCARD_S_SUCCESS
                    }
                    Err(rc) => rc,
                };
            }
        }
    }
    let p = real_proc(b"SCardConnectW\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, *const u16, u32, u32, *mut usize, *mut u32) -> Long =
        std::mem::transmute(p);
    f(context, reader, share, preferred, card, active)
}

#[no_mangle]
pub unsafe extern "system" fn SCardConnectA(
    context: usize, reader: *const u8, share: u32, preferred: u32,
    card: *mut usize, active: *mut u32,
) -> Long {
    if virtual_reader::advertise() {
        if let Some(name) = read_narrow(reader) {
            if name == reader_name() {
                return match virtual_reader::connect(preferred) {
                    Ok((handle, protocol)) => {
                        if !card.is_null() { *card = handle; }
                        if !active.is_null() { *active = protocol; }
                        SCARD_S_SUCCESS
                    }
                    Err(rc) => rc,
                };
            }
        }
    }
    let p = real_proc(b"SCardConnectA\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, *const u8, u32, u32, *mut usize, *mut u32) -> Long =
        std::mem::transmute(p);
    f(context, reader, share, preferred, card, active)
}

macro_rules! handle_forward {
    ($name:ident, $arity:tt) => { forward!($name, $arity); };
}

// Handle-based calls: virtual handle -> own implementation, else forward.
#[no_mangle]
pub unsafe extern "system" fn SCardDisconnect(card: usize, disposition: u32) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        return virtual_reader::disconnect(card, disposition);
    }
    let p = real_proc(b"SCardDisconnect\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, u32) -> Long = std::mem::transmute(p);
    f(card, disposition)
}

#[no_mangle]
pub unsafe extern "system" fn SCardReconnect(
    card: usize, share: u32, preferred: u32, init: u32, active: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        return match virtual_reader::reconnect(card, preferred) {
            Ok(protocol) => {
                if !active.is_null() { *active = protocol; }
                SCARD_S_SUCCESS
            }
            Err(rc) => rc,
        };
    }
    let p = real_proc(b"SCardReconnect\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, u32, u32, u32, *mut u32) -> Long =
        std::mem::transmute(p);
    f(card, share, preferred, init, active)
}

#[no_mangle]
pub unsafe extern "system" fn SCardBeginTransaction(card: usize) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        return SCARD_S_SUCCESS; // single session; mutex serialises access
    }
    let p = real_proc(b"SCardBeginTransaction\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize) -> Long = std::mem::transmute(p);
    f(card)
}

#[no_mangle]
pub unsafe extern "system" fn SCardEndTransaction(card: usize, disposition: u32) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        let _ = disposition;
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardEndTransaction\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, u32) -> Long = std::mem::transmute(p);
    f(card, disposition)
}

#[no_mangle]
pub unsafe extern "system" fn SCardCancelTransaction(card: usize) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardCancelTransaction\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize) -> Long = std::mem::transmute(p);
    f(card)
}

#[no_mangle]
pub unsafe extern "system" fn SCardTransmit(
    card: usize, send_pci: *const ScardIoRequest, send: *const u8, send_len: u32,
    recv_pci: *mut ScardIoRequest, recv: *mut u8, recv_len: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        if send.is_null() || recv.is_null() || recv_len.is_null() {
            return SCARD_E_INVALID_PARAMETER;
        }
        let apdu = std::slice::from_raw_parts(send, send_len as usize);
        return match virtual_reader::transmit(card, apdu) {
            Ok(response) => {
                if (*recv_len as usize) < response.len() {
                    *recv_len = response.len() as u32;
                    return SCARD_E_INSUFFICIENT_BUFFER;
                }
                std::ptr::copy_nonoverlapping(response.as_ptr(), recv, response.len());
                *recv_len = response.len() as u32;
                if !recv_pci.is_null() && !send_pci.is_null() {
                    *recv_pci = ScardIoRequest {
                        protocol: (*send_pci).protocol,
                        pci_length: 8,
                    };
                }
                SCARD_S_SUCCESS
            }
            Err(rc) => rc,
        };
    }
    let p = real_proc(b"SCardTransmit\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(
        usize, *const ScardIoRequest, *const u8, u32, *mut ScardIoRequest, *mut u8, *mut u32,
    ) -> Long = std::mem::transmute(p);
    f(card, send_pci, send, send_len, recv_pci, recv, recv_len)
}

#[no_mangle]
pub unsafe extern "system" fn SCardControl(
    card: usize, code: u32, in_buf: *const c_void, in_len: u32,
    out_buf: *mut c_void, out_len: u32, returned: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        let _ = (code, in_buf, in_len, out_buf, out_len);
        if !returned.is_null() { *returned = 0; }
        return SCARD_E_UNSUPPORTED_FEATURE;
    }
    let p = real_proc(b"SCardControl\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, u32, *const c_void, u32, *mut c_void, u32, *mut u32)
        -> Long = std::mem::transmute(p);
    f(card, code, in_buf, in_len, out_buf, out_len, returned)
}

#[no_mangle]
pub unsafe extern "system" fn SCardGetAttrib(
    card: usize, attr: u32, out: *mut u8, out_len: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        // SCARD_ATTR_ATR_STRING = 0x90303, SCARD_ATTR_VENDOR_NAME = 0x10100,
        // SCARD_ATTR_DEVICE_FRIENDLY_NAME = 0x7A003 (approx. class values).
        let value: Vec<u8> = match attr {
            0x0009_0303 => match virtual_reader::session_info(card) {
                Some((_, atr, _)) => atr,
                None => return SCARD_E_INVALID_HANDLE,
            },
            0x0001_0100 => b"USB Reader\0".to_vec(),
            0x0007_A003 => {
                let mut v = reader_name().into_bytes();
                v.push(0);
                v
            }
            _ => return SCARD_E_UNSUPPORTED_FEATURE,
        };
        if out_len.is_null() {
            return SCARD_E_INVALID_PARAMETER;
        }
        if *out_len == SCARD_AUTOALLOCATE {
            let mem = LocalAlloc(0x40, value.len()) as *mut u8;
            if mem.is_null() { return SCARD_E_NOT_READY; }
            std::ptr::copy_nonoverlapping(value.as_ptr(), mem, value.len());
            track_allocation(mem as *mut c_void);
            *(out as *mut *mut u8) = mem;
            *out_len = value.len() as u32;
            return SCARD_S_SUCCESS;
        }
        if out.is_null() || (*out_len as usize) < value.len() {
            *out_len = value.len() as u32;
            return if out.is_null() { SCARD_S_SUCCESS } else { SCARD_E_INSUFFICIENT_BUFFER };
        }
        std::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
        *out_len = value.len() as u32;
        return SCARD_S_SUCCESS;
    }
    let p = real_proc(b"SCardGetAttrib\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, u32, *mut u8, *mut u32) -> Long =
        std::mem::transmute(p);
    f(card, attr, out, out_len)
}

#[no_mangle]
pub unsafe extern "system" fn SCardSetAttrib(
    card: usize, attr: u32, data: *const u8, len: u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        let _ = (attr, data, len);
        return SCARD_E_UNSUPPORTED_FEATURE;
    }
    let p = real_proc(b"SCardSetAttrib\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, u32, *const u8, u32) -> Long =
        std::mem::transmute(p);
    f(card, attr, data, len)
}

#[no_mangle]
pub unsafe extern "system" fn SCardGetTransmitCount(card: usize, count: *mut u32) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        return match virtual_reader::session_info(card) {
            Some((_, _, n)) => {
                if !count.is_null() { *count = n; }
                SCARD_S_SUCCESS
            }
            None => SCARD_E_INVALID_HANDLE,
        };
    }
    let p = real_proc(b"SCardGetTransmitCount\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, *mut u32) -> Long = std::mem::transmute(p);
    f(card, count)
}

unsafe fn fill_status(
    card: usize, state_out: *mut u32, protocol_out: *mut u32,
    atr_out: *mut u8, atr_len: *mut u32,
) -> Long {
    match virtual_reader::session_info(card) {
        Some((protocol, atr, _)) => {
            if !state_out.is_null() {
                // SCARD_SPECIFIC = 6
                *state_out = 6;
            }
            if !protocol_out.is_null() {
                *protocol_out = protocol;
            }
            if !atr_len.is_null() {
                if atr_out.is_null() || (*atr_len as usize) < atr.len() {
                    *atr_len = atr.len() as u32;
                    if !atr_out.is_null() {
                        return SCARD_E_INSUFFICIENT_BUFFER;
                    }
                } else {
                    std::ptr::copy_nonoverlapping(atr.as_ptr(), atr_out, atr.len());
                    *atr_len = atr.len() as u32;
                }
            }
            SCARD_S_SUCCESS
        }
        None => SCARD_E_INVALID_HANDLE,
    }
}

#[no_mangle]
pub unsafe extern "system" fn SCardState(
    card: usize, state_out: *mut u32, protocol_out: *mut u32,
    atr_out: *mut u8, atr_len: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        return fill_status(card, state_out, protocol_out, atr_out, atr_len);
    }
    let p = real_proc(b"SCardState\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(usize, *mut u32, *mut u32, *mut u8, *mut u32) -> Long =
        std::mem::transmute(p);
    f(card, state_out, protocol_out, atr_out, atr_len)
}

#[no_mangle]
pub unsafe extern "system" fn SCardStatusW(
    card: usize, reader_out: *mut u16, reader_len: *mut u32,
    state_out: *mut u32, protocol_out: *mut u32, atr_out: *mut u8, atr_len: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        if !reader_len.is_null() {
            let name: Vec<u16> = reader_name().encode_utf16().chain([0]).collect();
            if *reader_len == SCARD_AUTOALLOCATE {
                let mem = LocalAlloc(0x40, name.len() * 2) as *mut u16;
                if mem.is_null() { return SCARD_E_NOT_READY; }
                std::ptr::copy_nonoverlapping(name.as_ptr(), mem, name.len());
                track_allocation(mem as *mut c_void);
                *(reader_out as *mut *mut u16) = mem;
                *reader_len = name.len() as u32;
            } else if reader_out.is_null() || (*reader_len as usize) < name.len() {
                *reader_len = name.len() as u32;
                if !reader_out.is_null() {
                    return SCARD_E_INSUFFICIENT_BUFFER;
                }
            } else {
                std::ptr::copy_nonoverlapping(name.as_ptr(), reader_out, name.len());
                *reader_len = name.len() as u32;
            }
        }
        return fill_status(card, state_out, protocol_out, atr_out, atr_len);
    }
    let p = real_proc(b"SCardStatusW\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(
        usize, *mut u16, *mut u32, *mut u32, *mut u32, *mut u8, *mut u32,
    ) -> Long = std::mem::transmute(p);
    f(card, reader_out, reader_len, state_out, protocol_out, atr_out, atr_len)
}

#[no_mangle]
pub unsafe extern "system" fn SCardStatusA(
    card: usize, reader_out: *mut u8, reader_len: *mut u32,
    state_out: *mut u32, protocol_out: *mut u32, atr_out: *mut u8, atr_len: *mut u32,
) -> Long {
    if virtual_reader::is_virtual_handle(card) {
        if !reader_len.is_null() {
            let mut name = reader_name().into_bytes();
            name.push(0);
            if *reader_len == SCARD_AUTOALLOCATE {
                let mem = LocalAlloc(0x40, name.len()) as *mut u8;
                if mem.is_null() { return SCARD_E_NOT_READY; }
                std::ptr::copy_nonoverlapping(name.as_ptr(), mem, name.len());
                track_allocation(mem as *mut c_void);
                *(reader_out as *mut *mut u8) = mem;
                *reader_len = name.len() as u32;
            } else if reader_out.is_null() || (*reader_len as usize) < name.len() {
                *reader_len = name.len() as u32;
                if !reader_out.is_null() {
                    return SCARD_E_INSUFFICIENT_BUFFER;
                }
            } else {
                std::ptr::copy_nonoverlapping(name.as_ptr(), reader_out, name.len());
                *reader_len = name.len() as u32;
            }
        }
        return fill_status(card, state_out, protocol_out, atr_out, atr_len);
    }
    let p = real_proc(b"SCardStatusA\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    let f: unsafe extern "system" fn(
        usize, *mut u8, *mut u32, *mut u32, *mut u32, *mut u8, *mut u32,
    ) -> Long = std::mem::transmute(p);
    f(card, reader_out, reader_len, state_out, protocol_out, atr_out, atr_len)
}

// ---------------------------------------------------------- GetStatusChange
#[repr(C)]
struct ReaderStateW {
    reader: *const u16,
    user_data: *mut c_void,
    current_state: u32,
    event_state: u32,
    atr_len: u32,
    atr: [u8; 36],
}
#[repr(C)]
struct ReaderStateA {
    reader: *const u8,
    user_data: *mut c_void,
    current_state: u32,
    event_state: u32,
    atr_len: u32,
    atr: [u8; 36],
}

fn virtual_event_state() -> u32 {
    // SCARD_STATE_PRESENT=0x20, EMPTY=0x10, UNAVAILABLE=0x08, UNPOWERED=0x400
    match virtual_reader::card_state() {
        Ok(rw5100_core::CardState::PresentPowered) => 0x20,
        Ok(rw5100_core::CardState::PresentUnpowered) => 0x20 | 0x400,
        Ok(_) => 0x10,
        Err(_) => 0x08,
    }
}

#[no_mangle]
pub unsafe extern "system" fn SCardGetStatusChangeW(
    context: usize, timeout: u32, states: *mut ReaderStateW, count: u32,
) -> Long {
    let p = real_proc(b"SCardGetStatusChangeW\0");
    if p.is_null() { return SCARD_E_NOT_READY; }
    type F = unsafe extern "system" fn(usize, u32, *mut ReaderStateW, u32) -> Long;
    let real: F = std::mem::transmute(p);
    if !virtual_reader::advertise() || states.is_null() || count == 0 {
        return real(context, timeout, states, count);
    }
    let slice = std::slice::from_raw_parts_mut(states, count as usize);
    let virtual_idx: Vec<usize> = slice
        .iter()
        .enumerate()
        .filter(|(_, s)| read_wide(s.reader).as_deref() == Some(reader_name().as_str()))
        .map(|(i, _)| i)
        .collect();
    if virtual_idx.is_empty() {
        return real(context, timeout, states, count);
    }
    // Poll: real readers with 0 timeout each round, virtual by USB status.
    let deadline = if timeout == 0xFFFF_FFFF {
        None
    } else {
        Some(std::time::Instant::now() + std::time::Duration::from_millis(timeout as u64))
    };
    loop {
        let mut changed = false;
        for &i in &virtual_idx {
            let ev = virtual_event_state();
            slice[i].event_state = ev;
            if slice[i].current_state == 0 || (slice[i].current_state & !0x02) != ev {
                slice[i].event_state |= 0x02; // SCARD_STATE_CHANGED
                changed = true;
            }
        }
        // Real entries: build a compact array without virtual entries.
        let real_idx: Vec<usize> = (0..slice.len())
            .filter(|i| !virtual_idx.contains(i))
            .collect();
        if !real_idx.is_empty() {
            let mut tmp: Vec<ReaderStateW> = real_idx
                .iter()
                .map(|&i| ReaderStateW {
                    reader: slice[i].reader,
                    user_data: slice[i].user_data,
                    current_state: slice[i].current_state,
                    event_state: 0,
                    atr_len: 0,
                    atr: [0; 36],
                })
                .collect();
            let rc = real(context, 0, tmp.as_mut_ptr(), tmp.len() as u32);
            if rc == SCARD_S_SUCCESS {
                for (j, &i) in real_idx.iter().enumerate() {
                    slice[i].event_state = tmp[j].event_state;
                    slice[i].atr_len = tmp[j].atr_len;
                    slice[i].atr = tmp[j].atr;
                    if tmp[j].event_state & 0x02 != 0 {
                        changed = true;
                    }
                }
            }
        }
        if changed {
            return SCARD_S_SUCCESS;
        }
        if let Some(d) = deadline {
            if std::time::Instant::now() >= d {
                return SCARD_E_TIMEOUT;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[no_mangle]
pub unsafe extern "system" fn SCardGetStatusChangeA(
    context: usize, timeout: u32, states: *mut ReaderStateA, count: u32,
) -> Long {
    // Convert to W, delegate, copy back. ReaderState layouts match except
    // the reader pointer type.
    if states.is_null() || count == 0 {
        let p = real_proc(b"SCardGetStatusChangeA\0");
        if p.is_null() { return SCARD_E_NOT_READY; }
        type F = unsafe extern "system" fn(usize, u32, *mut ReaderStateA, u32) -> Long;
        let real: F = std::mem::transmute(p);
        return real(context, timeout, states, count);
    }
    let slice = std::slice::from_raw_parts_mut(states, count as usize);
    let mut wide_names: Vec<Vec<u16>> = Vec::new();
    let mut wstates: Vec<ReaderStateW> = Vec::new();
    for s in slice.iter() {
        let name = read_narrow(s.reader).unwrap_or_default();
        wide_names.push(name.encode_utf16().chain([0]).collect());
    }
    for (i, s) in slice.iter().enumerate() {
        wstates.push(ReaderStateW {
            reader: wide_names[i].as_ptr(),
            user_data: s.user_data,
            current_state: s.current_state,
            event_state: 0,
            atr_len: 0,
            atr: [0; 36],
        });
    }
    let rc = SCardGetStatusChangeW(context, timeout, wstates.as_mut_ptr(), count);
    if rc == SCARD_S_SUCCESS {
        for (i, s) in slice.iter_mut().enumerate() {
            s.event_state = wstates[i].event_state;
            s.atr_len = wstates[i].atr_len;
            s.atr = wstates[i].atr;
        }
    }
    rc
}
