//! RW-5100 diagnostic tool (Windows).
//!
//! Enumerates present devices via SetupAPI and prints, for every device
//! whose hardware/compatible IDs mention VID_04DD&PID_9259 (and, with
//! `--all-usb`, every USB device): description, hardware IDs, compatible
//! IDs, service (bound driver), class, and problem code. Also lists the
//! readers the real System32 winscard.dll reports, loaded by absolute path
//! so a proxy DLL next to this exe cannot skew the result.
//!
//! This tool only reads. It does not install drivers or open the reader.
//! Real-hardware output is unverified until run on the target PC.

#[cfg(not(windows))]
fn main() {
    eprintln!("rw5100-diag is a Windows tool. Cross-build:");
    eprintln!("  cargo build --release --target x86_64-pc-windows-gnu -p rw5100-diag");
    eprintln!("protocol core: VID={:04X} PID={:04X}", rw5100_core::VID, rw5100_core::PID);
}

#[cfg(windows)]
fn main() {
    let all_usb = std::env::args().any(|a| a == "--all-usb");
    println!("RW-5100 diagnostic (read-only)");
    println!("target: USB\\VID_04DD&PID_9259{}", if all_usb { "  [--all-usb]" } else { "" });
    println!();
    let found = win::enumerate(all_usb);
    println!();
    if found == 0 {
        println!("RW-5100 not found among present devices.");
        println!("Check: cable, another USB port, Device Manager shows it at all?");
    } else {
        println!("RW-5100 entries found: {found}");
        println!("Next check: Compatible IDs containing USB\\MS_COMP_WINUSB would mean");
        println!("WinUSB binds automatically with no custom INF. Absent that, a");
        println!("WinUSB INF package (signed catalog) is required. See README.");
    }
    println!();
    win::list_real_readers();
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const DIGCF_PRESENT: u32 = 0x0000_0002;
    const DIGCF_ALLCLASSES: u32 = 0x0000_0004;

    // SPDRP_* property codes
    const SPDRP_DEVICEDESC: u32 = 0x0000_0000;
    const SPDRP_HARDWAREID: u32 = 0x0000_0001;
    const SPDRP_COMPATIBLEIDS: u32 = 0x0000_0002;
    const SPDRP_SERVICE: u32 = 0x0000_0004;
    const SPDRP_CLASS: u32 = 0x0000_0007;
    const SPDRP_MFG: u32 = 0x0000_000B;
    const SPDRP_FRIENDLYNAME: u32 = 0x0000_000C;
    const SPDRP_DRIVER: u32 = 0x0000_0009;

    #[repr(C)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }
    #[repr(C)]
    struct SpDevinfoData {
        cb_size: u32,
        class_guid: Guid,
        dev_inst: u32,
        reserved: usize,
    }

    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(
            class_guid: *const Guid,
            enumerator: *const u16,
            hwnd_parent: Handle,
            flags: u32,
        ) -> Handle;
        fn SetupDiEnumDeviceInfo(
            set: Handle,
            index: u32,
            data: *mut SpDevinfoData,
        ) -> i32;
        fn SetupDiGetDeviceRegistryPropertyW(
            set: Handle,
            data: *mut SpDevinfoData,
            property: u32,
            reg_type: *mut u32,
            buffer: *mut u8,
            buffer_size: u32,
            required_size: *mut u32,
        ) -> i32;
        fn SetupDiGetDeviceInstanceIdW(
            set: Handle,
            data: *mut SpDevinfoData,
            buffer: *mut u16,
            buffer_size: u32,
            required_size: *mut u32,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(set: Handle) -> i32;
    }
    #[link(name = "cfgmgr32")]
    extern "system" {
        fn CM_Get_DevNode_Status(
            status: *mut u32,
            problem: *mut u32,
            dev_inst: u32,
            flags: u32,
        ) -> u32;
    }
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    unsafe fn prop(set: Handle, data: &mut SpDevinfoData, code: u32) -> Vec<String> {
        let mut needed = 0u32;
        SetupDiGetDeviceRegistryPropertyW(
            set, data, code, std::ptr::null_mut(), std::ptr::null_mut(), 0, &mut needed,
        );
        if needed == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = SetupDiGetDeviceRegistryPropertyW(
            set,
            data,
            code,
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            needed,
            &mut needed,
        );
        if ok == 0 {
            return Vec::new();
        }
        let words: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        // REG_SZ or REG_MULTI_SZ: split on NUL, drop empties.
        words
            .split(|w| *w == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf16_lossy(s))
            .collect()
    }

    pub fn enumerate(all_usb: bool) -> usize {
        unsafe {
            let set = SetupDiGetClassDevsW(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_ALLCLASSES,
            );
            if set == INVALID_HANDLE_VALUE || set.is_null() {
                println!("SetupDiGetClassDevsW failed");
                return 0;
            }
            let mut found = 0usize;
            let mut index = 0u32;
            loop {
                let mut data = SpDevinfoData {
                    cb_size: std::mem::size_of::<SpDevinfoData>() as u32,
                    class_guid: Guid { d1: 0, d2: 0, d3: 0, d4: [0; 8] },
                    dev_inst: 0,
                    reserved: 0,
                };
                if SetupDiEnumDeviceInfo(set, index, &mut data) == 0 {
                    break;
                }
                index += 1;
                let hw = prop(set, &mut data, SPDRP_HARDWAREID);
                let compat = prop(set, &mut data, SPDRP_COMPATIBLEIDS);
                let joined = format!("{} {}", hw.join(" "), compat.join(" ")).to_uppercase();
                let is_target = joined.contains("VID_04DD") && joined.contains("PID_9259");
                let is_usb = joined.contains("USB\\");
                if !is_target && !(all_usb && is_usb) {
                    continue;
                }
                if is_target {
                    found += 1;
                }
                let mut idbuf = [0u16; 512];
                let mut idneed = 0u32;
                SetupDiGetDeviceInstanceIdW(set, &mut data, idbuf.as_mut_ptr(), 512, &mut idneed);
                let inst = String::from_utf16_lossy(
                    &idbuf[..idbuf.iter().position(|c| *c == 0).unwrap_or(0)],
                );
                let mut status = 0u32;
                let mut problem = 0u32;
                CM_Get_DevNode_Status(&mut status, &mut problem, data.dev_inst, 0);
                println!("---- {}", if is_target { "RW-5100" } else { "USB device" });
                println!("  instance : {inst}");
                for (label, code) in [
                    ("desc     ", SPDRP_DEVICEDESC),
                    ("friendly ", SPDRP_FRIENDLYNAME),
                    ("mfg      ", SPDRP_MFG),
                    ("class    ", SPDRP_CLASS),
                    ("service  ", SPDRP_SERVICE),
                    ("driver   ", SPDRP_DRIVER),
                ] {
                    let v = prop(set, &mut data, code);
                    if !v.is_empty() {
                        println!("  {label}: {}", v.join(", "));
                    }
                }
                println!("  hardware : {}", hw.join(" | "));
                println!("  compat   : {}", compat.join(" | "));
                println!("  status   : 0x{status:08X}  problem code: {problem}");
                if joined.contains("MS_COMP_WINUSB") {
                    println!("  WINUSB   : compatible ID present (auto-bind, no INF needed)");
                }
            }
            SetupDiDestroyDeviceInfoList(set);
            found
        }
    }

    pub fn list_real_readers() {
        unsafe {
            let mut dir = [0u16; 260];
            let n = GetSystemDirectoryW(dir.as_mut_ptr(), 260) as usize;
            if n == 0 {
                println!("GetSystemDirectoryW failed");
                return;
            }
            let mut path: Vec<u16> = dir[..n].to_vec();
            path.extend(wide("\\winscard.dll"));
            let module = LoadLibraryW(path.as_ptr());
            if module.is_null() {
                println!("could not load System32\\winscard.dll");
                return;
            }
            type Establish = unsafe extern "system" fn(u32, *const c_void, *const c_void, *mut usize) -> i32;
            type ListReaders = unsafe extern "system" fn(usize, *const u16, *mut u16, *mut u32) -> i32;
            type Release = unsafe extern "system" fn(usize) -> i32;
            let est: Establish = std::mem::transmute(GetProcAddress(module, b"SCardEstablishContext\0".as_ptr()));
            let list: ListReaders = std::mem::transmute(GetProcAddress(module, b"SCardListReadersW\0".as_ptr()));
            let rel: Release = std::mem::transmute(GetProcAddress(module, b"SCardReleaseContext\0".as_ptr()));
            let mut ctx = 0usize;
            let rc = est(2 /* SCARD_SCOPE_SYSTEM */, std::ptr::null(), std::ptr::null(), &mut ctx);
            if rc != 0 {
                println!("real winscard: SCardEstablishContext = 0x{:08X}", rc as u32);
                return;
            }
            let mut len = 0u32;
            let rc = list(ctx, std::ptr::null(), std::ptr::null_mut(), &mut len);
            if rc != 0 || len == 0 {
                println!("real winscard readers: none (rc=0x{:08X})", rc as u32);
                rel(ctx);
                return;
            }
            let mut buf = vec![0u16; len as usize];
            let rc = list(ctx, std::ptr::null(), buf.as_mut_ptr(), &mut len);
            if rc == 0 {
                println!("real winscard readers:");
                for name in buf.split(|w| *w == 0).filter(|s| !s.is_empty()) {
                    println!("  {}", String::from_utf16_lossy(name));
                }
            } else {
                println!("real winscard: SCardListReadersW = 0x{:08X}", rc as u32);
            }
            rel(ctx);
        }
    }
}
