//! RW-5100 proxy winscard.dll verification tool (Windows x64).
//!
//! Explicitly loads winscard.dll from the SAME folder as this exe by
//! absolute path (never the System32 original by name lookup), then
//! walks: EstablishContext -> ListReaders -> Connect (virtual reader)
//! -> Status/ATR -> one harmless generic APDU (SELECT MF) ->
//! Disconnect -> ReleaseContext. Every stage prints its return code
//! in hex. No CAS commands and no card-ID reads are performed.
//!
//! Exit codes: 0 = connect+status OK, 1 = DLL load problem,
//! 2 = context/list problem or virtual reader not advertised,
//! 3 = connect/status problem (e.g. no card inserted).

#[cfg(not(windows))]
fn main() {
    println!("rw5100-test is a Windows-only tool.");
}

#[cfg(windows)]
fn main() {
    std::process::exit(win::run());
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::path::PathBuf;

    type Long = i32;
    const SCARD_S_SUCCESS: Long = 0;
    const SCARD_SCOPE_SYSTEM: u32 = 2;
    const SCARD_SHARE_SHARED: u32 = 2;
    const SCARD_PROTOCOL_T0: u32 = 1;
    const SCARD_PROTOCOL_T1: u32 = 2;
    const SCARD_LEAVE_CARD: u32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ScardIoRequest {
        protocol: u32,
        pci_length: u32,
    }

    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn GetModuleFileNameW(module: *mut c_void, buffer: *mut u16, size: u32) -> u32;
        fn GetLastError() -> u32;
    }

    type EstablishContext =
        unsafe extern "system" fn(u32, *const c_void, *const c_void, *mut usize) -> Long;
    type ReleaseContext = unsafe extern "system" fn(usize) -> Long;
    type ListReadersW =
        unsafe extern "system" fn(usize, *const u16, *mut u16, *mut u32) -> Long;
    type ConnectW =
        unsafe extern "system" fn(usize, *const u16, u32, u32, *mut usize, *mut u32) -> Long;
    type StatusW = unsafe extern "system" fn(
        usize, *mut u16, *mut u32, *mut u32, *mut u32, *mut u8, *mut u32,
    ) -> Long;
    type Transmit = unsafe extern "system" fn(
        usize, *const ScardIoRequest, *const u8, u32,
        *mut ScardIoRequest, *mut u8, *mut u32,
    ) -> Long;
    type Disconnect = unsafe extern "system" fn(usize, u32) -> Long;

    fn rc_name(rc: Long) -> &'static str {
        match rc as u32 {
            0x0000_0000 => "SCARD_S_SUCCESS",
            0x8010_0001 => "SCARD_F_INTERNAL_ERROR",
            0x8010_0002 => "SCARD_E_CANCELLED",
            0x8010_0003 => "SCARD_E_INVALID_HANDLE",
            0x8010_0004 => "SCARD_E_INVALID_PARAMETER",
            0x8010_0008 => "SCARD_E_INSUFFICIENT_BUFFER",
            0x8010_0009 => "SCARD_E_UNKNOWN_READER",
            0x8010_000A => "SCARD_E_TIMEOUT",
            0x8010_000C => "SCARD_E_NO_SMARTCARD",
            0x8010_000F => "SCARD_E_PROTO_MISMATCH",
            0x8010_0010 => "SCARD_E_NOT_READY",
            0x8010_0012 => "SCARD_E_INVALID_VALUE",
            0x8010_0017 => "SCARD_E_READER_UNAVAILABLE",
            0x8010_001D => "SCARD_E_NO_SERVICE",
            0x8010_001E => "SCARD_E_SERVICE_STOPPED",
            0x8010_0022 => "SCARD_E_UNSUPPORTED_FEATURE",
            0x8010_002E => "SCARD_E_NO_READERS_AVAILABLE",
            0x8010_0069 => "SCARD_W_REMOVED_CARD",
            0x8010_006A => "SCARD_W_RESET_CARD",
            0x8010_006B => "SCARD_W_UNPOWERED_CARD",
            0x8010_006C => "SCARD_W_UNRESPONSIVE_CARD",
            0x8010_006D => "SCARD_W_UNSUPPORTED_CARD",
            _ => "(unknown code)",
        }
    }

    fn dump_log(dir: &std::path::Path) {
        let log_path = dir.join("rw5100-proxy.log");
        println!();
        println!("---- rw5100-proxy.log (USB transfer dump) ----");
        match std::fs::read_to_string(&log_path) {
            Ok(text) if !text.trim().is_empty() => print!("{text}"),
            Ok(_) => println!("(empty: LogFile not set in ini, or no USB exchange happened)"),
            Err(_) => println!("(not created: check LogFile= in winscard-proxy.ini)"),
        }
        println!("---- end of log ----");
    }

    fn stage(name: &str, rc: Long) {
        println!("[{name}] rc = 0x{:08X} {}", rc as u32, rc_name(rc));
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    unsafe fn proc<T>(module: *mut c_void, name: &[u8]) -> Option<T> {
        let p = GetProcAddress(module, name.as_ptr());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }


    /// One SELECT attempt; prints label, rc and SW. True on success.
    fn attempt_select(
        transmit: Transmit,
        card: usize,
        active: u32,
        apdu: &[u8],
        label: &str,
    ) -> bool {
        let send_pci = ScardIoRequest { protocol: active, pci_length: 8 };
        let mut recv_pci = ScardIoRequest { protocol: 0, pci_length: 8 };
        let mut recv = [0u8; 258];
        let mut recv_len: u32 = recv.len() as u32;
        println!("    [{label}] APDU -> {}", hex(apdu));
        let rc = unsafe {
            transmit(
                card,
                &send_pci,
                apdu.as_ptr(),
                apdu.len() as u32,
                &mut recv_pci,
                recv.as_mut_ptr(),
                &mut recv_len,
            )
        };
        stage(&format!("SCardTransmit {label}"), rc);
        if rc == SCARD_S_SUCCESS && recv_len >= 2 {
            let resp = &recv[..recv_len as usize];
            println!("    [{label}] APDU <- {}", hex(resp));
            println!(
                "    [{label}] SW = {:02X}{:02X}",
                resp[resp.len() - 2],
                resp[resp.len() - 1]
            );
            true
        } else {
            if rc == SCARD_S_SUCCESS {
                println!(
                    "    [{label}] APDU <- {} (short response)",
                    hex(&recv[..recv_len as usize])
                );
            }
            false
        }
    }

    /// Disconnect + reconnect with one protocol mask; updates
    /// card/active on success. Diagnostic env vars for the proxy
    /// (RW5100_DIAG_*) must be set by the caller before this call.
    fn reconnect(
        disconnect: Disconnect,
        connect: ConnectW,
        context: usize,
        reader_name: &str,
        preferred: u32,
        card: &mut usize,
        active: &mut u32,
        label: &str,
    ) -> bool {
        let rc = unsafe { disconnect(*card, SCARD_LEAVE_CARD) };
        stage(&format!("SCardDisconnect {label}"), rc);
        let mut new_card: usize = 0;
        let mut new_active: u32 = 0;
        let rc = unsafe {
            connect(
                context,
                wide(reader_name).as_ptr(),
                SCARD_SHARE_SHARED,
                preferred,
                &mut new_card,
                &mut new_active,
            )
        };
        stage(&format!("SCardConnectW {label}"), rc);
        if rc == SCARD_S_SUCCESS {
            *card = new_card;
            *active = new_active;
            println!("    [{label}] active protocol = {new_active} (1=T=0, 2=T=1)");
            true
        } else {
            false
        }
    }

    pub fn run() -> i32 {
        let forward_mode = std::env::args().nth(1).as_deref() == Some("forward");
        if forward_mode {
            println!("RW-5100 proxy winscard FORWARDING check");
            println!("Expectation: ini EnableVirtualReader=0, so the virtual");
            println!("RW-5100 must NOT appear; other readers are listed by");
            println!("the real System32 winscard.dll through the proxy.");
            println!();
        } else {
            println!("RW-5100 proxy winscard verification");
            println!("(Connect/ATR/APDU round-trip verified on real hardware 2026-12-28)");
        }
        println!();
        println!("LED check first (official manual):");
        println!("  green slow blink (1 per 2s) = ready, waiting for a card");
        println!("  green solid                 = card recognized, readable");
        println!("  red solid                   = driver not working");
        println!("  red blinking                = inserted card NOT recognized");
        println!("If red blinking: remove the card, confirm green slow blink,");
        println!("then reinsert fully, metal contacts UP, contacts first.");
        println!("Dirty contacts also cause red blinking; wipe them gently.");
        println!();

        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                println!("current_exe failed: {e}");
                return 1;
            }
        };
        let dir: PathBuf = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let dll_path = dir.join("winscard.dll");
        println!("exe folder : {}", dir.display());
        println!("DLL to load: {}", dll_path.display());
        if !dll_path.exists() {
            println!("winscard.dll not found next to the exe. Extract the zip as-is.");
            return 1;
        }
        let ini_path = dir.join("winscard-proxy.ini");
        match std::fs::read_to_string(&ini_path) {
            Ok(text) => {
                for line in text.lines() {
                    let t = line.trim();
                    if t.to_ascii_lowercase().starts_with("enablevirtualreader")
                        || t.to_ascii_lowercase().starts_with("readername")
                        || t.to_ascii_lowercase().starts_with("logfile")
                        || t.to_ascii_lowercase().starts_with("diagnosticcandidates")
                    {
                        println!("ini        : {t}");
                    }
                }
            }
            Err(_) => println!("ini        : winscard-proxy.ini NOT FOUND (virtual reader stays off)"),
        }

        // Start from a clean proxy log so this run's USB dump is alone.
        let log_path = dir.join("rw5100-proxy.log");
        let _ = std::fs::remove_file(&log_path);
        let module = unsafe { LoadLibraryW(wide(&dll_path.to_string_lossy()).as_ptr()) };
        if module.is_null() {
            let err = unsafe { GetLastError() };
            println!("LoadLibrary failed, GetLastError = {err} (0x{err:08X})");
            println!("Check bitness: this exe and winscard.dll are x64.");
            return 1;
        }
        let mut buf = [0u16; 1024];
        let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), 1024) } as usize;
        let loaded = String::from_utf16_lossy(&buf[..n]);
        println!("DLL loaded : {loaded}");
        if !loaded.eq_ignore_ascii_case(&dll_path.to_string_lossy()) {
            println!("WARNING: loaded DLL path differs from the exe-folder DLL.");
        }
        println!();

        macro_rules! sym {
            ($name:literal, $t:ty) => {
                match unsafe { proc::<$t>(module, concat!($name, "\0").as_bytes()) } {
                    Some(f) => f,
                    None => {
                        println!("export {} not found in the DLL", $name);
                        return 1;
                    }
                }
            };
        }
        let establish: EstablishContext = sym!("SCardEstablishContext", EstablishContext);
        let release: ReleaseContext = sym!("SCardReleaseContext", ReleaseContext);
        let list_readers: ListReadersW = sym!("SCardListReadersW", ListReadersW);
        let connect: ConnectW = sym!("SCardConnectW", ConnectW);
        let status: StatusW = sym!("SCardStatusW", StatusW);
        let transmit: Transmit = sym!("SCardTransmit", Transmit);
        let disconnect: Disconnect = sym!("SCardDisconnect", Disconnect);

        // ---- EstablishContext
        let mut context: usize = 0;
        let rc = unsafe {
            establish(SCARD_SCOPE_SYSTEM, std::ptr::null(), std::ptr::null(), &mut context)
        };
        stage("1 SCardEstablishContext", rc);
        if rc != SCARD_S_SUCCESS {
            if forward_mode {
                println!("Forwarding check: context failed. With EnableVirtualReader=0");
                println!("this result comes from the real winscard.dll (for example");
                println!("0x8010001D = Smart Card service stopped). Send this output.");
                return 2;
            }
            println!("Context failed. If 0x8010001D, the Smart Card service is stopped");
            println!("and the virtual reader was not advertised (ini=1 and WinUSB");
            println!("binding are both required).");
            return 2;
        }
        println!("    context = 0x{context:016X}");

        // ---- ListReaders
        let mut readers_buf = vec![0u16; 4096];
        let mut readers_len: u32 = readers_buf.len() as u32;
        let rc = unsafe {
            list_readers(context, std::ptr::null(), readers_buf.as_mut_ptr(), &mut readers_len)
        };
        stage("2 SCardListReadersW", rc);
        if rc != SCARD_S_SUCCESS {
            if forward_mode && rc as u32 == 0x8010_002E {
                println!("    No other readers reported (SCARD_E_NO_READERS_AVAILABLE).");
                println!("    That is a valid forwarding result when no other reader");
                println!("    is attached; the virtual RW-5100 is correctly absent.");
                let rc2 = unsafe { release(context) };
                stage("3 SCardReleaseContext", rc2);
                println!("Forwarding check done. Send this whole output back.");
                return 0;
            }
            let _ = unsafe { release(context) };
            return 2;
        }
        let mut names: Vec<String> = Vec::new();
        for part in readers_buf[..readers_len as usize].split(|w| *w == 0) {
            if !part.is_empty() {
                names.push(String::from_utf16_lossy(part));
            }
        }
        println!("    readers found: {}", names.len());
        let mut virtual_name: Option<String> = None;
        for name in &names {
            let is_virtual = name.contains("RW-5100");
            println!("    - {name}{}", if is_virtual { "   <-- virtual RW-5100" } else { "" });
            if is_virtual {
                virtual_name = Some(name.clone());
            }
        }
        if forward_mode {
            if virtual_name.is_some() {
                println!("WARNING: virtual RW-5100 appeared. Check that ini has");
                println!("EnableVirtualReader=0 and restart this tool.");
            } else {
                println!("OK: virtual RW-5100 absent; readers above (if any) came");
                println!("through forwarding from the real winscard.dll.");
            }
            let rc = unsafe { release(context) };
            stage("3 SCardReleaseContext", rc);
            println!("Forwarding check done. Send this whole output back.");
            return if virtual_name.is_some() { 2 } else { 0 };
        }
        let virtual_name = match virtual_name {
            Some(n) => n,
            None => {
                println!("Virtual RW-5100 reader NOT advertised. Check:");
                println!("  - winscard-proxy.ini has EnableVirtualReader=1");
                println!("  - RW-5100 is plugged in and bound to WinUSB (Zadig)");
                println!("  - winscard.dll is the proxy from this package (x64)");
                let rc = unsafe { release(context) };
                stage("6 SCardReleaseContext", rc);
                return 2;
            }
        };

        // ---- Connect
        let mut card: usize = 0;
        let mut active: u32 = 0;
        let rc = unsafe {
            connect(
                context,
                wide(&virtual_name).as_ptr(),
                SCARD_SHARE_SHARED,
                SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                &mut card,
                &mut active,
            )
        };
        stage("3 SCardConnectW", rc);
        if rc != SCARD_S_SUCCESS {
            match rc as u32 {
                0x8010_000C => {
                    println!("    Reader reports no usable card (SCARD_E_NO_SMARTCARD).");
                    println!("    If a card IS inserted and the LED blinks RED, the card");
                    println!("    is not recognized: remove it, confirm green slow blink,");
                    println!("    reinsert fully with metal contacts UP, contacts first.");
                    println!("    If the LED is green solid, send the log below as-is.");
                }
                0x8010_006C => {
                    println!("    Card inserted but UNRESPONSIVE (SCARD_W_UNRESPONSIVE_CARD):");
                    println!("    STATUS saw the card, but reset/ATR failed (diagnostic sweep: see log).");
                    println!("    Note the LED before/after running and tell us:");
                    println!("    - Green solid at idle, red only after running = our reset");
                    println!("      sequence is knocking the reader into the error state.");
                    println!("    - Red blinking already at insert = card not recognized");
                    println!("      (orientation/contacts/card type).");
                    println!("    Another ISO7816 contact card (e.g. My Number card, ATR");
                    println!("    only, no personal data) separates card-type issues from");
                    println!("    reader/sequence issues. Also tell us the card type");
                    println!("    (B-CAS / C-CAS / My Number / other).");
                }
                0x8010_0017 => println!("    Reader unavailable: WinUSB open/transfer failed. Check the Zadig binding; see log below."),
                0x8010_0010 => println!("    Not ready: device reply could not be parsed. Raw reply is in the log below."),
                _ => {}
            }
            dump_log(&dir);
            let rc2 = unsafe { release(context) };
            stage("6 SCardReleaseContext", rc2);
            return 3;
        }
        println!("    card handle = 0x{card:016X}, active protocol = {active} (1=T=0, 2=T=1)");

        // ---- Status / ATR
        let mut reader_buf = vec![0u16; 256];
        let mut reader_len: u32 = reader_buf.len() as u32;
        let mut state: u32 = 0;
        let mut protocol: u32 = 0;
        let mut atr = [0u8; 64];
        let mut atr_len: u32 = atr.len() as u32;
        let rc = unsafe {
            status(
                card,
                reader_buf.as_mut_ptr(),
                &mut reader_len,
                &mut state,
                &mut protocol,
                atr.as_mut_ptr(),
                &mut atr_len,
            )
        };
        stage("4 SCardStatusW", rc);
        if rc == SCARD_S_SUCCESS {
            let rname = String::from_utf16_lossy(
                &reader_buf[..(reader_len as usize).min(reader_buf.len())],
            );
            println!("    reader = {}", rname.trim_end_matches('\0'));
            println!("    state = {state}, protocol = {protocol}");
            println!("    ATR ({atr_len} bytes) = {}", hex(&atr[..atr_len as usize]));
        }

        // ---- One harmless generic APDU: SELECT MF (00 A4 00 00 02 3F 00).
        // No Le, so only a status word comes back (9000, or 61xx/6Axx
        // style answers are equally fine). GET RESPONSE alone was used
        // before and depends on pending-response card state, so it is
        // not a deterministic probe. No CAS command, no card-ID or
        // personal-data read; any SW proves the transmit path. On
        // SW=61xx we deliberately do NOT issue GET RESPONSE.
        let select_mf: [u8; 7] = [0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00];
        let mut ok = attempt_select(transmit, card, active, &select_mf, "A normal SELECT MF");

        // ---- APDU diagnostic sweep (only when A failed): one run
        // separates timing / IFSC / post-select procedure / T=0 /
        // APDU-variant causes. Each candidate reconnects first
        // (recovery + reset + ATR + protocol select in the proxy),
        // except B which retries on the same connection after 1 s.
        // Proxy-side variations are selected with RW5100_DIAG_*
        // environment variables, cleared after each candidate.
        // A failing candidate can take ~15 s (device NAK timeouts),
        // so the whole sweep can take a couple of minutes.
        if !ok {
            println!();
            println!("SELECT failed; running APDU diagnostic sweep B-G.");
            println!("This can take a couple of minutes. LED state is useful.");
            // B: timing - same connection, 1 s later.
            std::thread::sleep(std::time::Duration::from_millis(1000));
            ok = attempt_select(transmit, card, active, &select_mf, "B retry after 1s");
            // C: timing - fresh Connect (T=1 only), 1 s settle.
            if !ok && reconnect(disconnect, connect, context, &virtual_name,
                                 SCARD_PROTOCOL_T1, &mut card, &mut active, "C") {
                std::thread::sleep(std::time::Duration::from_millis(1000));
                ok = attempt_select(transmit, card, active, &select_mf,
                                    "C reconnect T=1 + 1s settle");
            }
            // D: IFSC capped at 32 instead of the ATR value.
            if !ok {
                std::env::set_var("RW5100_DIAG_IFSC", "32");
                let connected = reconnect(disconnect, connect, context, &virtual_name,
                                          SCARD_PROTOCOL_T1, &mut card, &mut active, "D");
                std::env::remove_var("RW5100_DIAG_IFSC");
                if connected {
                    ok = attempt_select(transmit, card, active, &select_mf,
                                        "D IFSC=32");
                }
            }
            // E: extra STATUS + GET_ATR after protocol selection.
            if !ok {
                std::env::set_var("RW5100_DIAG_POST_SELECT", "1");
                let connected = reconnect(disconnect, connect, context, &virtual_name,
                                          SCARD_PROTOCOL_T1, &mut card, &mut active, "E");
                std::env::remove_var("RW5100_DIAG_POST_SELECT");
                if connected {
                    ok = attempt_select(transmit, card, active, &select_mf,
                                        "E post-select STATUS+GET_ATR");
                }
            }
            // F: T=0 forced (ATR announces T=1 only; diagnostic).
            if !ok {
                std::env::set_var("RW5100_DIAG_FORCE_T0", "1");
                let connected = reconnect(disconnect, connect, context, &virtual_name,
                                          SCARD_PROTOCOL_T0, &mut card, &mut active, "F");
                std::env::remove_var("RW5100_DIAG_FORCE_T0");
                if connected {
                    ok = attempt_select(transmit, card, active, &select_mf,
                                        "F forced T=0");
                }
            }
            // G: APDU variant SELECT MF with P2=0x0C (no response data).
            if !ok && reconnect(disconnect, connect, context, &virtual_name,
                                 SCARD_PROTOCOL_T1, &mut card, &mut active, "G") {
                let select_mf_0c: [u8; 7] = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00];
                ok = attempt_select(transmit, card, active, &select_mf_0c,
                                    "G SELECT MF P2=0C");
            }
            println!();
            if ok {
                println!("APDU diagnostic sweep: a candidate SUCCEEDED (see label above).");
            } else {
                println!("APDU diagnostic sweep: all candidates failed; log below is the evidence.");
            }
        }

        // ---- Disconnect / Release
        let rc = unsafe { disconnect(card, SCARD_LEAVE_CARD) };
        stage("6 SCardDisconnect", rc);
        let rc = unsafe { release(context) };
        stage("7 SCardReleaseContext", rc);

        dump_log(&dir);
        println!();
        println!("Done. Send this whole output back for review.");
        0
    }
}
