//! Virtual RW-5100 reader state (foundation, real hardware UNVERIFIED).
//!
//! One physical reader, one card. Virtual card handles are tagged values
//! from a registry so they can never collide with real winscard handles:
//! top byte 0x52 ('R') on 64-bit; on 32-bit a high-bit tag plus counter,
//! verified against the registry before use.

use crate::transport::Transport;
use crate::{Long, SCARD_E_INVALID_HANDLE, SCARD_E_INVALID_PARAMETER,
            SCARD_E_NO_SMARTCARD, SCARD_E_NOT_READY, SCARD_E_PROTO_MISMATCH,
            SCARD_E_READER_UNAVAILABLE, SCARD_S_SUCCESS,
            SCARD_W_UNRESPONSIVE_CARD};
use rw5100_core::{check_reply, command_frame, is_device_error_frame, op, parse_atr,
                  parse_firmware, parse_t0_data, parse_t1_block, state_from_bits,
                  t0_frame, t1_frame, t1_r_block_pcb, CardState, DiagCandidate,
                  FrameError, Seq, T1BlockKind, DIAG_CANDIDATES};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

pub struct CardSession {
    pub protocol: u32, // 1 = T0, 2 = T1
    pub atr: Vec<u8>,
    pub ifsc: u8,
    pub transmit_count: u32,
    t1_send_seq: u8,
    t1_recv_seq: u8,
}

struct State {
    transport: Option<Transport>,
    seq: Seq,
    sessions: HashMap<usize, CardSession>,
    next_handle: usize,
    initialized: bool,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(|| State {
        transport: None,
        seq: Seq::default(),
        sessions: HashMap::new(),
        next_handle: 1,
        initialized: false,
    });
    f(state)
}

pub fn advertise() -> bool {
    crate::virtual_enabled() && crate::transport::device_present()
}

fn ensure_transport(state: &mut State) -> Result<(), Long> {
    if state.transport.is_none() {
        let t = Transport::open().map_err(|e| {
            crate::log_line(&format!("Transport::open FAILED: {e}"));
            SCARD_E_READER_UNAVAILABLE
        })?;
        crate::log_line(&format!(
            "Transport open: bulk IN ep=0x{:02X} (max packet {}), bulk OUT ep=0x{:02X} (max packet {}), pipe timeout {} ms",
            t.bulk_in, t.max_packet_in, t.bulk_out, t.max_packet_out, t.timeout_ms
        ));
        state.transport = Some(t);
        state.initialized = false;
    }
    if !state.initialized {
        // INIT (firmware version), then STATUS with recovery handling.
        // Failures are logged with the raw reply; initialization is only
        // marked done when STATUS actually parsed, so a later call
        // retries instead of proceeding on a half-initialized reader.
        match exchange(state, op::INIT, &[]) {
            Ok(reply) => match parse_firmware(&reply) {
                Ok(v) => crate::log_line(&format!("INIT ok, firmware {v}")),
                Err(e) => crate::log_line(&format!("INIT reply parse failed: {e}")),
            },
            Err(rc) => crate::log_line(&format!("INIT exchange failed rc=0x{:08X}", rc as u32)),
        }
        match status_at(state) {
            Ok((card, bits)) => {
                crate::log_line(&format!("init STATUS bits=0x{bits:02X} state={card:?}"));
                if card == CardState::PresentPowered {
                    // Do not GET_ATR during init: on real hardware
                    // (2026-12-28) a powered-state GET_ATR returned an
                    // empty/stale payload and polluted the sequence.
                    // Connect runs recovery + STATUS + reset + GET_ATR,
                    // which is the sequence that succeeded (candidate A).
                    crate::log_line("init GET_ATR skipped (Connect resets first)");
                }
                state.initialized = true;
            }
            Err(rc) => {
                crate::log_line(&format!(
                    "init STATUS failed rc=0x{:08X}; will retry on next call", rc as u32
                ));
                return Err(rc);
            }
        }
    }
    Ok(())
}

/// STATUS with the recovery sequence: when bit 0x20 is clear the reader
/// reports itself uninitialized; wait 10 ms, POWER_OFF, wait 15 ms,
/// RECOVER, then treat bit 0x20 as set. Returns (state, raw bits).
fn status_at(state: &mut State) -> Result<(CardState, u8), Long> {
    let reply = exchange(state, op::STATUS, &[])?;
    let f = check_reply(&reply).map_err(|e| {
        crate::log_line(&format!("STATUS reply parse failed: {e} (raw reply above)"));
        SCARD_E_NOT_READY
    })?;
    if f.len() < 6 {
        crate::log_line("STATUS reply too short");
        return Err(SCARD_E_NOT_READY);
    }
    let mut bits = f[5];
    if bits & 0x20 == 0 {
        crate::log_line(&format!(
            "STATUS bits=0x{bits:02X}: uninitialized, running recovery (POWER_OFF, RECOVER)"
        ));
        std::thread::sleep(Duration::from_millis(10));
        exchange(state, op::POWER_OFF, &[])?;
        std::thread::sleep(Duration::from_millis(15));
        exchange(state, op::RECOVER, &[])?;
        bits |= 0x20;
    }
    Ok((state_from_bits(bits), bits))
}

fn exchange(state: &mut State, opcode: u8, args: &[u8]) -> Result<Vec<u8>, Long> {
    // Sequence-byte policy of the official driver (static analysis
    // 2026-12-28): every command toggles seq XOR 0x40 BEFORE transfer,
    // except STATUS, which toggles only after a successful reply.
    let seq = state.seq.0;
    if opcode != op::STATUS {
        state.seq.0 ^= 0x40;
    }
    let (frame, zlp) = command_frame(seq, opcode, args);
    let t = state.transport.as_mut().ok_or(SCARD_E_NOT_READY)?;
    let (ep_out, ep_in, timeout) = (t.bulk_out, t.bulk_in, t.timeout_ms);
    crate::log_line(&format!(
        "TX ep=0x{ep_out:02X} op=0x{opcode:02X} seq=0x{seq:02X} len={} zlp={zlp}: {}",
        frame.len(), crate::hex_dump(&frame)
    ));
    let started = std::time::Instant::now();
    t.write(&frame).map_err(|e| {
        crate::log_line(&format!("TX op=0x{opcode:02X} FAILED after {:?}: {e}", started.elapsed()));
        SCARD_E_READER_UNAVAILABLE
    })?;
    if zlp {
        t.write_zlp().map_err(|e| {
            crate::log_line(&format!("TX ZLP FAILED: {e}"));
            SCARD_E_READER_UNAVAILABLE
        })?;
    }
    let mut buf = [0u8; 512];
    let n = t.read(&mut buf).map_err(|e| {
        crate::log_line(&format!(
            "RX ep=0x{ep_in:02X} op=0x{opcode:02X} FAILED after {:?} (pipe timeout {timeout} ms): {e}",
            started.elapsed()
        ));
        SCARD_E_READER_UNAVAILABLE
    })?;
    let reply = buf[..n].to_vec();
    let parse = check_reply(&reply);
    if opcode == op::STATUS && parse.is_ok() {
        state.seq.0 ^= 0x40;
    }
    crate::log_line(&format!(
        "RX ep=0x{ep_in:02X} op=0x{opcode:02X} len={n} after {:?}: {} | parse: {}",
        started.elapsed(),
        crate::hex_dump(&reply),
        match &parse {
            Ok(_) => "ok".to_string(),
            Err(e) => format!("FAILED {e}"),
        }
    ));
    Ok(reply)
}

/// exchange() + reply validation. A device error frame (e.g. RESET
/// answered 21 .. D1 F1 AD 00 on real hardware 2026-12-28) is an ERROR
/// here: the previous code ignored it and went on to GET_ATR, which
/// returned an all-zero payload and a misleading parse failure.
fn exchange_checked(state: &mut State, opcode: u8, args: &[u8]) -> Result<Vec<u8>, Long> {
    let reply = exchange(state, opcode, args)?;
    check_reply(&reply).map_err(|e| {
        crate::log_line(&format!("op=0x{opcode:02X} reply rejected: {e}"));
        match e {
            FrameError::DeviceError { .. } => SCARD_W_UNRESPONSIVE_CARD,
            _ => SCARD_E_NOT_READY,
        }
    })?;
    Ok(reply)
}

/// POWER_OFF -> wait -> RECOVER, the reader recovery sequence also used
/// when STATUS reports uninitialized. Best-effort: failures are logged.
fn power_cycle_recovery(state: &mut State) {
    crate::log_line("recovery: POWER_OFF, wait, RECOVER");
    std::thread::sleep(Duration::from_millis(10));
    let _ = exchange_checked(state, op::POWER_OFF, &[]);
    std::thread::sleep(Duration::from_millis(15));
    let _ = exchange_checked(state, op::RECOVER, &[]);
}

/// One reset attempt: RESET (one arg) -> GET_ATR -> parse ATR.
/// Returns the ATR, or SCARD_W_UNRESPONSIVE_CARD when the device NAKs
/// the reset or GET_ATR carries no ATR (card inserted but not
/// recognized: contacts/orientation/card type, red LED blinking).
/// With `retry_atr` (diagnostic sweep only), a successful reset whose
/// GET_ATR has no ATR is followed by a 500 ms wait, a STATUS, and one
/// more GET_ATR, all logged: that separates "reset worked, ATR not
/// ready yet" from "reset itself failed".
fn reset_and_atr(state: &mut State, reset_arg: u8, retry_atr: bool) -> Result<Vec<u8>, Long> {
    exchange_checked(state, op::RESET, &[reset_arg])?;
    let atr_reply = exchange_checked(state, op::GET_ATR, &[0x0A, 0x00])?;
    match parse_atr(&atr_reply) {
        Ok(atr) => Ok(atr),
        Err(e) => {
            crate::log_line(&format!("GET_ATR parse failed: {e} (raw reply above)"));
            if !retry_atr {
                return Err(match e {
                    FrameError::NoAtr => SCARD_W_UNRESPONSIVE_CARD,
                    _ => SCARD_E_NOT_READY,
                });
            }
            crate::log_line("reset ok but no ATR: wait 500ms, STATUS, GET_ATR again");
            std::thread::sleep(Duration::from_millis(500));
            if let Ok((card, bits)) = status_at(state) {
                crate::log_line(&format!("post-reset STATUS bits=0x{bits:02X} state={card:?}"));
            }
            let atr_reply = exchange_checked(state, op::GET_ATR, &[0x0A, 0x00])?;
            parse_atr(&atr_reply).map_err(|e| {
                crate::log_line(&format!("GET_ATR retry parse failed: {e}"));
                match e {
                    FrameError::NoAtr => SCARD_W_UNRESPONSIVE_CARD,
                    _ => SCARD_E_NOT_READY,
                }
            })
        }
    }
}

/// Run one diagnostic candidate. The caller restores the reader
/// (POWER_OFF + RECOVER) before each candidate; this function applies
/// the candidate's single variation, then STATUS -> wait -> D1 ->
/// GET_ATR. Everything is logged with the candidate id.
fn run_candidate(state: &mut State, cand: &DiagCandidate) -> Result<Vec<u8>, Long> {
    crate::log_line(&format!(
        "=== diagnostic candidate {}: {} ===", cand.id, cand.description
    ));
    if cand.settle_ms > 0 {
        std::thread::sleep(Duration::from_millis(cand.settle_ms));
    }
    if cand.presence_first {
        match exchange(state, op::PRESENCE, &[]) {
            Ok(r) => crate::log_line(&format!(
                "candidate {} PRESENCE reply byte6={}",
                cand.id,
                r.get(6).map(|b| format!("0x{b:02X}")).unwrap_or_else(|| "none".into())
            )),
            Err(rc) => crate::log_line(&format!(
                "candidate {} PRESENCE failed rc=0x{:08X}", cand.id, rc as u32
            )),
        }
    }
    if cand.reinit {
        let _ = exchange_checked(state, op::INIT, &[]);
    }
    if cand.extra_recover {
        let _ = exchange_checked(state, op::RECOVER, &[]);
    }
    for i in 0..cand.status_polls {
        std::thread::sleep(Duration::from_millis(250));
        match status_at(state) {
            Ok((card, bits)) => crate::log_line(&format!(
                "candidate {} poll {}/{} STATUS bits=0x{bits:02X} state={card:?}",
                cand.id, i + 1, cand.status_polls
            )),
            Err(rc) => crate::log_line(&format!(
                "candidate {} poll {} STATUS failed rc=0x{:08X}", cand.id, i + 1, rc as u32
            )),
        }
    }
    let (card, bits) = status_at(state)?;
    crate::log_line(&format!(
        "candidate {} STATUS bits=0x{bits:02X} state={card:?}", cand.id
    ));
    if card == CardState::Absent {
        crate::log_line(&format!("candidate {}: card absent, skipping reset", cand.id));
        return Err(SCARD_E_NO_SMARTCARD);
    }
    if cand.double_status {
        let (card2, bits2) = status_at(state)?;
        crate::log_line(&format!(
            "candidate {} STATUS#2 bits=0x{bits2:02X} state={card2:?}", cand.id
        ));
    }
    if cand.get_atr_first {
        match exchange_checked(state, op::GET_ATR, &[0x0A, 0x00]) {
            Ok(r) => crate::log_line(&format!(
                "candidate {} pre-reset GET_ATR parse: {:?}",
                cand.id,
                parse_atr(&r).map(|a| crate::hex_dump(&a))
            )),
            Err(rc) => crate::log_line(&format!(
                "candidate {} pre-reset GET_ATR failed rc=0x{:08X}", cand.id, rc as u32
            )),
        }
    }
    // Official wait: bits exactly 0x28 -> 500 ms before D1 (inside the
    // official reset function, every time). Candidate B overrides with
    // a longer unconditional wait.
    let wait = if cand.wait_before_reset_ms > 0 {
        cand.wait_before_reset_ms
    } else if bits == 0x28 {
        500
    } else {
        0
    };
    if wait > 0 {
        std::thread::sleep(Duration::from_millis(wait));
    }
    let result = reset_and_atr(state, cand.reset_arg, true);
    match &result {
        Ok(atr) => crate::log_line(&format!(
            "=== candidate {} SUCCEEDED, ATR {} bytes: {} ===",
            cand.id, atr.len(), crate::hex_dump(atr)
        )),
        Err(rc) => crate::log_line(&format!(
            "=== candidate {} failed rc=0x{:08X} ===", cand.id, *rc as u32
        )),
    }
    result
}

pub fn card_state() -> Result<CardState, Long> {
    with_state(|state| {
        ensure_transport(state)?;
        Ok(status_at(state)?.0)
    })
}

fn make_handle(counter: usize) -> usize {
    if cfg!(target_pointer_width = "64") {
        0x5200_0000_0000_0000usize | counter
    } else {
        0x5200_0000usize | counter
    }
}

pub fn is_virtual_handle(handle: usize) -> bool {
    with_state(|state| state.sessions.contains_key(&handle))
}

/// Normal-mode Connect ATR sequence: the exact order that succeeded on
/// real hardware 2026-12-28 (diagnostic candidate A): recovery
/// (POWER_OFF, wait, RECOVER) -> STATUS -> 500 ms wait when bits == 0x28
/// -> D1 arg 0 (cold reset) -> GET_ATR. Starting from the powered
/// green-solid state without the recovery first was answered with a
/// device NAK (0xAD) and an empty ATR payload, so the recovery is part
/// of the normal sequence, not just a failure fallback. One full retry
/// of the same sequence is made on failure.
fn official_connect_atr(state: &mut State) -> Result<Vec<u8>, Long> {
    let mut last_rc = SCARD_W_UNRESPONSIVE_CARD;
    for attempt in 1..=2 {
        power_cycle_recovery(state);
        let (card, bits) = status_at(state)?;
        crate::log_line(&format!(
            "connect attempt {attempt} post-recovery STATUS bits=0x{bits:02X} state={card:?}"
        ));
        match card {
            CardState::PresentPowered | CardState::PresentUnpowered => {}
            _ => return Err(SCARD_E_NO_SMARTCARD),
        }
        if bits == 0x28 {
            std::thread::sleep(Duration::from_millis(500));
        }
        match reset_and_atr(state, 0, false) {
            Ok(atr) => return Ok(atr),
            Err(rc) => {
                crate::log_line(&format!(
                    "connect attempt {attempt} cold reset failed rc=0x{:08X}",
                    rc as u32
                ));
                last_rc = rc;
            }
        }
    }
    crate::log_line("connect reset failed after retry: card unresponsive");
    Err(last_rc)
}

/// SCardConnect for the virtual reader. `preferred` is the PC/SC protocol
/// mask (1=T0, 2=T1). Returns (handle, active_protocol).
pub fn connect(preferred: u32) -> Result<(usize, u32), Long> {
    with_state(|state| {
        ensure_transport(state)?;
        let (card, bits) = status_at(state)?;
        crate::log_line(&format!("connect STATUS bits=0x{bits:02X} state={card:?}"));
        match card {
            CardState::PresentPowered | CardState::PresentUnpowered => {}
            // Absent here includes "card inserted but not recognized"
            // (red LED blinking): the reader itself reports no usable card.
            _ => return Err(SCARD_E_NO_SMARTCARD),
        }
        let want_t1 = preferred & 2 != 0;
        let want_t0 = preferred & 1 != 0;
        if !want_t1 && !want_t0 {
            return Err(SCARD_E_PROTO_MISMATCH);
        }
        // Connect sequence: recovery -> STATUS -> 500 ms when
        // bits == 0x28 -> D1 arg 0 -> GET_ATR -> D1 protocol select.
        // This is diagnostic candidate A, verified on real hardware
        // 2026-12-28 (Connect/Status success, T=1, IFSC 124), and is
        // now the normal mode (DiagnosticCandidates defaults to 0).
        // The A-K sweep remains available in the ini for bring-up only.
        let atr = if crate::ini_bool("DiagnosticCandidates") {
            crate::log_line(&format!(
                "diagnostic candidate sweep: {} candidates, restore before each",
                DIAG_CANDIDATES.len()
            ));
            let mut found: Option<Vec<u8>> = None;
            let mut last_rc = SCARD_W_UNRESPONSIVE_CARD;
            for cand in DIAG_CANDIDATES {
                power_cycle_recovery(state);
                match run_candidate(state, cand) {
                    Ok(atr) => {
                        crate::log_line(&format!(
                            "diagnostic sweep: candidate {} won", cand.id
                        ));
                        found = Some(atr);
                        break;
                    }
                    Err(rc) => last_rc = rc,
                }
            }
            match found {
                Some(atr) => atr,
                None => {
                    crate::log_line(
                        "diagnostic sweep: all candidates failed; final restore",
                    );
                    power_cycle_recovery(state);
                    if let Ok((card2, bits2)) = status_at(state) {
                        crate::log_line(&format!(
                            "final restore STATUS bits=0x{bits2:02X} state={card2:?}"
                        ));
                    }
                    return Err(last_rc);
                }
            }
        } else {
            official_connect_atr(state)?
        };
        crate::log_line(&format!("ATR ({} bytes): {}", atr.len(), crate::hex_dump(&atr)));
        let (atr_t0, atr_t1, ifsc) = rw5100_core::atr_protocols(&atr);
        // Both accepted: select the ATR's first announced protocol
        // (public implementation behaviour), not a T=1 preference.
        let first = rw5100_core::atr_first_protocol(&atr);
        // Diagnostic only (rw5100-test APDU sweep): force T=0 even
        // when the ATR announces T=1 only, to separate a T=1 framing
        // problem from a card/reader problem. Never set in normal use.
        let force_t0 = want_t0 && !want_t1
            && (crate::ini_bool("DiagnosticForceT0")
                || std::env::var("RW5100_DIAG_FORCE_T0").map(|v| v == "1").unwrap_or(false));
        if force_t0 {
            crate::log_line("diagnostic: forcing T=0 despite ATR (DiagnosticForceT0)");
        }
        let protocol = if force_t0 {
            1
        } else if want_t0 && want_t1 && first == 0 && atr_t0 {
            1
        } else if want_t0 && want_t1 && first == 1 && atr_t1 {
            2
        } else if want_t1 && atr_t1 && !want_t0 {
            2
        } else if want_t0 && atr_t0 && !want_t1 {
            1
        } else if want_t1 && atr_t1 {
            2
        } else if want_t0 && atr_t0 {
            1
        } else {
            crate::log_line(&format!(
                "protocol mismatch: preferred=0x{preferred:X} atr_t0={atr_t0} atr_t1={atr_t1}"
            ));
            return Err(SCARD_E_PROTO_MISMATCH);
        };
        exchange_checked(state, op::RESET, &[(protocol - 1) as u8])?;
        // Diagnostic only (rw5100-test APDU sweep): extra STATUS +
        // GET_ATR after protocol selection, and/or an IFSC override,
        // selected by environment variables the test tool sets for
        // one Connect at a time. Normal use sets neither.
        if std::env::var("RW5100_DIAG_POST_SELECT").map(|v| v == "1").unwrap_or(false) {
            crate::log_line("diagnostic: STATUS + GET_ATR after protocol select");
            if let Ok((card2, bits2)) = status_at(state) {
                crate::log_line(&format!(
                    "post-select STATUS bits=0x{bits2:02X} state={card2:?}"
                ));
            }
            match exchange_checked(state, op::GET_ATR, &[0x0A, 0x00]) {
                Ok(r) => crate::log_line(&format!(
                    "post-select GET_ATR parse: {:?}",
                    parse_atr(&r).map(|a| crate::hex_dump(&a))
                )),
                Err(rc) => crate::log_line(&format!(
                    "post-select GET_ATR failed rc=0x{:08X}", rc as u32
                )),
            }
        }
        let ifsc = match std::env::var("RW5100_DIAG_IFSC")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|v| (16..=254).contains(v))
        {
            Some(v) => {
                crate::log_line(&format!("diagnostic: IFSC override {ifsc} -> {v}"));
                v
            }
            None => ifsc,
        };
        let handle = make_handle(state.next_handle);
        state.next_handle += 1;
        state.sessions.insert(
            handle,
            CardSession {
                protocol,
                atr,
                ifsc,
                transmit_count: 0,
                t1_send_seq: 0,
                t1_recv_seq: 0,
            },
        );
        crate::log_line(&format!("connect ok protocol={protocol} ifsc={ifsc}"));
        Ok((handle, protocol))
    })
}

pub fn disconnect(handle: usize, disposition: u32) -> Long {
    with_state(|state| {
        if state.sessions.remove(&handle).is_none() {
            return SCARD_E_INVALID_HANDLE;
        }
        match disposition {
            1 => {
                let _ = exchange(state, op::RESET, &[3]); // warm reset, one arg
            }
            2 | 3 => {
                std::thread::sleep(Duration::from_millis(10));
                let _ = exchange(state, op::POWER_OFF, &[]);
                std::thread::sleep(Duration::from_millis(15));
                let _ = exchange(state, op::RECOVER, &[]);
            }
            _ => {}
        }
        SCARD_S_SUCCESS
    })
}

pub fn reconnect(handle: usize, preferred: u32) -> Result<u32, Long> {
    // Simplest correct-enough form: drop the session, reconnect, and move
    // the new session under the old handle value.
    let _ = disconnect(handle, 1);
    let (new_handle, protocol) = connect(preferred)?;
    with_state(|state| {
        if let Some(session) = state.sessions.remove(&new_handle) {
            state.sessions.insert(handle, session);
        }
    });
    Ok(protocol)
}

pub fn session_info(handle: usize) -> Option<(u32, Vec<u8>, u32)> {
    with_state(|state| {
        state
            .sessions
            .get(&handle)
            .map(|s| (s.protocol, s.atr.clone(), s.transmit_count))
    })
}

/// SCardTransmit for the virtual reader. Returns the response APDU
/// (data + SW1 SW2). APDU payloads are never logged.
pub fn transmit(handle: usize, apdu: &[u8]) -> Result<Vec<u8>, Long> {
    if apdu.len() < 4 || apdu.len() > 0x1_0006 {
        return Err(SCARD_E_INVALID_PARAMETER);
    }
    with_state(|state| {
        let (protocol, ifsc) = match state.sessions.get(&handle) {
            Some(s) => (s.protocol, s.ifsc),
            None => return Err(SCARD_E_INVALID_HANDLE),
        };
        ensure_transport(state)?;
        let response = if protocol == 2 {
            transmit_t1(state, handle, apdu, ifsc)?
        } else {
            transmit_t0(state, apdu)?
        };
        if response.len() < 2 {
            crate::log_line(&format!(
                "transmit response too short ({} bytes, no SW)", response.len()
            ));
            return Err(SCARD_E_NOT_READY);
        }
        if let Some(s) = state.sessions.get_mut(&handle) {
            s.transmit_count += 1;
        }
        Ok(response)
    })
}

/// Expected total length of one raw reply frame, once enough header
/// bytes are in: device frames (0x21) and T=1 frames carry len at
/// byte 2 (total = len + 4); T=0 frames carry a 16-bit len at
/// bytes 2..3 (total = len + 5).
fn raw_expected_len(buf: &[u8], protocol: u32) -> Option<usize> {
    if buf.len() >= 3 && (buf[0] == 0x21 || protocol == 2) {
        Some(buf[2] as usize + 4)
    } else if buf.len() >= 4 && protocol != 2 {
        Some((((buf[2] as usize) << 8) | buf[3] as usize) + 5)
    } else {
        None
    }
}

/// Read one complete raw reply frame, accumulating USB packets until
/// the header-declared length is reached (a response longer than one
/// 64-byte packet must not be truncated to the first packet).
fn raw_receive(state: &mut State, protocol: u32) -> Result<Vec<u8>, Long> {
    let t = state.transport.as_mut().ok_or(SCARD_E_NOT_READY)?;
    let (ep_in, packet) = (t.bulk_in, (t.max_packet_in as usize).max(64));
    let started = std::time::Instant::now();
    let mut reply: Vec<u8> = Vec::new();
    loop {
        let mut buf = vec![0u8; packet];
        let n = t.read(&mut buf).map_err(|e| {
            crate::log_line(&format!(
                "RX raw FAILED after {:?} ({} bytes so far): {e}",
                started.elapsed(), reply.len()
            ));
            SCARD_E_READER_UNAVAILABLE
        })?;
        reply.extend_from_slice(&buf[..n]);
        if reply.len() > 0x1_0400 {
            crate::log_line("RX raw oversized frame, aborting");
            return Err(SCARD_E_NOT_READY);
        }
        match raw_expected_len(&reply, protocol) {
            Some(expected) if reply.len() >= expected => {
                if reply.len() > expected {
                    crate::log_line(&format!(
                        "RX raw {} bytes, expected {expected}: extra bytes",
                        reply.len()
                    ));
                    return Err(SCARD_E_NOT_READY);
                }
                break;
            }
            _ => {
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }
    crate::log_line(&format!(
        "RX raw ep=0x{ep_in:02X} len={} after {:?} header={}",
        reply.len(), started.elapsed(),
        crate::hex_dump(&reply[..reply.len().min(4)])
    ));
    if is_device_error_frame(&reply) {
        crate::log_line(&format!(
            "RX raw device NAK frame: {}", crate::hex_dump(&reply)
        ));
    }
    Ok(reply)
}

fn raw_exchange(state: &mut State, frame: &[u8], protocol: u32) -> Result<Vec<u8>, Long> {
    // APDU payloads are never logged (card data); frame header + lengths
    // only. Header is [0x52, PCB, len...] which carries no card data.
    // A device NAK reply is returned to the caller: in T=1 it is
    // answered with an R-block retransmit request, not an immediate
    // failure (that immediate failure was the first real APDU result).
    let t = state.transport.as_mut().ok_or(SCARD_E_NOT_READY)?;
    crate::log_line(&format!(
        "TX raw ep=0x{:02X} len={} header={}",
        t.bulk_out, frame.len(), crate::hex_dump(&frame[..frame.len().min(4)])
    ));
    let started = std::time::Instant::now();
    t.write(frame).map_err(|e| {
        crate::log_line(&format!("TX raw FAILED after {:?}: {e}", started.elapsed()));
        SCARD_E_READER_UNAVAILABLE
    })?;
    if frame.len() % rw5100_core::OUT_PACKET == 0 {
        t.write_zlp().map_err(|_| SCARD_E_READER_UNAVAILABLE)?;
    }
    raw_receive(state, protocol)
}

fn transmit_t0(state: &mut State, apdu: &[u8]) -> Result<Vec<u8>, Long> {
    // Case-4 Le is dropped on the wire; the caller then issues
    // GET RESPONSE on SW=61xx. UNVERIFIED on real hardware.
    let mut cmd = apdu.to_vec();
    if cmd.len() > 5 {
        let lc = cmd[4] as usize;
        if lc > 0 && cmd.len() == 5 + lc + 1 {
            cmd.pop();
        }
    }
    let frame = t0_frame(0x00, &cmd);
    let mut reply = raw_exchange(state, &frame, 1)?;
    // A one-byte 0x60 record is the NULL procedure byte: read the next
    // frame without resending the command.
    for _ in 0..4096 {
        if is_device_error_frame(&reply) || reply.first() == Some(&0x21) {
            crate::log_line("T=0 device NAK/error frame, transmit failed");
            return Err(SCARD_E_NOT_READY);
        }
        let data = parse_t0_data(&reply).map_err(|e| {
            crate::log_line(&format!("T=0 reply parse failed: {e}"));
            SCARD_E_NOT_READY
        })?;
        if data == [0x60] {
            reply = raw_receive(state, 1)?;
            continue;
        }
        return Ok(data.to_vec());
    }
    crate::log_line("T=0 NULL procedure byte limit exceeded");
    Err(SCARD_E_NOT_READY)
}

/// T=1 transmit state machine. Send frame [0x52, PCB, len, data, LRC],
/// reply frame header 0x25 (nibble-swapped 0x52, real hardware
/// 2026-12-28: R-block reply 25 82 00 A7),
/// I-blocks chunked to IFSC with N(S) in PCB bit 6 and chaining bit
/// 0x20, R-blocks 0x80 | N(R)<<4 | error, S-blocks 0xC0 family.
/// Device NAK frames and LRC/length errors are answered with
/// R(other-error) / R(EDC-error) retransmit requests (retry limit 3),
/// matching the official driver's T=1 handling; S(IFS/ABORT/WTX)
/// requests are answered with the matching S-response. Real-hardware
/// APDU success is UNVERIFIED after this fix.
fn transmit_t1(
    state: &mut State,
    handle: usize,
    apdu: &[u8],
    ifsc: u8,
) -> Result<Vec<u8>, Long> {
    const RETRY_LIMIT: u32 = 3;
    const CONTROL_LIMIT: u32 = 32;
    let mut chunk_limit = (ifsc as usize).max(16);
    let chunks = apdu.len().div_ceil(chunk_limit);
    let step_limit = chunks * (RETRY_LIMIT as usize + 1) + CONTROL_LIMIT as usize + 8;

    let (mut ns, mut nr) = {
        let s = state.sessions.get(&handle).ok_or(SCARD_E_INVALID_HANDLE)?;
        (s.t1_send_seq & 1, s.t1_recv_seq & 1)
    };
    let mut offset = 0usize;
    let mut last_data_len = apdu.len().min(chunk_limit);
    let mut last_i = t1_frame(
        (ns << 6) | if last_data_len < apdu.len() { 0x20 } else { 0 },
        &apdu[..last_data_len],
    );
    let mut tx = last_i.clone();
    let mut i_pending = true;
    let mut abort_pending = false;
    let mut retries = 0u32;
    let mut control_count = 0u32;
    let mut out: Vec<u8> = Vec::new();

    let result = (|| -> Result<Vec<u8>, Long> {
        for _step in 0..step_limit {
            let reply = raw_exchange(state, &tx, 2)?;
            if abort_pending {
                crate::log_line("T=1 ABORT completed, transmit aborted by card");
                return Err(SCARD_E_NOT_READY);
            }
            // Device NAK: ask for retransmission with R(other-error).
            if is_device_error_frame(&reply) {
                retries += 1;
                if retries > RETRY_LIMIT {
                    crate::log_line("T=1 device NAK retry limit exceeded");
                    return Err(SCARD_E_NOT_READY);
                }
                crate::log_line(&format!(
                    "T=1 device NAK, sending R(other-error) nr={nr} retry {retries}/{RETRY_LIMIT}"
                ));
                tx = t1_frame(t1_r_block_pcb(2, nr), &[]);
                continue;
            }
            if reply.first() == Some(&0x21) {
                crate::log_line("T=1 unexpected 0x21 frame (not device NAK)");
                return Err(SCARD_E_NOT_READY);
            }
            let block = match parse_t1_block(&reply) {
                Ok(b) => b,
                Err(e) => {
                    retries += 1;
                    if retries > RETRY_LIMIT {
                        crate::log_line(&format!(
                            "T=1 reply parse failed ({e}), retry limit exceeded"
                        ));
                        return Err(SCARD_E_NOT_READY);
                    }
                    crate::log_line(&format!(
                        "T=1 reply parse failed ({e}), sending R(EDC-error) nr={nr} retry {retries}/{RETRY_LIMIT}"
                    ));
                    tx = t1_frame(t1_r_block_pcb(1, nr), &[]);
                    continue;
                }
            };
            match block.kind {
                T1BlockKind::I => {
                    let incoming_ns = (block.pcb >> 6) & 1;
                    if incoming_ns != nr {
                        retries += 1;
                        if retries > RETRY_LIMIT {
                            crate::log_line("T=1 I-block N(S) mismatch, retry limit exceeded");
                            return Err(SCARD_E_NOT_READY);
                        }
                        crate::log_line(&format!(
                            "T=1 I-block N(S)={incoming_ns} expected {nr}, sending R(other-error)"
                        ));
                        tx = t1_frame(t1_r_block_pcb(2, nr), &[]);
                        continue;
                    }
                    retries = 0;
                    if i_pending {
                        offset += last_data_len;
                        ns ^= 1;
                        i_pending = false;
                    }
                    if offset < apdu.len() {
                        crate::log_line("T=1 early I-block response while chaining send");
                        return Err(SCARD_E_NOT_READY);
                    }
                    out.extend_from_slice(block.data);
                    nr ^= 1;
                    if block.pcb & 0x20 == 0 {
                        return Ok(out.clone());
                    }
                    control_count += 1;
                    if control_count > CONTROL_LIMIT {
                        crate::log_line("T=1 control block limit exceeded");
                        return Err(SCARD_E_NOT_READY);
                    }
                    // Chained response: acknowledge with R(ack, next N(R)).
                    tx = t1_frame(t1_r_block_pcb(0, nr), &[]);
                }
                T1BlockKind::R => {
                    let error = block.pcb & 0x03;
                    let requested = (block.pcb >> 4) & 1;
                    if !block.data.is_empty() || error == 3 || !i_pending {
                        crate::log_line(&format!(
                            "T=1 unexpected R-block pcb=0x{:02X} i_pending={i_pending}",
                            block.pcb
                        ));
                        return Err(SCARD_E_NOT_READY);
                    }
                    if requested == (ns ^ 1) {
                        // Sent I-block accepted: advance to the next chunk.
                        offset += last_data_len;
                        ns ^= 1;
                        i_pending = false;
                        retries = 0;
                        if offset >= apdu.len() {
                            crate::log_line("T=1 R-ack for final chunk, no I response");
                            return Err(SCARD_E_NOT_READY);
                        }
                        last_data_len = (apdu.len() - offset).min(chunk_limit);
                        last_i = t1_frame(
                            (ns << 6)
                                | if offset + last_data_len < apdu.len() { 0x20 } else { 0 },
                            &apdu[offset..offset + last_data_len],
                        );
                        tx = last_i.clone();
                        i_pending = true;
                    } else if requested == ns {
                        // Explicit retransmit request for the same I-block.
                        retries += 1;
                        if retries > RETRY_LIMIT {
                            crate::log_line("T=1 R-block retransmit limit exceeded");
                            return Err(SCARD_E_NOT_READY);
                        }
                        crate::log_line(&format!(
                            "T=1 R-block asks retransmit ns={ns} retry {retries}/{RETRY_LIMIT}"
                        ));
                        tx = last_i.clone();
                    } else {
                        return Err(SCARD_E_NOT_READY);
                    }
                }
                T1BlockKind::S => {
                    control_count += 1;
                    if control_count > CONTROL_LIMIT {
                        crate::log_line("T=1 control block limit exceeded");
                        return Err(SCARD_E_NOT_READY);
                    }
                    match block.pcb & 0x3F {
                        0x01 => {
                            // S(IFS request): adopt new IFSC, echo it back.
                            if block.data.len() != 1 || block.data[0] == 0 {
                                return Err(SCARD_E_NOT_READY);
                            }
                            chunk_limit = block.data[0] as usize;
                            if let Some(s) = state.sessions.get_mut(&handle) {
                                s.ifsc = block.data[0];
                            }
                            crate::log_line(&format!(
                                "T=1 S(IFS request) ifsc={chunk_limit}, answering S(IFS response)"
                            ));
                            tx = t1_frame(0xE1, block.data);
                            retries = 0;
                        }
                        0x02 => {
                            // S(ABORT request): answer, then fail the APDU.
                            if !block.data.is_empty() {
                                return Err(SCARD_E_NOT_READY);
                            }
                            crate::log_line("T=1 S(ABORT request), answering S(ABORT response)");
                            tx = t1_frame(0xE2, &[]);
                            abort_pending = true;
                        }
                        0x03 => {
                            // S(WTX request): echo the multiplier back.
                            if block.data.len() != 1 || block.data[0] == 0 {
                                return Err(SCARD_E_NOT_READY);
                            }
                            crate::log_line(&format!(
                                "T=1 S(WTX request) multiplier={}, answering S(WTX response)",
                                block.data[0]
                            ));
                            tx = t1_frame(0xE3, block.data);
                            retries = 0;
                        }
                        0x00 => {
                            // S(RESYNCH request): delivery of the APDU
                            // is uncertain at this point; fail the
                            // transmit instead of replaying it. The
                            // next Connect re-resets the card.
                            crate::log_line("T=1 S(RESYNCH request), failing transmit");
                            return Err(SCARD_E_NOT_READY);
                        }
                        _ => {
                            crate::log_line(&format!(
                                "T=1 unsupported S-block pcb=0x{:02X}", block.pcb
                            ));
                            return Err(SCARD_E_NOT_READY);
                        }
                    }
                }
            }
        }
        crate::log_line("T=1 step limit exceeded");
        Err(SCARD_E_NOT_READY)
    })();

    // Persist sequence numbers only on success; on failure the session
    // state is uncertain and the next Connect re-resets the card anyway.
    if result.is_ok() {
        if let Some(s) = state.sessions.get_mut(&handle) {
            s.t1_send_seq = ns;
            s.t1_recv_seq = nr;
        }
    }
    result
}
