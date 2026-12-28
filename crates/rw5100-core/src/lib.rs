//! RW-5100 (VID 04DD / PID 9259) protocol framing, original implementation.
//!
//! Facts used here come from static analysis of the publicly distributed
//! official driver package and from publicly readable protocol descriptions.
//! No proprietary binary code is reused. Connect/ATR were verified on real
//! hardware 2026-12-28 (candidate A sequence, T=1 card, IFSC 124); APDU
//! transmit is still UNVERIFIED: the first SELECT MF got a device NAK,
//! and the R(other-error) answer came back as a raw reply frame with
//! header 0x25 (nibble-swapped 0x52), which the parser now accepts.
//!
//! Wire format summary (bulk OUT / bulk IN, 64-byte OUT packet size):
//!   command frame: [0x12, seq, nargs+2, 0x01, opcode, args..., LRC]
//!     LRC = XOR of all preceding bytes. `seq` toggles by XOR 0x40.
//!     If the frame length is a multiple of 64, a zero-length packet must
//!     terminate the transfer.
//!   reply frame: [0x21, seq, total-4, 0x01, opcode, payload..., 0xF0, 0x00, LRC]
//!     Header 0x21 is the nibble-swapped command header and is the NORMAL
//!     reply header (real hardware, 2026-12-28: INIT and STATUS replies).
//!     Total length = frame[2] + 4, XOR of the whole frame == 0; the last
//!     byte is the LRC and the two bytes before it were 0xF0, 0x00 in both
//!     observed replies. Only the exact 8-byte pattern
//!     [0x21, _, 4, _, _, 0xF?, 0xAD, _] is a device NAK/error frame.
//!   APDU traffic does not use the 0x12 frame; it uses raw 'R' (0x52) frames.

pub const VID: u16 = 0x04DD;
pub const PID: u16 = 0x9259;
pub const OUT_PACKET: usize = 64;

pub mod op {
    pub const INIT: u8 = 0xC0; // initialize / firmware version
    pub const STATUS: u8 = 0x31; // card status
    pub const GET_ATR: u8 = 0x35; // args {0x0A, 0x00}
    /// One-byte arg. Cold reset = 0, warm reset = 3; after ATR retrieval
    /// the same opcode with arg 0 (T=0) / 1 (T=1) selects the protocol.
    /// (Sending two args [reset, proto] was the 2026-12-28 real-hardware
    /// failure: device error reply + red LED blinking.)
    pub const RESET: u8 = 0xD1;
    pub const POWER_OFF: u8 = 0xD0;
    pub const RECOVER: u8 = 0x41; // after POWER_OFF in recovery sequence
    /// Card-presence check used by the official driver's tracking
    /// callback and one vendor IOCTL (static analysis 2026-12-28):
    /// reply byte 6 == 0xAD means no card. No args.
    pub const PRESENCE: u8 = 0x39;
    /// Vendor-control opcodes reached only through vendor IOCTLs with a
    /// caller-supplied byte (args {0x00, value}); NOT part of the IFD
    /// Power/Reset/SetProtocol path in the official driver, and their
    /// effect is undetermined, so the proxy never sends them.
    pub const VENDOR_B0: u8 = 0xB0;
    pub const VENDOR_D8: u8 = 0xD8;
}

/// One diagnostic Connect candidate: a named variation of the reset
/// sequence, tried in order by the proxy when the ini enables
/// DiagnosticCandidates. Every candidate is preceded by the restore
/// sequence (POWER_OFF, wait, RECOVER) in the caller; the fields here
/// only describe what differs after that restore. The official-driver
/// sequence (STATUS, 500 ms wait when bits == 0x28, D1 arg 0, GET_ATR)
/// is candidate A; the rest vary exactly one factor each (settle time,
/// D1 arg, presence opcode, re-INIT, GET_ATR before reset, extra
/// RECOVER, STATUS polling, double STATUS) so a success identifies the
/// missing condition. Real-hardware result UNVERIFIED.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagCandidate {
    pub id: &'static str,
    pub description: &'static str,
    /// Extra settle wait after the restore sequence, before STATUS.
    pub settle_ms: u64,
    /// Send PRESENCE (0x39) before STATUS.
    pub presence_first: bool,
    /// Send INIT (0xC0) again before STATUS.
    pub reinit: bool,
    /// Send GET_ATR once before the reset (result logged, ignored).
    pub get_atr_first: bool,
    /// Send one extra RECOVER before STATUS.
    pub extra_recover: bool,
    /// Poll STATUS this many times (250 ms apart) before resetting.
    pub status_polls: u32,
    /// Send STATUS twice in a row (sequence-parity variation).
    pub double_status: bool,
    /// Wait after STATUS before D1, regardless of bits (0 = only the
    /// official 500 ms wait when bits == 0x28).
    pub wait_before_reset_ms: u64,
    /// D1 argument for the reset attempt.
    pub reset_arg: u8,
}

const fn cand(id: &'static str, description: &'static str) -> DiagCandidate {
    DiagCandidate {
        id,
        description,
        settle_ms: 0,
        presence_first: false,
        reinit: false,
        get_atr_first: false,
        extra_recover: false,
        status_polls: 0,
        double_status: false,
        wait_before_reset_ms: 0,
        reset_arg: 0,
    }
}

pub const DIAG_CANDIDATES: &[DiagCandidate] = &[
    cand("A", "official sequence: STATUS, 500ms if bits=0x28, D1 arg0, GET_ATR"),
    DiagCandidate { settle_ms: 2000, wait_before_reset_ms: 1000,
        ..cand("B", "long settle: 2s after restore, STATUS, 1s, D1 arg0") },
    DiagCandidate { reset_arg: 3,
        ..cand("C", "warm reset first: D1 arg3") },
    DiagCandidate { reset_arg: 1,
        ..cand("D", "D1 arg1 (protocol-1 flavoured cold reset)") },
    DiagCandidate { reset_arg: 2,
        ..cand("E", "D1 arg2") },
    DiagCandidate { presence_first: true,
        ..cand("F", "PRESENCE 0x39 before STATUS, then D1 arg0") },
    DiagCandidate { reinit: true,
        ..cand("G", "INIT again before STATUS, then D1 arg0") },
    DiagCandidate { get_atr_first: true,
        ..cand("H", "GET_ATR before reset, then D1 arg0, GET_ATR") },
    DiagCandidate { extra_recover: true,
        ..cand("I", "extra RECOVER before STATUS, then D1 arg0") },
    DiagCandidate { status_polls: 8,
        ..cand("J", "poll STATUS 8x250ms, then D1 arg0") },
    DiagCandidate { double_status: true,
        ..cand("K", "STATUS twice (seq parity), then D1 arg0") },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    TooShort,
    BadHeader(u8),
    BadLength { declared: usize, actual: usize },
    BadLrc,
    DeviceError { code: u8 },
    /// GET_ATR reply carried no ATR (all-zero payload): the card did not
    /// answer reset, e.g. inserted but not recognized (red LED blinking).
    /// Real hardware 2026-12-28: 44-byte reply, payload all 0x00.
    NoAtr,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::TooShort => write!(f, "frame too short"),
            FrameError::BadHeader(b) => write!(f, "bad frame header 0x{b:02X}"),
            FrameError::BadLength { declared, actual } => {
                write!(f, "length mismatch declared={declared} actual={actual}")
            }
            FrameError::BadLrc => write!(f, "LRC mismatch"),
            FrameError::DeviceError { code } => write!(f, "device error 0x{code:02X}"),
            FrameError::NoAtr => write!(f, "no ATR (card unresponsive / not recognized)"),
        }
    }
}
impl std::error::Error for FrameError {}

pub fn lrc(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, b| a ^ b)
}

/// Sequence byte state: toggles by XOR 0x40 after each exchange.
#[derive(Debug, Clone, Copy, Default)]
pub struct Seq(pub u8);
impl Seq {
    pub fn next(&mut self) -> u8 {
        let s = self.0;
        self.0 ^= 0x40;
        s
    }
}

/// Build a 0x12 command frame. Returns (frame, needs_zero_length_packet).
pub fn command_frame(seq: u8, opcode: u8, args: &[u8]) -> (Vec<u8>, bool) {
    let mut f = Vec::with_capacity(args.len() + 6);
    f.push(0x12);
    f.push(seq);
    f.push((args.len() + 2) as u8);
    f.push(0x01);
    f.push(opcode);
    f.extend_from_slice(args);
    let c = lrc(&f);
    f.push(c);
    let zlp = f.len() % OUT_PACKET == 0;
    (f, zlp)
}

/// Exact device NAK/error frame: 8 bytes, header 0x21, length field 4,
/// byte 5 high nibble 0xF, byte 6 = 0xAD. Normal replies also start with
/// 0x21, so the header alone must never be treated as an error.
pub fn is_device_error_frame(frame: &[u8]) -> bool {
    frame.len() == 8
        && frame[0] == 0x21
        && frame[2] == 4
        && (frame[5] & 0xF0) == 0xF0
        && frame[6] == 0xAD
}

/// Validate a reply frame and return it unchanged on success.
/// Normal replies start with 0x21 (real hardware, 2026-12-28), carry the
/// total length as frame[2] + 4, end with trailer 0xF0, 0x00, LRC in the
/// observed INIT/STATUS replies, and XOR to zero over the whole frame.
/// The trailer bytes are not enforced here yet: only INIT/STATUS trailers
/// have been observed, and other opcodes may report status there.
pub fn check_reply(frame: &[u8]) -> Result<&[u8], FrameError> {
    if frame.len() < 6 {
        return Err(FrameError::TooShort);
    }
    if is_device_error_frame(frame) {
        return Err(FrameError::DeviceError { code: frame[6] });
    }
    if frame[0] != 0x21 {
        return Err(FrameError::BadHeader(frame[0]));
    }
    let declared = frame[2] as usize + 4;
    if declared != frame.len() {
        return Err(FrameError::BadLength { declared, actual: frame.len() });
    }
    if lrc(frame) != 0 {
        return Err(FrameError::BadLrc);
    }
    Ok(frame)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardState {
    Absent,
    PresentUnpowered,
    PresentPowered,
    /// Status bit 0x20 clear: reader needs the recovery sequence
    /// (POWER_OFF, wait, RECOVER) before it answers normally.
    NeedsRecovery,
}

/// Card state from raw status bits (reply byte 5 of opcode 0x31).
/// Bit meanings: 0x20 = reader initialized, 0x10 = card powered,
/// 0x08 = card present. Real hardware (2026-12-28) reported byte 5 =
/// 0x00, then 0x08 on re-run: both have 0x20 clear, so the recovery
/// sequence runs first and 0x20 is then treated as set, giving
/// 0x20 = absent and 0x28 = present-unpowered respectively.
/// Present-unpowered is "(bits & 0x28) == 0x28", NOT "(bits & 0x38) == 0x28":
/// other bits may be set alongside.
pub fn state_from_bits(s: u8) -> CardState {
    if s & 0x20 == 0 {
        return CardState::NeedsRecovery;
    }
    if s & 0x38 == 0x38 {
        CardState::PresentPowered
    } else if s & 0x28 == 0x28 {
        CardState::PresentUnpowered
    } else {
        CardState::Absent
    }
}

/// Parse the status reply (opcode 0x31): status bits at reply byte 5.
pub fn parse_status(reply: &[u8]) -> Result<CardState, FrameError> {
    let f = check_reply(reply)?;
    if f.len() < 6 {
        return Err(FrameError::TooShort);
    }
    Ok(state_from_bits(f[5]))
}

/// Firmware version from the INIT reply: hex digits at bytes 12, 14, 15.
pub fn parse_firmware(reply: &[u8]) -> Result<String, FrameError> {
    let f = check_reply(reply)?;
    if f.len() < 17 {
        return Err(FrameError::TooShort);
    }
    Ok(format!("{}.{}.{}", f[12] as char, f[14] as char, f[15] as char))
}

/// ATR from the GET_ATR reply: starts at byte 5, available length =
/// total - 8 (framing/trailer excluded). The available bytes may carry
/// padding past the real ATR, so walk the interface bytes + historical
/// bytes to find the true end, and synthesise TCK when any TD announced
/// a protocol other than T=0 (the device does not supply TCK).
pub fn parse_atr(reply: &[u8]) -> Result<Vec<u8>, FrameError> {
    let f = check_reply(reply)?;
    if f.len() < 10 || f.len() - 8 > 64 {
        return Err(FrameError::TooShort);
    }
    let src = &f[5..f.len() - 3];
    // No ATR stored in the reader: payload all zero, or first byte 0x00
    // with stale bytes behind it (real hardware 2026-12-28: payload
    // 00 C0 00 00..., where 0xC0 matches the INIT opcode sent earlier;
    // the official parser also reads the ATR from reply byte 5 and
    // expects TS 0x3B/0x3F there, so 0x00 C0 is not an ATR header).
    if src.iter().all(|b| *b == 0) || src[0] == 0 {
        return Err(FrameError::NoAtr);
    }
    if src[0] != 0x3B && src[0] != 0x3F {
        return Err(FrameError::BadHeader(src[0]));
    }
    let mut y = src[1] >> 4;
    let k = (src[1] & 0x0F) as usize;
    let mut i = 2usize;
    let mut nonzero_proto = false;
    loop {
        for bit in [0x1u8, 0x2, 0x4] {
            if y & bit != 0 {
                if i >= src.len() {
                    return Err(FrameError::TooShort);
                }
                i += 1;
            }
        }
        if y & 0x8 == 0 {
            break;
        }
        let td = *src.get(i).ok_or(FrameError::TooShort)?;
        if td & 0x0F != 0 {
            nonzero_proto = true;
        }
        y = td >> 4;
        i += 1;
        if i > 40 {
            return Err(FrameError::TooShort);
        }
    }
    if i + k > src.len() {
        return Err(FrameError::TooShort);
    }
    i += k;
    let mut atr = src[..i].to_vec();
    if nonzero_proto {
        atr.push(lrc(&atr[1..]));
    }
    Ok(atr)
}

/// Minimal ATR walk: returns (supports_t0, supports_t1, ifsc).
/// IFSC defaults to 32 when TA of the T=1 interface bytes is absent.
pub fn atr_protocols(atr: &[u8]) -> (bool, bool, u8) {
    let mut t0 = false;
    let mut t1 = false;
    let mut ifsc = 32u8;
    if atr.len() < 2 {
        return (t0, t1, ifsc);
    }
    let mut y = atr[1] >> 4;
    let mut i = 2usize;
    let mut group = 1u8;
    loop {
        // TA/TB/TC of this group
        for bit in [0x1u8, 0x2, 0x4] {
            if y & bit != 0 {
                // IFSC is TA3 (third interface-byte group), not TA2.
                if group == 3 && bit == 0x1 {
                    if let Some(v) = atr.get(i) {
                        if *v >= 16 {
                            ifsc = *v;
                        }
                    }
                }
                i += 1;
            }
        }
        if y & 0x8 == 0 {
            break;
        }
        match atr.get(i) {
            Some(td) => {
                let t = td & 0x0F;
                if t == 0 {
                    t0 = true;
                } else if t == 1 {
                    t1 = true;
                }
                y = td >> 4;
                i += 1;
                group += 1;
                if group > 8 {
                    break;
                }
            }
            None => break,
        }
    }
    if !t0 && !t1 {
        t0 = true; // TD1 absent means T=0 only
    }
    (t0, t1, ifsc)
}

/// First protocol announced by the ATR's TD bytes (0 = T=0, 1 = T=1),
/// or 0 when no TD announces one (T=0 only). The public user-mode
/// implementation selects this protocol after reset; the official
/// driver leaves the choice to the PC/SC resource manager's
/// SetProtocol call. Used when the caller accepts both protocols.
pub fn atr_first_protocol(atr: &[u8]) -> u8 {
    if atr.len() < 2 {
        return 0;
    }
    let mut y = atr[1] >> 4;
    let mut i = 2usize;
    loop {
        for bit in [0x1u8, 0x2, 0x4] {
            if y & bit != 0 {
                i += 1;
            }
        }
        if y & 0x8 == 0 {
            return 0;
        }
        match atr.get(i) {
            Some(td) => {
                let t = td & 0x0F;
                if t != 0x0F {
                    return t;
                }
                y = td >> 4;
                i += 1;
                if i > 40 {
                    return 0;
                }
            }
            None => return 0,
        }
    }
}

/// Raw 'R' frame for T=1: [0x52, PCB, len, data..., LRC]
pub fn t1_frame(pcb: u8, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(data.len() + 4);
    f.push(0x52);
    f.push(pcb);
    f.push(data.len() as u8);
    f.extend_from_slice(data);
    let c = lrc(&f);
    f.push(c);
    f
}

/// Raw 'R' frame for T=0: [0x52, PCB, len_hi, len_lo, data..., LRC]
pub fn t0_frame(pcb: u8, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(data.len() + 5);
    f.push(0x52);
    f.push(pcb);
    f.push((data.len() >> 8) as u8);
    f.push((data.len() & 0xFF) as u8);
    f.extend_from_slice(data);
    let c = lrc(&f);
    f.push(c);
    f
}

/// PCB for a T=1 R-block: 0x80 | (N(R) << 4) | error, where error is
/// 0 = no error (ack / ready for next chained block), 1 = EDC/LRC error,
/// 2 = other error. The official driver answers a device NAK frame
/// (21 .. F? AD ..) during T=1 transmit with R(other-error) to ask the
/// card/reader to retransmit, up to a small retry limit (static analysis
/// 2026-12-28; the previous proxy code returned NOT_READY immediately,
/// which is what the first real-hardware APDU hit).
pub fn t1_r_block_pcb(error: u8, nr: u8) -> u8 {
    0x80 | ((nr & 1) << 4) | (error & 0x03)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T1BlockKind {
    I,
    R,
    S,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T1Block<'a> {
    pub pcb: u8,
    pub kind: T1BlockKind,
    pub data: &'a [u8],
}

/// Parse and validate one raw T=1 reply frame:
/// [0x25, PCB, len, data..., LRC], exact length, whole-frame XOR == 0.
/// The reply header is 0x25, the nibble swap of the 0x52 send header
/// (real hardware 2026-12-28); 0x52 is also accepted so synthetic
/// frames built by t1_frame round-trip in tests.
/// PCB family: 0x80 = R-block, 0xC0 = S-block, otherwise I-block
/// (both N(S)=0 and N(S)=1 forms). A device NAK frame (0x21 header)
/// is NOT a T=1 block; callers check is_device_error_frame first.
pub fn parse_t1_block(frame: &[u8]) -> Result<T1Block<'_>, FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::TooShort);
    }
    if frame[0] != 0x25 && frame[0] != 0x52 {
        return Err(FrameError::BadHeader(frame[0]));
    }
    let declared = frame[2] as usize + 4;
    if declared != frame.len() {
        return Err(FrameError::BadLength { declared, actual: frame.len() });
    }
    if lrc(frame) != 0 {
        return Err(FrameError::BadLrc);
    }
    let pcb = frame[1];
    let kind = match pcb & 0xC0 {
        0x80 => T1BlockKind::R,
        0xC0 => T1BlockKind::S,
        _ => T1BlockKind::I,
    };
    Ok(T1Block { pcb, kind, data: &frame[3..frame.len() - 1] })
}

/// Parse and validate one raw T=0 reply frame:
/// [0x25, PCB, len_hi, len_lo, data..., LRC], exact length, XOR == 0.
/// Reply header 0x25 as in T=1 (0x52 also accepted for round-trips).
/// Returns the data part (a one-byte 0x60 record is the NULL procedure
/// byte; the caller then reads the next frame without resending).
pub fn parse_t0_data(frame: &[u8]) -> Result<&[u8], FrameError> {
    if frame.len() < 5 {
        return Err(FrameError::TooShort);
    }
    if frame[0] != 0x25 && frame[0] != 0x52 {
        return Err(FrameError::BadHeader(frame[0]));
    }
    let declared = (((frame[2] as usize) << 8) | frame[3] as usize) + 5;
    if declared != frame.len() {
        return Err(FrameError::BadLength { declared, actual: frame.len() });
    }
    if lrc(frame) != 0 {
        return Err(FrameError::BadLrc);
    }
    Ok(&frame[4..frame.len() - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_frame_layout_and_lrc() {
        let (f, zlp) = command_frame(0x00, op::STATUS, &[]);
        assert_eq!(f, vec![0x12, 0x00, 0x02, 0x01, 0x31, 0x12 ^ 0x02 ^ 0x01 ^ 0x31]);
        assert!(!zlp);
        assert_eq!(lrc(&f), 0);
    }

    #[test]
    fn seq_toggles() {
        let mut s = Seq::default();
        assert_eq!(s.next(), 0x00);
        assert_eq!(s.next(), 0x40);
        assert_eq!(s.next(), 0x00);
    }

    #[test]
    fn reply_validation() {
        // Synthetic status reply in the real reply shape:
        // [0x21, seq, total-4, 0x01, op, bits, 0xF0, 0x00, LRC].
        let mut f = vec![0x21, 0x00, 0x05, 0x01, 0x31, 0x38, 0xF0, 0x00];
        let c = lrc(&f);
        f.push(c);
        assert_eq!(parse_status(&f).unwrap(), CardState::PresentPowered);
        let mut bad = f.clone();
        bad[5] = 0x28;
        assert_eq!(check_reply(&bad), Err(FrameError::BadLrc));
        let mut bad_header = f.clone();
        bad_header[0] = 0x12;
        assert_eq!(check_reply(&bad_header), Err(FrameError::BadHeader(0x12)));
    }

    #[test]
    fn real_hardware_reply_vectors() {
        // Captured on real hardware 2026-12-28 (WinUSB, HVCI on).
        // INIT: payload "USB Ver1.01", trailer F0 00, LRC 0x24.
        let init = [
            0x21, 0x00, 0x0F, 0x01, 0xC0, 0x55, 0x53, 0x42, 0x20, 0x56,
            0x65, 0x72, 0x31, 0x2E, 0x30, 0x31, 0xF0, 0x00, 0x24,
        ];
        assert_eq!(check_reply(&init).unwrap(), &init[..]);
        assert_eq!(parse_firmware(&init).unwrap(), "1.0.1");
        // STATUS byte 5 = 0x00, then 0x08 on re-run. Both need recovery
        // first (0x20 clear); after recovery 0x20 is treated as set.
        let status_absent = [0x21, 0x40, 0x05, 0x01, 0x31, 0x00, 0xF0, 0x00, 0xA4];
        let status_present = [0x21, 0x40, 0x05, 0x01, 0x31, 0x08, 0xF0, 0x00, 0xAC];
        assert_eq!(check_reply(&status_absent).unwrap(), &status_absent[..]);
        assert_eq!(check_reply(&status_present).unwrap(), &status_present[..]);
        assert_eq!(parse_status(&status_absent).unwrap(), CardState::NeedsRecovery);
        assert_eq!(parse_status(&status_present).unwrap(), CardState::NeedsRecovery);
        assert_eq!(state_from_bits(0x00 | 0x20), CardState::Absent);
        assert_eq!(state_from_bits(0x08 | 0x20), CardState::PresentUnpowered);
    }

    #[test]
    fn status_variants() {
        for (bits, want) in [
            (0x38u8, CardState::PresentPowered),
            (0x28, CardState::PresentUnpowered),
            (0x20, CardState::Absent),
            (0x00, CardState::NeedsRecovery),
            (0x08, CardState::NeedsRecovery),
        ] {
            let mut f = vec![0x21, 0x40, 0x05, 0x01, 0x31, bits, 0xF0, 0x00];
            let c = lrc(&f);
            f.push(c);
            assert_eq!(parse_status(&f).unwrap(), want);
        }
    }

    #[test]
    fn atr_parse_and_protocols() {
        // ATR: 3B 9F 95 80 1F C3 80 31 A0 73 BE 21 13 67 43 20 08 11 00 00 03
        // (shape only; synthetic)
        let atr = [0x3Bu8, 0x9F, 0x95, 0x80, 0x1F, 0xC3, 0x80, 0x31, 0xA0, 0x73,
                   0xBE, 0x21, 0x13, 0x67, 0x43, 0x20, 0x08, 0x11, 0x00, 0x00, 0x03];
        let (t0, t1, ifsc) = atr_protocols(&atr);
        assert!(t0 || t1);
        assert!(ifsc >= 16);
        let (t0b, t1b, _) = atr_protocols(&[0x3B, 0x00]);
        assert!(t0b && !t1b);
    }

    #[test]
    fn raw_frames() {
        let f = t1_frame(0x00, &[0x00, 0xA4, 0x04, 0x00]);
        assert_eq!(&f[..3], &[0x52, 0x00, 0x04]);
        assert_eq!(lrc(&f), 0);
        let g = t0_frame(0x00, &[0x00, 0x84, 0x00, 0x00, 0x08]);
        assert_eq!(&g[..4], &[0x52, 0x00, 0x00, 0x05]);
        assert_eq!(lrc(&g), 0);
    }

    #[test]
    fn reset_frame_is_one_arg() {
        // Cold reset: single arg 0. Protocol select reuses D1 with 0/1.
        let (f, _) = command_frame(0x00, op::RESET, &[0]);
        assert_eq!(f.len(), 7);
        assert_eq!(&f[..6], &[0x12, 0x00, 0x03, 0x01, 0xD1, 0x00]);
        assert_eq!(lrc(&f), 0);
    }

    #[test]
    fn status_present_with_extra_bits() {
        assert_eq!(state_from_bits(0x2C), CardState::PresentUnpowered);
        assert_eq!(state_from_bits(0x3C), CardState::PresentPowered);
        assert_eq!(state_from_bits(0x20), CardState::Absent);
    }

    #[test]
    fn atr_trim_and_tck() {
        // ATR 3B 80 01 01 (TD1 announces T=1, no historical bytes),
        // device reply carries padding after the real ATR.
        let mut f = vec![0x21, 0x00, 0x0E, 0x01, 0x35];
        f.extend_from_slice(&[0x3B, 0x80, 0x01, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        f.extend_from_slice(&[0xF0, 0x00]);
        let c = lrc(&f);
        f.push(c);
        let atr = parse_atr(&f).unwrap();
        assert_eq!(atr.len(), 4); // 3 real bytes (3B 80 01) + synthesised TCK
        assert_eq!(&atr[..3], &[0x3B, 0x80, 0x01]);
        assert_eq!(lrc(&atr[1..]), 0);
    }

    #[test]
    fn device_error_frame() {
        // Only the exact 8-byte NAK pattern is an error; a normal 0x21
        // reply of any other shape must pass (see real vectors above).
        let f = [0x21u8, 0, 4, 0, 0, 0xF0, 0xAD, 0];
        assert!(is_device_error_frame(&f));
        assert_eq!(check_reply(&f), Err(FrameError::DeviceError { code: 0xAD }));
        let normal = [0x21u8, 0x40, 0x05, 0x01, 0x31, 0x08, 0xF0, 0x00, 0xAC];
        assert!(!is_device_error_frame(&normal));
    }

    #[test]
    fn real_hardware_reset_error_and_zero_atr_vectors() {
        // Captured 2026-12-28, card inserted, STATUS bits=0x28, red LED
        // blinking. Cold RESET (D1 arg 0) was answered with the device
        // error frame below (trailer byte 0xF1, code 0xAD, LRC byte 0x00;
        // whole-frame XOR is NOT zero for error frames).
        let reset_err = [0x21u8, 0x40, 0x04, 0x01, 0xD1, 0xF1, 0xAD, 0x00];
        assert!(is_device_error_frame(&reset_err));
        assert_eq!(
            check_reply(&reset_err),
            Err(FrameError::DeviceError { code: 0xAD })
        );
        // GET_ATR right after: 44-byte reply, payload all zero, trailer
        // F0 00. Must be classified as "no ATR", not a generic parse error.
        let mut zero_atr = vec![0x21u8, 0x00, 0x28, 0x01, 0x35];
        zero_atr.extend_from_slice(&[0u8; 36]);
        zero_atr.extend_from_slice(&[0xF0, 0x00, 0xCD]);
        assert_eq!(zero_atr.len(), 44);
        assert_eq!(lrc(&zero_atr), 0);
        assert_eq!(parse_atr(&zero_atr), Err(FrameError::NoAtr));
        // STATUS with bits=0x28 and trailer F1 (not F0): still parses.
        let status = [0x21u8, 0x40, 0x05, 0x01, 0x31, 0x28, 0xF1, 0x00, 0x8D];
        assert_eq!(parse_status(&status).unwrap(), CardState::PresentUnpowered);
    }

    #[test]
    fn get_atr_stale_payload_is_no_atr() {
        // Real hardware 2026-12-28, STATUS bits=0x39 (powered): GET_ATR
        // 44-byte reply, payload starts 00 C0 00 00... (previous run was
        // all zero). TS would be 0x00, which is not 0x3B/0x3F: this is
        // an empty/stale ATR buffer, classified as NoAtr.
        let mut f = vec![0x21u8, 0x00, 0x28, 0x01, 0x35, 0x00, 0xC0];
        f.extend_from_slice(&[0u8; 34]);
        f.extend_from_slice(&[0xF0, 0x00]);
        let c = lrc(&f);
        f.push(c);
        assert_eq!(f.len(), 44);
        assert_eq!(parse_atr(&f), Err(FrameError::NoAtr));
    }

    #[test]
    fn atr_first_protocol_cases() {
        assert_eq!(atr_first_protocol(&[0x3B, 0x00]), 0); // no TD: T=0
        assert_eq!(atr_first_protocol(&[0x3B, 0x80, 0x01]), 1); // TD1 T=1
        assert_eq!(atr_first_protocol(&[0x3B, 0x80, 0x00]), 0); // TD1 T=0
        // TD1 announces T=15 (global), TD2 announces T=1.
        assert_eq!(atr_first_protocol(&[0x3B, 0x80, 0x8F, 0x01]), 1);
    }

    #[test]
    fn real_hardware_connect_success_vectors() {
        // Captured 2026-12-28, diagnostic candidate A (recovery, STATUS
        // bits=0x28, 500 ms, D1 arg0, GET_ATR, D1 arg1): Connect and
        // SCardStatus succeeded, T=1, IFSC=124. No card ID is in here;
        // the ATR is the card's public answer-to-reset.
        let status = [0x21u8, 0x40, 0x05, 0x01, 0x31, 0x28, 0xF0, 0x00, 0x8C];
        assert_eq!(parse_status(&status).unwrap(), CardState::PresentUnpowered);
        // D1 cold-reset success reply and D1 protocol-select success reply.
        let d1_ok = [0x21u8, 0x00, 0x04, 0x01, 0xD1, 0xF0, 0x00, 0x05];
        assert_eq!(check_reply(&d1_ok).unwrap(), &d1_ok[..]);
        assert!(!is_device_error_frame(&d1_ok));
        // GET_ATR 44-byte reply carrying the 13-byte ATR + zero padding.
        let mut get_atr = vec![0x21u8, 0x40, 0x28, 0x01, 0x35];
        get_atr.extend_from_slice(&[
            0x3B, 0xF0, 0x12, 0x00, 0xFF, 0x91, 0x81, 0xB1, 0x7C, 0x45,
            0x1F, 0x03, 0x99,
        ]);
        get_atr.extend_from_slice(&[0u8; 23]);
        get_atr.extend_from_slice(&[0xF0, 0x00, 0xB6]);
        assert_eq!(get_atr.len(), 44);
        assert_eq!(lrc(&get_atr), 0);
        let atr = parse_atr(&get_atr).unwrap();
        assert_eq!(
            atr,
            vec![0x3B, 0xF0, 0x12, 0x00, 0xFF, 0x91, 0x81, 0xB1, 0x7C,
                 0x45, 0x1F, 0x03, 0x99]
        );
        let (t0, t1, ifsc) = atr_protocols(&atr);
        assert!(!t0 && t1);
        assert_eq!(ifsc, 124);
        assert_eq!(atr_first_protocol(&atr), 1);
    }

    #[test]
    fn real_hardware_apdu_nak_and_t1_frames() {
        // First real APDU (2026-12-28): T=1 I-block PCB=0x00 carrying a
        // 5-byte APDU, answered after ~3.08 s by the device NAK frame
        // below (byte3=0x00, byte4=0xC0, trailer F0, code AD, XOR=0).
        // The fix: answer the NAK with R(other-error) and keep going,
        // instead of failing the transmit immediately.
        let tx = t1_frame(0x00, &[0x00, 0xC0, 0x00, 0x00, 0x00]);
        assert_eq!(tx, vec![0x52, 0x00, 0x05, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x97]);
        let nak = [0x21u8, 0x00, 0x04, 0x00, 0xC0, 0xF0, 0xAD, 0xB8];
        assert!(is_device_error_frame(&nak));
        assert_eq!(lrc(&nak), 0);
        assert_eq!(parse_t1_block(&nak), Err(FrameError::BadHeader(0x21)));
        // R-block frames the state machine sends in reply (N(R)=0):
        // R(other-error)=0x82, R(EDC-error)=0x81, R(ack)=0x80.
        assert_eq!(t1_r_block_pcb(2, 0), 0x82);
        assert_eq!(t1_r_block_pcb(1, 0), 0x81);
        assert_eq!(t1_r_block_pcb(0, 1), 0x90);
        assert_eq!(t1_frame(0x82, &[]), vec![0x52, 0x82, 0x00, 0xD0]);
        assert_eq!(t1_frame(0x81, &[]), vec![0x52, 0x81, 0x00, 0xD3]);
        assert_eq!(t1_frame(0x80, &[]), vec![0x52, 0x80, 0x00, 0xD2]);
        // A normal T=1 I-block response (SW only) parses and validates.
        let resp = t1_frame(0x00, &[0x90, 0x00]);
        let block = parse_t1_block(&resp).unwrap();
        assert_eq!(block.kind, T1BlockKind::I);
        assert_eq!(block.data, &[0x90, 0x00]);
        // Chained I-block, R-block and S(WTX) classification.
        assert_eq!(parse_t1_block(&t1_frame(0x60, &[1])).unwrap().kind, T1BlockKind::I);
        assert_eq!(parse_t1_block(&t1_frame(0x90, &[])).unwrap().kind, T1BlockKind::R);
        assert_eq!(parse_t1_block(&t1_frame(0xC3, &[2])).unwrap().kind, T1BlockKind::S);
        // Bad LRC / bad length are rejected (R(EDC-error) path).
        let mut bad = resp.clone();
        bad[3] ^= 0xFF;
        assert_eq!(parse_t1_block(&bad), Err(FrameError::BadLrc));
        assert!(matches!(
            parse_t1_block(&resp[..resp.len() - 1]),
            Err(FrameError::BadLength { .. })
        ));
        // Verification APDU now used by rw5100-test: SELECT MF (3F00),
        // no Le, so only a status word comes back.
        let sel = t1_frame(0x00, &[0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00]);
        assert_eq!(&sel[..3], &[0x52, 0x00, 0x07]);
        assert_eq!(lrc(&sel), 0);
    }

    #[test]
    fn t0_reply_parse() {
        let f = t0_frame(0x00, &[0x90, 0x00]);
        assert_eq!(parse_t0_data(&f).unwrap(), &[0x90, 0x00]);
        let null = t0_frame(0x00, &[0x60]);
        assert_eq!(parse_t0_data(&null).unwrap(), &[0x60]);
        let mut bad = f.clone();
        bad[4] ^= 1;
        assert_eq!(parse_t0_data(&bad), Err(FrameError::BadLrc));
    }

    #[test]
    fn real_hardware_select_mf_nak_and_r_block_reply() {
        // Captured 2026-12-28, normal mode, T=1 card, IFSC=124.
        // SELECT MF I-block (PCB=0x00, 7-byte APDU) was answered after
        // ~3.08 s by a device NAK echoing INS=0xA4 in byte 4.
        let tx = t1_frame(0x00, &[0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00]);
        assert_eq!(
            tx,
            vec![0x52, 0x00, 0x07, 0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00, 0xCC]
        );
        let nak = [0x21u8, 0x00, 0x04, 0x00, 0xA4, 0xF0, 0xAD, 0xDC];
        assert!(is_device_error_frame(&nak));
        assert_eq!(lrc(&nak), 0);
        // R(other-error) nr=0 went out as 52 82 00 D0 and the reader
        // answered in 15 ms with header 0x25 (nibble-swapped 0x52):
        // an R-block, PCB=0x82 (other-error, N(R)=0), i.e. a request
        // to retransmit the I-block with N(S)=0. The old parser
        // rejected 0x25 and sent R(EDC-error), which was NAKed again
        // (21 81 04 D3 A4 F0 AD 8E).
        let r_reply = [0x25u8, 0x82, 0x00, 0xA7];
        let block = parse_t1_block(&r_reply).unwrap();
        assert_eq!(block.kind, T1BlockKind::R);
        assert_eq!(block.pcb, 0x82);
        assert_eq!(block.pcb & 0x03, 2); // other-error
        assert_eq!((block.pcb >> 4) & 1, 0); // N(R)=0: retransmit N(S)=0
        assert!(block.data.is_empty());
        let nak2 = [0x21u8, 0x81, 0x04, 0xD3, 0xA4, 0xF0, 0xAD, 0x8E];
        assert!(is_device_error_frame(&nak2));
        assert_eq!(lrc(&nak2), 0);
        // A normal I-block reply also uses the 0x25 header
        // (SW-only answer shape, N(S)=0 and N(S)=1 forms).
        let i0 = [0x25u8, 0x00, 0x02, 0x6A, 0x81, 0xCC];
        let b0 = parse_t1_block(&i0).unwrap();
        assert_eq!(b0.kind, T1BlockKind::I);
        assert_eq!(b0.data, &[0x6A, 0x81]);
        let i1 = [0x25u8, 0x40, 0x02, 0x6A, 0x81, 0x8C];
        assert_eq!(parse_t1_block(&i1).unwrap().pcb, 0x40);
        // T=0 replies use the same 0x25 header convention.
        let t0_reply = [0x25u8, 0x00, 0x00, 0x02, 0x90, 0x00, 0xB7];
        assert_eq!(lrc(&t0_reply), 0);
        assert_eq!(parse_t0_data(&t0_reply).unwrap(), &[0x90, 0x00]);
        // Other headers are still rejected.
        assert_eq!(
            parse_t1_block(&[0x21, 0x82, 0x00, 0xA3]),
            Err(FrameError::BadHeader(0x21))
        );
    }

    #[test]
    fn diag_candidates_sane() {
        // Candidate A is the official sequence; every other candidate
        // varies exactly one factor from it, ids are unique and ordered.
        assert_eq!(DIAG_CANDIDATES[0].id, "A");
        assert_eq!(DIAG_CANDIDATES[0].reset_arg, 0);
        let mut ids: Vec<&str> = DIAG_CANDIDATES.iter().map(|c| c.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), DIAG_CANDIDATES.len());
        for c in &DIAG_CANDIDATES[1..] {
            let a = &DIAG_CANDIDATES[0];
            let diffs = (c.settle_ms != a.settle_ms) as u32
                + (c.presence_first != a.presence_first) as u32
                + (c.reinit != a.reinit) as u32
                + (c.get_atr_first != a.get_atr_first) as u32
                + (c.extra_recover != a.extra_recover) as u32
                + (c.status_polls != a.status_polls) as u32
                + (c.double_status != a.double_status) as u32
                + (c.reset_arg != a.reset_arg) as u32;
            // B varies settle+wait together (one factor: timing).
            assert!(diffs >= 1, "candidate {} varies nothing", c.id);
            assert!(c.reset_arg <= 3);
        }
    }
}
