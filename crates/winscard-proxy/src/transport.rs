//! WinUSB transport for the RW-5100 (Connect/ATR verified on real hardware 2026-12-28).
//!
//! Opens the device interface registered by the WinUSB INF package
//! (custom INF GUID, or the generic WinUSB GUID), claims the
//! interface with one bulk IN + one bulk OUT pipe, and exchanges frames.
//! winusb.dll is loaded dynamically; no kernel code of ours is involved,
//! which is the whole point for HVCI: winusb.sys is Microsoft-signed.

use std::ffi::c_void;

pub const DEVICE_INTERFACE_GUID: Guid = Guid {
    d1: 0x7C4E_2B10,
    d2: 0x9259,
    d3: 0x04DD,
    d4: [0xA1, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
};

/// GUID_DEVINTERFACE_WINUSB. Zadig/libwdi registers this generic
/// interface GUID (not our custom one), so a Zadig-bound RW-5100 only
/// appears under this GUID; matches are filtered by VID/PID below.
pub const WINUSB_INTERFACE_GUID: Guid = Guid {
    d1: 0xDEE8_24EF,
    d2: 0x729B,
    d3: 0x4A0E,
    d4: [0x9C, 0x14, 0xB7, 0x11, 0x7D, 0x33, 0xA8, 0x17],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub d1: u32,
    pub d2: u16,
    pub d3: u16,
    pub d4: [u8; 8],
}

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const DIGCF_PRESENT: u32 = 0x2;
const DIGCF_DEVICEINTERFACE: u32 = 0x10;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_WRITE: u32 = 0x2;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

#[repr(C)]
struct SpDeviceInterfaceData {
    cb_size: u32,
    class_guid: Guid,
    flags: u32,
    reserved: usize,
}

#[link(name = "setupapi")]
extern "system" {
    fn SetupDiGetClassDevsW(guid: *const Guid, e: *const u16, h: Handle, flags: u32) -> Handle;
    fn SetupDiEnumDeviceInterfaces(
        set: Handle, info: *mut c_void, guid: *const Guid, index: u32,
        data: *mut SpDeviceInterfaceData,
    ) -> i32;
    fn SetupDiGetDeviceInterfaceDetailW(
        set: Handle, data: *mut SpDeviceInterfaceData, detail: *mut u8,
        detail_size: u32, required: *mut u32, info: *mut c_void,
    ) -> i32;
    fn SetupDiDestroyDeviceInfoList(set: Handle) -> i32;
}
extern "system" {
    fn CreateFileW(
        name: *const u16, access: u32, share: u32, sec: *mut c_void,
        disposition: u32, flags: u32, template: Handle,
    ) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(m: Handle, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
}

fn device_paths_for(guid: &Guid, filter_vid_pid: bool) -> Vec<Vec<u16>> {
    unsafe {
        let set = SetupDiGetClassDevsW(
            guid,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        );
        if set == INVALID_HANDLE_VALUE || set.is_null() {
            return Vec::new();
        }
        let mut paths = Vec::new();
        let mut index = 0u32;
        loop {
            let mut data = SpDeviceInterfaceData {
                cb_size: std::mem::size_of::<SpDeviceInterfaceData>() as u32,
                class_guid: *guid,
                flags: 0,
                reserved: 0,
            };
            if SetupDiEnumDeviceInterfaces(
                set, std::ptr::null_mut(), guid, index, &mut data,
            ) == 0
            {
                break;
            }
            index += 1;
            let mut required = 0u32;
            SetupDiGetDeviceInterfaceDetailW(
                set, &mut data, std::ptr::null_mut(), 0, &mut required, std::ptr::null_mut(),
            );
            if required < 6 {
                continue;
            }
            let mut buf = vec![0u8; required as usize];
            // SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize: 6 on 32-bit, 8 on 64-bit.
            let cb: u32 = if cfg!(target_pointer_width = "64") { 8 } else { 6 };
            buf[..4].copy_from_slice(&cb.to_le_bytes());
            if SetupDiGetDeviceInterfaceDetailW(
                set, &mut data, buf.as_mut_ptr(), required, &mut required, std::ptr::null_mut(),
            ) == 0
            {
                continue;
            }
            let words: Vec<u16> = buf[4..]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|w| *w != 0)
                .chain([0])
                .collect();
            if filter_vid_pid {
                let text = String::from_utf16_lossy(&words).to_ascii_lowercase();
                if !text.contains("vid_04dd&pid_9259") {
                    continue;
                }
            }
            paths.push(words);
        }
        SetupDiDestroyDeviceInfoList(set);
        paths
    }
}

fn device_paths() -> Vec<Vec<u16>> {
    // Custom INF GUID first, then the generic WinUSB GUID that
    // Zadig/libwdi registers (filtered to the RW-5100 VID/PID).
    let mut paths = device_paths_for(&DEVICE_INTERFACE_GUID, false);
    paths.extend(device_paths_for(&WINUSB_INTERFACE_GUID, true));
    paths
}

pub fn device_present() -> bool {
    !device_paths().is_empty()
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UsbInterfaceDescriptor {
    length: u8,
    descriptor_type: u8,
    interface_number: u8,
    alternate_setting: u8,
    num_endpoints: u8,
    class: u8,
    sub_class: u8,
    protocol: u8,
    i_interface: u8,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WinusbPipeInformation {
    pipe_type: u32, // 2 = bulk
    pipe_id: u8,
    maximum_packet_size: u16,
    interval: u8,
}

type WinUsbInitialize = unsafe extern "system" fn(Handle, *mut Handle) -> i32;
type WinUsbFree = unsafe extern "system" fn(Handle) -> i32;
type WinUsbQueryInterfaceSettings =
    unsafe extern "system" fn(Handle, u8, *mut UsbInterfaceDescriptor) -> i32;
type WinUsbQueryPipe =
    unsafe extern "system" fn(Handle, u8, u8, *mut WinusbPipeInformation) -> i32;
type WinUsbReadPipe =
    unsafe extern "system" fn(Handle, u8, *mut u8, u32, *mut u32, *mut c_void) -> i32;
type WinUsbWritePipe =
    unsafe extern "system" fn(Handle, u8, *const u8, u32, *mut u32, *mut c_void) -> i32;
type WinUsbSetPipePolicy =
    unsafe extern "system" fn(Handle, u8, u32, u32, *const c_void) -> i32;

struct WinUsbApi {
    initialize: WinUsbInitialize,
    free: WinUsbFree,
    query_interface: WinUsbQueryInterfaceSettings,
    query_pipe: WinUsbQueryPipe,
    read_pipe: WinUsbReadPipe,
    write_pipe: WinUsbWritePipe,
    set_pipe_policy: WinUsbSetPipePolicy,
}

fn winusb_api() -> Option<WinUsbApi> {
    unsafe {
        let name: Vec<u16> = "winusb.dll".encode_utf16().chain([0]).collect();
        let m = LoadLibraryW(name.as_ptr());
        if m.is_null() {
            return None;
        }
        macro_rules! sym {
            ($n:literal, $t:ty) => {{
                let p = GetProcAddress(m, concat!($n, "\0").as_bytes().as_ptr());
                if p.is_null() {
                    return None;
                }
                std::mem::transmute::<*mut c_void, $t>(p)
            }};
        }
        Some(WinUsbApi {
            initialize: sym!("WinUsb_Initialize", WinUsbInitialize),
            free: sym!("WinUsb_Free", WinUsbFree),
            query_interface: sym!("WinUsb_QueryInterfaceSettings", WinUsbQueryInterfaceSettings),
            query_pipe: sym!("WinUsb_QueryPipe", WinUsbQueryPipe),
            read_pipe: sym!("WinUsb_ReadPipe", WinUsbReadPipe),
            write_pipe: sym!("WinUsb_WritePipe", WinUsbWritePipe),
            set_pipe_policy: sym!("WinUsb_SetPipePolicy", WinUsbSetPipePolicy),
        })
    }
}

pub struct Transport {
    file: Handle,
    iface: Handle,
    api: WinUsbApi,
    pub bulk_in: u8,
    pub bulk_out: u8,
    pub max_packet_in: u16,
    pub max_packet_out: u16,
    pub timeout_ms: u32,
}

// The handle pair is only used under the virtual-reader mutex.
unsafe impl Send for Transport {}

impl Transport {
    pub fn open() -> Result<Transport, String> {
        let paths = device_paths();
        let path = paths.first().ok_or("RW-5100 WinUSB interface not present")?;
        let api = winusb_api().ok_or("winusb.dll unavailable")?;
        unsafe {
            let file = CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            if file == INVALID_HANDLE_VALUE || file.is_null() {
                return Err("CreateFile on device interface failed".into());
            }
            let mut iface: Handle = std::ptr::null_mut();
            if (api.initialize)(file, &mut iface) == 0 {
                CloseHandle(file);
                return Err("WinUsb_Initialize failed".into());
            }
            let mut desc = UsbInterfaceDescriptor::default();
            if (api.query_interface)(iface, 0, &mut desc) == 0 {
                (api.free)(iface);
                CloseHandle(file);
                return Err("WinUsb_QueryInterfaceSettings failed".into());
            }
            let mut bulk_in = 0u8;
            let mut bulk_out = 0u8;
            let mut max_packet_in = 0u16;
            let mut max_packet_out = 0u16;
            for i in 0..desc.num_endpoints {
                let mut pipe = WinusbPipeInformation::default();
                if (api.query_pipe)(iface, 0, i, &mut pipe) == 0 {
                    continue;
                }
                if pipe.pipe_type != 2 {
                    continue; // bulk only
                }
                if pipe.pipe_id & 0x80 != 0 {
                    bulk_in = pipe.pipe_id;
                    max_packet_in = pipe.maximum_packet_size;
                } else {
                    bulk_out = pipe.pipe_id;
                    max_packet_out = pipe.maximum_packet_size;
                }
            }
            if bulk_in == 0 || bulk_out == 0 {
                (api.free)(iface);
                CloseHandle(file);
                return Err("bulk IN/OUT pipe pair not found".into());
            }
            // PIPE_TRANSFER_TIMEOUT = 0x03, milliseconds.
            let timeout: u32 = 5000;
            (api.set_pipe_policy)(iface, bulk_in, 0x03, 4, &timeout as *const u32 as *const c_void);
            (api.set_pipe_policy)(iface, bulk_out, 0x03, 4, &timeout as *const u32 as *const c_void);
            Ok(Transport { file, iface, api, bulk_in, bulk_out, max_packet_in, max_packet_out, timeout_ms: timeout })
        }
    }

    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        unsafe {
            let mut written = 0u32;
            let ok = (self.api.write_pipe)(
                self.iface, self.bulk_out, data.as_ptr(), data.len() as u32,
                &mut written, std::ptr::null_mut(),
            );
            if ok == 0 || written as usize != data.len() {
                let e = GetLastError();
                return Err(format!(
                    "bulk OUT ep=0x{:02X} failed ({written}/{} bytes) GetLastError={e} (0x{e:08X})",
                    self.bulk_out, data.len()
                ));
            }
            Ok(())
        }
    }

    pub fn write_zlp(&mut self) -> Result<(), String> {
        unsafe {
            let mut written = 0u32;
            let ok = (self.api.write_pipe)(
                self.iface, self.bulk_out, std::ptr::null(), 0,
                &mut written, std::ptr::null_mut(),
            );
            if ok == 0 {
                let e = GetLastError();
                return Err(format!(
                    "zero-length packet ep=0x{:02X} failed GetLastError={e} (0x{e:08X})",
                    self.bulk_out
                ));
            }
            Ok(())
        }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        unsafe {
            let mut got = 0u32;
            let ok = (self.api.read_pipe)(
                self.iface, self.bulk_in, buf.as_mut_ptr(), buf.len() as u32,
                &mut got, std::ptr::null_mut(),
            );
            if ok == 0 {
                let e = GetLastError();
                // ERROR_SEM_TIMEOUT (121) = pipe transfer timeout expired.
                return Err(format!(
                    "bulk IN ep=0x{:02X} failed GetLastError={e} (0x{e:08X}){}",
                    self.bulk_in,
                    if e == 121 { " TIMEOUT" } else { "" }
                ));
            }
            Ok(got as usize)
        }
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        unsafe {
            (self.api.free)(self.iface);
            CloseHandle(self.file);
        }
    }
}
