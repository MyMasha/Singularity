//! WebHID device chooser.
//!
//! `navigator.hid.requestDevice()` needs Chrome's own chooser window, which CEF Alloy does not
//! have: Chromium answers "no device" at once. This module lists the devices natively, keeps the
//! pending requests, and turns the user's choice into the per-site grant Chromium enforces
//! (`managed.web_hid_allow_devices_for_urls` in the local state). Grants last until the browser
//! closes; a page never learns anything about a device the user did not pick.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const HID_GRANTS_PREF: &str = "managed.web_hid_allow_devices_for_urls";
const MAX_FILTERS: usize = 64;
const MAX_LISTED_DEVICES: usize = 64;
const REQUEST_TTL: Duration = Duration::from_secs(120);

/// One HID device as shown to the user (its top-level collections are merged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HidDevice {
    pub vendor_id: u16,
    pub product_id: u16,
    pub name: String,
    /// `(usage page, usage)` of each top-level collection.
    pub usages: Vec<(u16, u16)>,
}

/// A `HIDDeviceFilter` sent by a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HidFilter {
    vendor_id: Option<u64>,
    product_id: Option<u64>,
    usage_page: Option<u64>,
    usage: Option<u64>,
}

impl HidFilter {
    fn matches(&self, device: &HidDevice) -> bool {
        self.vendor_id.is_none_or(|v| v == u64::from(device.vendor_id))
            && self.product_id.is_none_or(|p| p == u64::from(device.product_id))
            && (self.usage_page.is_none()
                || device.usages.iter().any(|&(page, usage)| {
                    self.usage_page == Some(u64::from(page))
                        && self.usage.is_none_or(|u| u == u64::from(usage))
                }))
    }
}

/// Parses a filter list. `None` when it is malformed.
pub fn parse_filters(value: Option<&serde_json::Value>) -> Option<Vec<HidFilter>> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Some(Vec::new());
    };
    let list = value.as_array().filter(|l| l.len() <= MAX_FILTERS)?;
    list.iter()
        .map(|item| {
            let item = item.as_object()?;
            let field = |name: &str| match item.get(name) {
                None | Some(serde_json::Value::Null) => Some(None),
                Some(v) => v.as_u64().map(Some),
            };
            Some(HidFilter {
                vendor_id: field("vendorId")?,
                product_id: field("productId")?,
                usage_page: field("usagePage")?,
                usage: field("usage")?,
            })
        })
        .collect()
}

/// Security keys, and the mouse and keyboard inputs Chromium never hands to pages.
fn is_protected_usage((page, usage): (u16, u16)) -> bool {
    page == 0xF1D0 || (page == 0x01 && matches!(usage, 0x01 | 0x02 | 0x06 | 0x07))
}

/// Devices the user may pick for this request.
pub fn eligible_devices(
    devices: Vec<HidDevice>,
    filters: &[HidFilter],
    exclusions: &[HidFilter],
) -> Vec<HidDevice> {
    devices
        .into_iter()
        .filter(|d| !d.usages.iter().any(|u| u.0 == 0xF1D0))
        .filter(|d| d.usages.iter().any(|u| !is_protected_usage(*u)))
        .filter(|d| filters.is_empty() || filters.iter().any(|f| f.matches(d)))
        .filter(|d| !exclusions.iter().any(|f| f.matches(d)))
        .take(MAX_LISTED_DEVICES)
        .collect()
}

struct PendingRequest {
    tab_id: u64,
    origin: String,
    req_id: String,
    devices: Vec<HidDevice>,
    created_at: Instant,
}

#[derive(Default)]
struct ChooserState {
    pending: BTreeMap<u64, PendingRequest>,
    grants: BTreeMap<String, BTreeSet<(u16, u16)>>,
}

static STATE: Mutex<ChooserState> = Mutex::new(ChooserState {
    pending: BTreeMap::new(),
    grants: BTreeMap::new(),
});

fn state() -> std::sync::MutexGuard<'static, ChooserState> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Answer to a finished request.
pub struct ChooserAnswer {
    pub tab_id: u64,
    pub origin: String,
    pub req_id: String,
    pub device: Option<HidDevice>,
}

impl ChooserAnswer {
    pub fn to_page_json(&self) -> serde_json::Value {
        match &self.device {
            Some(d) => serde_json::json!({
                "req_id": self.req_id,
                "vendorId": d.vendor_id,
                "productId": d.product_id,
            }),
            None => serde_json::json!({ "req_id": self.req_id }),
        }
    }
}

/// Registers a request. A tab has one open request at a time: the previous one is dropped.
pub fn register_request(
    prompt_id: u64,
    tab_id: u64,
    origin: String,
    req_id: String,
    devices: Vec<HidDevice>,
) {
    let mut st = state();
    st.pending
        .retain(|_, p| p.tab_id != tab_id && p.created_at.elapsed() < REQUEST_TTL);
    st.pending.insert(
        prompt_id,
        PendingRequest {
            tab_id,
            origin,
            req_id,
            devices,
            created_at: Instant::now(),
        },
    );
}

/// Ends a request with the index the user picked. `None` when `prompt_id` is not a device request.
pub fn take_answer(prompt_id: u64, picked: Option<usize>) -> Option<ChooserAnswer> {
    let request = state().pending.remove(&prompt_id)?;
    let expired = request.created_at.elapsed() >= REQUEST_TTL;
    let device = picked
        .filter(|_| !expired)
        .and_then(|i| request.devices.get(i).cloned());
    Some(ChooserAnswer {
        tab_id: request.tab_id,
        origin: request.origin,
        req_id: request.req_id,
        device,
    })
}

/// Records a grant and returns the whole new value of [`HID_GRANTS_PREF`].
pub fn grant(origin: &str, device: &HidDevice) -> serde_json::Value {
    let mut st = state();
    st.grants
        .entry(origin.to_string())
        .or_default()
        .insert((device.vendor_id, device.product_id));
    grants_pref_value(&st.grants)
}

fn grants_pref_value(grants: &BTreeMap<String, BTreeSet<(u16, u16)>>) -> serde_json::Value {
    grants
        .iter()
        .map(|(origin, devices)| {
            serde_json::json!({
                "urls": [origin],
                "devices": devices
                    .iter()
                    .map(|(v, p)| serde_json::json!({ "vendor_id": v, "product_id": p }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// WebHID exists only in secure contexts.
pub fn is_secure_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return origin.starts_with("https://");
    };
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => rest.split([':', '/']).next().unwrap_or_default(),
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost")
}

fn merge_collection(devices: &mut Vec<HidDevice>, found: HidDevice) {
    match devices.iter_mut().find(|d| {
        (d.vendor_id, d.product_id) == (found.vendor_id, found.product_id) && d.name == found.name
    }) {
        Some(known) => {
            for usage in found.usages {
                if !known.usages.contains(&usage) {
                    known.usages.push(usage);
                }
            }
        }
        None => devices.push(found),
    }
}

/// Lists the HID devices currently plugged in. Slow devices can block: call it off the UI thread.
pub fn list_hid_devices() -> Vec<HidDevice> {
    let mut devices = Vec::new();
    win::for_each_collection(|found| merge_collection(&mut devices, found));
    devices.sort_by(|a, b| {
        (a.name.is_empty(), a.name.to_lowercase()).cmp(&(b.name.is_empty(), b.name.to_lowercase()))
    });
    devices
}

mod win {
    use super::HidDevice;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type Handle = *mut c_void;
    const INVALID_HANDLE: Handle = -1isize as Handle;
    const DIGCF_PRESENT_DEVICEINTERFACE: u32 = 0x02 | 0x10;
    const HIDP_STATUS_SUCCESS: i32 = 0x0011_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid(u32, u16, u16, [u8; 8]);

    #[repr(C)]
    struct DeviceInterfaceData {
        size: u32,
        class: Guid,
        flags: u32,
        reserved: usize,
    }

    #[repr(C)]
    struct HidAttributes {
        size: u32,
        vendor_id: u16,
        product_id: u16,
        version: u16,
    }

    /// `HIDP_CAPS`: 32 `USHORT`, of which only the first two are read here.
    #[repr(C)]
    struct HidCaps {
        usage: u16,
        usage_page: u16,
        rest: [u16; 30],
    }

    #[link(name = "setupapi")]
    unsafe extern "system" {
        fn SetupDiGetClassDevsW(class: *const Guid, en: *const u16, wnd: Handle, flags: u32) -> Handle;
        fn SetupDiEnumDeviceInterfaces(
            set: Handle,
            info: *const c_void,
            class: *const Guid,
            index: u32,
            data: *mut DeviceInterfaceData,
        ) -> i32;
        fn SetupDiGetDeviceInterfaceDetailW(
            set: Handle,
            data: *const DeviceInterfaceData,
            detail: *mut c_void,
            size: u32,
            needed: *mut u32,
            info: *mut c_void,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(set: Handle) -> i32;
    }

    #[link(name = "hid")]
    unsafe extern "system" {
        fn HidD_GetHidGuid(guid: *mut Guid);
        fn HidD_GetAttributes(dev: Handle, attrs: *mut HidAttributes) -> u8;
        fn HidD_GetProductString(dev: Handle, buf: *mut c_void, len: u32) -> u8;
        fn HidD_GetPreparsedData(dev: Handle, data: *mut isize) -> u8;
        fn HidD_FreePreparsedData(data: isize) -> u8;
        fn HidP_GetCaps(data: isize, caps: *mut HidCaps) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
    }

    pub(super) fn for_each_collection(mut found: impl FnMut(HidDevice)) {
        // SAFETY: plain Win32 calls; every buffer is owned here and its size is passed along, and
        // both handles are closed on every path.
        unsafe {
            let mut class = Guid(0, 0, 0, [0; 8]);
            HidD_GetHidGuid(&mut class);
            let set = SetupDiGetClassDevsW(&class, null(), null_mut(), DIGCF_PRESENT_DEVICEINTERFACE);
            if set == INVALID_HANDLE {
                return;
            }
            for index in 0..1024 {
                let mut data = DeviceInterfaceData {
                    size: size_of::<DeviceInterfaceData>() as u32,
                    class,
                    flags: 0,
                    reserved: 0,
                };
                if SetupDiEnumDeviceInterfaces(set, null(), &class, index, &mut data) == 0 {
                    break;
                }
                let mut needed = 0u32;
                SetupDiGetDeviceInterfaceDetailW(set, &data, null_mut(), 0, &mut needed, null_mut());
                if !(6..=65_536).contains(&needed) {
                    continue;
                }
                // `SP_DEVICE_INTERFACE_DETAIL_DATA_W`: a `u32` size, then the path. `u32` elements
                // keep it aligned, and the spare one keeps the path NUL-terminated.
                let mut detail = vec![0u32; needed as usize / 4 + 2];
                detail[0] = if size_of::<usize>() == 8 { 8 } else { 6 };
                if SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &data,
                    detail.as_mut_ptr().cast(),
                    needed,
                    null_mut(),
                    null_mut(),
                ) == 0
                {
                    continue;
                }
                // No read or write access asked: works even for devices Windows keeps to itself.
                let dev = CreateFileW(detail.as_ptr().add(1).cast(), 0, 3, null_mut(), 3, 0, null_mut());
                if dev == INVALID_HANDLE {
                    continue;
                }
                if let Some(device) = read_collection(dev) {
                    found(device);
                }
                CloseHandle(dev);
            }
            SetupDiDestroyDeviceInfoList(set);
        }
    }

    /// # Safety
    /// `dev` must be an open HID collection handle.
    unsafe fn read_collection(dev: Handle) -> Option<HidDevice> {
        unsafe {
            let mut attrs = HidAttributes {
                size: size_of::<HidAttributes>() as u32,
                vendor_id: 0,
                product_id: 0,
                version: 0,
            };
            if HidD_GetAttributes(dev, &mut attrs) == 0 {
                return None;
            }
            let mut parsed = 0isize;
            if HidD_GetPreparsedData(dev, &mut parsed) == 0 {
                return None;
            }
            let mut caps = HidCaps {
                usage: 0,
                usage_page: 0,
                rest: [0; 30],
            };
            let status = HidP_GetCaps(parsed, &mut caps);
            HidD_FreePreparsedData(parsed);
            if status != HIDP_STATUS_SUCCESS {
                return None;
            }
            let mut raw = [0u16; 128];
            let name = if HidD_GetProductString(dev, raw.as_mut_ptr().cast(), 254) != 0 {
                let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                String::from_utf16_lossy(&raw[..len])
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
                    .trim()
                    .to_string()
            } else {
                String::new()
            };
            Some(HidDevice {
                vendor_id: attrs.vendor_id,
                product_id: attrs.product_id,
                name,
                usages: vec![(caps.usage_page, caps.usage)],
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(vendor_id: u16, product_id: u16, usages: &[(u16, u16)]) -> HidDevice {
        HidDevice {
            vendor_id,
            product_id,
            name: format!("{vendor_id:04X}"),
            usages: usages.to_vec(),
        }
    }

    fn filters(raw: serde_json::Value) -> Vec<HidFilter> {
        parse_filters(Some(&raw)).expect("valid filters")
    }

    #[test]
    fn only_devices_matching_the_request_are_offered() {
        let all = vec![
            device(0x373B, 0x1054, &[(1, 6), (0xFF60, 0x61)]),
            device(0x046D, 0xC53F, &[(0xFF00, 1)]),
            device(0x1111, 1, &[(1, 6), (1, 2)]), // keyboard and mouse inputs only
            device(0x1050, 2, &[(0xF1D0, 1), (0xFF00, 1)]), // security key
        ];
        let ids = |f: serde_json::Value, e: serde_json::Value| -> Vec<u16> {
            eligible_devices(all.clone(), &filters(f), &filters(e))
                .iter()
                .map(|d| d.vendor_id)
                .collect()
        };
        use serde_json::json;
        assert_eq!(ids(json!([]), json!([])), [0x373B, 0x046D]);
        assert_eq!(ids(json!([{ "vendorId": 0x373B }]), json!([])), [0x373B]);
        assert_eq!(ids(json!([{ "usagePage": 0xFF60, "usage": 0x61 }]), json!([])), [0x373B]);
        assert!(ids(json!([{ "usagePage": 0xFF60, "usage": 0x62 }]), json!([])).is_empty());
        assert!(ids(json!([{ "vendorId": 0x373B, "productId": 1 }]), json!([])).is_empty());
        assert_eq!(ids(json!([]), json!([{ "vendorId": 0x373B }])), [0x046D]);
        // Never offered, even when the page names them.
        assert!(ids(json!([{ "vendorId": 0x1111 }, { "vendorId": 0x1050 }]), json!([])).is_empty());
    }

    #[test]
    fn malformed_filters_are_refused() {
        use serde_json::json;
        for bad in [json!({}), json!([1]), json!([{ "vendorId": "1" }]), json!([{ "usage": -1 }])] {
            assert!(parse_filters(Some(&bad)).is_none(), "{bad}");
        }
        assert!(parse_filters(Some(&json!(vec![json!({}); MAX_FILTERS + 1]))).is_none());
        assert_eq!(parse_filters(None), Some(Vec::new()));
    }

    #[test]
    fn a_request_is_answered_once_and_only_with_a_listed_device() {
        let dev = device(0x373B, 0x1054, &[(0xFF60, 0x61)]);
        let register = |id, tab| {
            register_request(id, tab, "https://a.test".into(), "hid_1".into(), vec![dev.clone()])
        };
        register(9_000_001, 9_001);
        let answer = take_answer(9_000_001, Some(0)).expect("pending");
        assert_eq!((answer.tab_id, answer.device.as_ref()), (9_001, Some(&dev)));
        assert_eq!(answer.to_page_json()["productId"], 0x1054);
        assert!(take_answer(9_000_001, Some(0)).is_none());

        register(9_000_002, 9_001);
        assert!(take_answer(9_000_002, Some(1)).expect("pending").device.is_none());
        register(9_000_003, 9_001);
        assert!(take_answer(9_000_003, None).expect("pending").device.is_none());

        // A second request of the same tab replaces the first.
        register(9_000_004, 9_001);
        register(9_000_005, 9_001);
        assert!(take_answer(9_000_004, Some(0)).is_none());
        assert!(take_answer(9_000_005, Some(0)).is_some());
    }

    #[test]
    fn grants_name_one_site_and_the_chosen_devices_only() {
        let mut grants = BTreeMap::new();
        grants.insert("https://hub.f.gg".to_string(), BTreeSet::from([(0x373B, 0x1054)]));
        assert_eq!(
            grants_pref_value(&grants),
            serde_json::json!([{
                "urls": ["https://hub.f.gg"],
                "devices": [{ "vendor_id": 0x373B, "product_id": 0x1054 }],
            }])
        );
        assert_eq!(grants_pref_value(&BTreeMap::new()), serde_json::json!([]));
    }

    #[test]
    fn insecure_pages_have_no_webhid() {
        for ok in ["https://hub.f.gg", "http://localhost:80", "http://127.0.0.1", "http://[::1]:8"] {
            assert!(is_secure_origin(ok), "{ok}");
        }
        for bad in ["http://hub.f.gg", "http://localhost.evil.test", "http://127.0.0.1.evil.test", ""] {
            assert!(!is_secure_origin(bad), "{bad}");
        }
    }
}
