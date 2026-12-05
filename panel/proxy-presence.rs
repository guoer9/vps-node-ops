use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

const DEVICES: [&str; 4] = ["mac", "phone", "spare", "shadowrocket"];
static PRESENCE: OnceLock<Mutex<Snapshot>> = OnceLock::new();
static GUEST_PORT: OnceLock<u16> = OnceLock::new();
static PUBLIC_PORT_OFFSET: OnceLock<u16> = OnceLock::new();
static USAGE: OnceLock<Mutex<UsageSnapshot>> = OnceLock::new();
static USAGE_ENABLED: OnceLock<bool> = OnceLock::new();

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceState {
    last_seen: Option<u64>,
    tcp_connections: u64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Snapshot {
    updated: u64,
    devices: BTreeMap<String, DeviceState>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct UsageSnapshot {
    boot_id: String,
    updated: u64,
    tx: u64,
    rx: u64,
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn device_id(port: u16, user: Option<&str>) -> Option<&'static str> {
    // Guest workers provide their actual backend port, without normalization.
    if user.is_none() && GUEST_PORT.get() == Some(&port) {
        return Some("guest");
    }
    let offset = *PUBLIC_PORT_OFFSET.get_or_init(|| {
        std::env::var("VPS_PUBLIC_PORT_OFFSET")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    });
    let port = port.checked_sub(offset)?;
    match (port, user) {
        (8388, Some("mac")) => Some("mac"),
        (8388, Some("phone")) => Some("phone"),
        (8388, Some("spare")) => Some("spare"),
        (8389, None) => Some("shadowrocket"),
        _ => None,
    }
}

pub(super) fn start() {
    let Some(destination) = std::env::var_os("VPS_PRESENCE_FILE").map(PathBuf::from) else {
        return;
    };
    let previous: Snapshot = fs::read(&destination)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default();
    let usage_destination = std::env::var_os("VPS_USAGE_FILE").map(PathBuf::from);
    let boot_id = format!("{}-{}", unix_time(), std::process::id());
    let usage_updates = USAGE.get_or_init(|| Mutex::new(UsageSnapshot {
        boot_id,
        ..UsageSnapshot::default()
    }));
    let _ = USAGE_ENABLED.set(usage_destination.is_some());
    if let Ok(port) = std::env::var("VPS_PRESENCE_PORT")
        && let Ok(port) = port.parse()
    {
        let _ = GUEST_PORT.set(port);
    }
    let ids: &[&str] = if GUEST_PORT.get().is_some() { &["guest"] } else { &DEVICES };
    let devices = ids
        .iter()
        .map(|&id| {
            let last_seen = previous.devices.get(id).and_then(|state| state.last_seen);
            (id.to_owned(), DeviceState { last_seen, tcp_connections: 0 })
        })
        .collect();
    let updates = PRESENCE.get_or_init(|| Mutex::new(Snapshot { updated: 0, devices }));
    let temporary = destination.with_extension("new");
    if let Err(err) = thread::Builder::new().name("vps-presence".into()).spawn(move || loop {
        let (snapshot, usage_snapshot) = {
            let mut state = updates.lock().unwrap_or_else(|err| err.into_inner());
            let now = unix_time();
            state.updated = now;
            for device in state.devices.values_mut() {
                if device.tcp_connections > 0 {
                    device.last_seen = Some(now);
                }
            }
            let mut usage = usage_updates.lock().unwrap_or_else(|err| err.into_inner());
            usage.updated = now;
            (state.clone(), usage.clone())
        };
        let data = serde_json::to_vec(&snapshot).expect("serializable presence");
        if let Err(err) = fs::write(&temporary, data).and_then(|()| fs::rename(&temporary, &destination)) {
            log::warn!("unable to write VPS presence snapshot: {err}");
        }
        if let Some(path) = usage_destination.as_ref() {
            // Keep the usage temp file distinct from the presence temp file.
            // Both snapshots are written by this thread and may otherwise
            // rename the same path during an update.
            let temporary = path.with_file_name(format!("{}.new", path.file_name().and_then(|name| name.to_str()).unwrap_or("usage")));
            let data = serde_json::to_vec(&usage_snapshot).expect("serializable usage");
            if let Err(err) = fs::write(&temporary, data).and_then(|()| fs::rename(&temporary, path)) {
                log::warn!("unable to write VPS usage snapshot: {err}");
            }
        }
        thread::sleep(Duration::from_secs(5));
    }) {
        log::warn!("unable to start VPS presence collector: {err}");
    }
}

fn update(id: &str, change: impl FnOnce(&mut DeviceState)) {
    if let Some(state) = PRESENCE.get()
        && let Some(device) = state.lock().unwrap_or_else(|err| err.into_inner()).devices.get_mut(id)
    {
        device.last_seen = Some(unix_time());
        change(device);
    }
}

pub(super) fn record_udp(port: u16, user: Option<&str>, tx: u64, rx: u64) {
    if let Some(id) = device_id(port, user) {
        update(id, |_| {});
    }
    record_usage(tx, rx);
}

pub(super) fn record_usage(tx: u64, rx: u64) {
    if !USAGE_ENABLED.get().copied().unwrap_or(false) {
        return;
    }
    if let Some(usage) = USAGE.get() {
        let mut state = usage.lock().unwrap_or_else(|err| err.into_inner());
        state.tx = state.tx.saturating_add(tx);
        state.rx = state.rx.saturating_add(rx);
    }
}

pub(super) struct TcpPresence(&'static str);

impl TcpPresence {
    pub(super) fn begin(port: u16, user: Option<&str>) -> Option<Self> {
        let id = device_id(port, user)?;
        update(id, |device| device.tcp_connections += 1);
        Some(Self(id))
    }
}

impl Drop for TcpPresence {
    fn drop(&mut self) {
        update(self.0, |device| device.tcp_connections = device.tcp_connections.saturating_sub(1));
    }
}
